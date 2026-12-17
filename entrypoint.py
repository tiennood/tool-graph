"""entrypoint.py -- CLI + MCP stdio server for re-workbench.

Two rules this module exists to enforce:

  * stdout carries ONE json document and nothing else. MCP speaks JSON-RPC over
    stdout, so a stray log line from androguard or the planner breaks the
    connection. Every log sink is pointed at stderr, and androguard's loguru
    sinks are removed before any tool runs.
  * exit codes separate "clean" from "could not analyse":
      0 allow | 1 warn | 2 block | 3 inconclusive
    A script must never read inconclusive as harmless.

    re-workbench scan <file> [--ask "..."] [--budget 5] [--json]
    re-workbench --mcp
"""
import json
import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

import consumers  # noqa: F401 -- registers the vertical nodes
import planner_runtime as P
import router
import tools_re
from models import FindingsDoc

try:
    import fast_serializer as _fast_ser
except ImportError:
    _fast_ser = None

try:
    import orjson as _orjson
except ImportError:
    _orjson = None


def _fast_dumps(obj: Any) -> str:
    if _fast_ser is not None:
        return _fast_ser.fast_dumps_str(obj)
    if _orjson is not None:
        try:
            return _orjson.dumps(obj).decode("utf-8")
        except TypeError:
            pass
    return json.dumps(obj, ensure_ascii=False)


def _fast_loads(text: str | bytes) -> Any:
    if _fast_ser is not None:
        return _fast_ser.fast_loads(text)
    if _orjson is not None:
        return _orjson.loads(text)
    return json.loads(text)


def _dump_verdict(verdict: Any) -> dict[str, Any]:
    if _fast_ser is not None:
        return _fast_ser.fast_dump_model(verdict)
    return verdict.model_dump()


def _dump_findings(doc: Any) -> list[dict[str, Any]]:
    if doc is None:
        return []
    if _fast_ser is not None:
        return _fast_ser.fast_dump_findings(doc)
    return [f.model_dump() for f in doc.findings]


EXIT = {"allow": 0, "warn": 1, "block": 2, "inconclusive": 3}
TELEMETRY = Path(__import__("tempfile").gettempdir()) / "rg_cache" / "router_queries.jsonl"
DEFAULT_ASK = "file này có an toàn không"
DEFAULT_STATE_DIR = Path(__file__).with_name(".rewb_state")
_TELEMETRY_LOCK = threading.Lock()
_AUTO_STATE_LOCK = threading.Lock()
_AUTO_STATE_CACHE: dict[str, tuple[tuple[int, int, int, int], Any, Any, list[str]]] = {}


def _state_stat_sig(sdir: Path) -> tuple[int, int, int, int]:
    b_path = sdir / "bandit_state.json"
    d_path = sdir / "distiller_state.json"
    try:
        bs = b_path.stat()
        b_sig = (bs.st_size, bs.st_mtime_ns)
    except OSError:
        b_sig = (-1, -1)
    try:
        ds = d_path.stat()
        d_sig = (ds.st_size, ds.st_mtime_ns)
    except OSError:
        d_sig = (-1, -1)
    return (*b_sig, *d_sig)


def flush_autonomous_state(sdir: Path | None = None) -> None:
    """Flush any RAM-cached autonomous state for `sdir` (or all cached dirs) to disk."""
    targets: list[tuple[Path, Any, Any, list[str]]] = []
    with _AUTO_STATE_LOCK:
        if sdir is not None:
            key = str(sdir.resolve())
            entry = _AUTO_STATE_CACHE.get(key)
            if entry is not None:
                targets.append((Path(key), entry[1], entry[2], entry[3]))
        else:
            for key, entry in _AUTO_STATE_CACHE.items():
                targets.append((Path(key), entry[1], entry[2], entry[3]))
    for dest_dir, bandit, distiller, compiled_macros in targets:
        _persist_autonomous_state(dest_dir, bandit, distiller, compiled_macros)


def state_dir() -> Path:
    """Resolve persistent autonomous state directory (REWB_STATE_DIR override)."""
    override = os.environ.get("REWB_STATE_DIR")
    return Path(override) if override else DEFAULT_STATE_DIR


def _save_atomic(save_fn, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + f".{os.getpid()}.tmp")
    try:
        save_fn(tmp)
        os.replace(tmp, dest)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _silence_libraries() -> None:
    """Everything chatty must end up on stderr."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
    try:
        from loguru import logger

        logger.remove()
        logger.add(sys.stderr, level="ERROR")
    except (ImportError, ValueError, OSError, RuntimeError, AttributeError) as exc:
        logging.getLogger(__name__).debug("loguru stderr sink configuration skipped: %s", exc)


def _telemetry(
    query: str,
    domain: str,
    goals: list[str],
    status: str,
    *,
    buf: list[str] | None = None,
) -> None:
    line = _fast_dumps({
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "file_family": domain,
        "query_text": query,
        "matched_goals": goals,
        "feasible": status,
    }) + "\n"
    if buf is not None:
        with _TELEMETRY_LOCK:
            buf.append(line)
        return
    try:
        with _TELEMETRY_LOCK:
            TELEMETRY.parent.mkdir(parents=True, exist_ok=True)
            with TELEMETRY.open("a", encoding="utf-8") as handle:
                handle.write(line)
    except OSError:
        pass  # telemetry must never fail the scan


def _flush_telemetry_buf(buf: list[str]) -> None:
    if not buf:
        return
    try:
        with _TELEMETRY_LOCK:
            TELEMETRY.parent.mkdir(parents=True, exist_ok=True)
            with TELEMETRY.open("a", encoding="utf-8") as handle:
                handle.write("".join(buf))
            buf.clear()
    except OSError:
        pass


def _load_autonomous_state(sdir: Path) -> tuple[Any, Any, list[str]]:
    import online_adaptation as OA  # noqa: PLC0415

    resolved_key = str(sdir.resolve())
    sig = _state_stat_sig(sdir)
    with _AUTO_STATE_LOCK:
        cached = _AUTO_STATE_CACHE.get(resolved_key)
        if cached is not None and cached[0] == sig:
            return cached[1], cached[2], cached[3]

    bandit_path = sdir / "bandit_state.json"
    distiller_path = sdir / "distiller_state.json"
    if bandit_path.is_file():
        try:
            bandit = OA.ContextualThompsonBandit.load(bandit_path)
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            bandit = OA.ContextualThompsonBandit()
    else:
        bandit = OA.ContextualThompsonBandit()

    if distiller_path.is_file():
        try:
            distiller = OA.TrajectoryDistiller.load(
                distiller_path, lattice=P.LAT, registry=P.REG
            )
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            distiller = OA.TrajectoryDistiller(lattice=P.LAT, registry=P.REG)
    else:
        distiller = OA.TrajectoryDistiller(lattice=P.LAT, registry=P.REG)

    compiled_macros: list[str] = []
    for spec in distiller.discover_candidates(min_len=2, max_len=5, min_support=3):
        try:
            OA.compile_macro(spec, P.REG)
            compiled_macros.append(spec.name)
        except (KeyError, ValueError):
            continue
    with _AUTO_STATE_LOCK:
        if len(_AUTO_STATE_CACHE) >= 32:
            _AUTO_STATE_CACHE.clear()
        _AUTO_STATE_CACHE[resolved_key] = (sig, bandit, distiller, compiled_macros)
    return bandit, distiller, compiled_macros


def _persist_autonomous_state(sdir: Path, bandit: Any, distiller: Any, compiled_macros: list[str]) -> None:
    import online_adaptation as OA  # noqa: PLC0415

    for spec in distiller.discover_candidates(min_len=2, max_len=5, min_support=3):
        try:
            OA.compile_macro(spec, P.REG)
            if spec.name not in compiled_macros:
                compiled_macros.append(spec.name)
        except (KeyError, ValueError):
            continue
    _save_atomic(bandit.save, sdir / "bandit_state.json")
    _save_atomic(distiller.save, sdir / "distiller_state.json")
    resolved_key = str(sdir.resolve())
    sig = _state_stat_sig(sdir)
    with _AUTO_STATE_LOCK:
        _AUTO_STATE_CACHE[resolved_key] = (sig, bandit, distiller, compiled_macros)


def analyze(
    path: str | Path,
    ask: str | None = None,
    budget_s: float | None = None,
    approve: bool = False,
    *,
    solver: str | None = None,
    retrieval_mode: str | None = None,
    auto_adapt: bool | None = None,
    autonomous: bool = False,
    parallel_waves: bool = True,
    defer_persist: bool = False,
    _shared_state: tuple[Path, Any, Any, list[str]] | None = None,
    _telemetry_buf: list[str] | None = None,
) -> dict[str, Any]:
    """Route -> plan -> execute -> verdict, returning the shared envelope."""
    started = time.perf_counter()
    target = Path(path)
    query = ask or DEFAULT_ASK

    eff_retrieval = retrieval_mode if retrieval_mode is not None else ("scaled" if autonomous else "keyword")
    eff_auto_adapt = (True if auto_adapt is None else bool(auto_adapt)) if autonomous else bool(auto_adapt)

    bandit = None
    distiller = None
    session_mem = None
    sdir: Path | None = None
    compiled_macros: list[str] = []

    if autonomous:
        import runtime_healing as RH  # noqa: PLC0415

        if _shared_state is not None:
            sdir, bandit, distiller, compiled_macros = _shared_state
        else:
            sdir = state_dir()
            bandit, distiller, compiled_macros = _load_autonomous_state(sdir)
        session_mem = RH.SessionRepairMemory()

    eff_solver = (
        solver
        if solver is not None
        else ("hypergraph" if autonomous else "best_first")
    )
    request, trace = router.route(
        query, target, retrieval_mode=eff_retrieval, approve=approve, solver=eff_solver
    )
    domain = trace["domain"]
    _telemetry(query, domain, [str(g) for g in request.goals], request.status, buf=_telemetry_buf)

    from verdict import VerdictDoc, decide

    if request.status != "ok":
        exec_block: dict[str, Any] = {
            "plan_status": request.status, "steps": [], "elapsed_s": 0.0,
            "budget_s": request.budget_s, "predicted_p90_s": 0.0,
            "dag_depth": 0, "dag_layers": [],
        }
        if autonomous and sdir is not None:
            exec_block["autonomous"] = {
                "solver": eff_solver,
                "retrieval_mode": eff_retrieval,
                "state_dir": str(sdir),
                "compiled_macros": list(compiled_macros),
            }
        return {
            "verdict": _dump_verdict(decide(None, request.status)),
            "execution": exec_block,
            "findings": [],
            "route": {"domain": domain, "goals": [str(g) for g in request.goals],
                      "rationale": request.rationale},
        }

    run = P.run(
        "cli", target, domain, tuple(request.goals),
        max_depth=request.max_depth,
        max_p90_budget=budget_s if budget_s is not None else request.budget_s,
        approve=approve,
        solver=eff_solver,
        session_memory=session_mem,
        auto_adapt=eff_auto_adapt,
        auto_speculative=autonomous,
        bandit=bandit,
        bandit_ctx_key=domain if autonomous else None,
        use_bandit_cost=autonomous,
        distiller=distiller,
        parallel_waves=parallel_waves,
    )

    if (
        autonomous
        and not defer_persist
        and sdir is not None
        and bandit is not None
        and distiller is not None
        and _shared_state is None
    ):
        _persist_autonomous_state(sdir, bandit, distiller, compiled_macros)

    findings_docs = [
        value for value in run.get("outputs", {}).values()
        if isinstance(value, FindingsDoc)
    ]

    def _merge_findings(docs: list[FindingsDoc], authority: str = "format") -> FindingsDoc | None:
        if not docs:
            return None
        merged: list[Any] = []
        seen: set[tuple[str, str, str]] = set()
        for doc in docs:
            for finding in doc.findings:
                sig = (finding.rule, finding.severity, finding.message)
                if sig in seen:
                    continue
                seen.add(sig)
                merged.append(finding)
        return FindingsDoc(findings=merged, authority=authority)

    format_docs = [
        doc for doc in findings_docs
        if getattr(doc, "authority", "format") == "format"
    ]
    produced_verdicts = [
        value for value in run.get("outputs", {}).values()
        if isinstance(value, VerdictDoc)
    ]
    format_findings = _merge_findings(format_docs, authority="format")
    all_findings = _merge_findings(findings_docs, authority="merged")
    eff_budget = budget_s if budget_s is not None else request.budget_s
    if format_docs:
        verdict = decide(format_findings, run["plan_status"], run["predicted_p90_s"], eff_budget)
    elif produced_verdicts and run["plan_status"] in ("ok", "ok_after_repair"):
        verdict = produced_verdicts[-1]
    elif findings_docs and run["plan_status"] in ("ok", "ok_after_repair"):
        verdict = decide(all_findings, "enrichment_only", run["predicted_p90_s"], eff_budget)
    else:
        verdict = decide(None, run["plan_status"], run["predicted_p90_s"], eff_budget)
    exec_payload: dict[str, Any] = {
        "plan_status": run["plan_status"],
        "steps": [step["tool"] for step in run["steps"]],
        "elapsed_s": round(time.perf_counter() - started, 3),
        "budget_s": budget_s if budget_s is not None else request.budget_s,
        "predicted_p90_s": run["predicted_p90_s"],
        "cache_hits": run.get("cache_hits", []),
        "approved": approve,
        "dag_depth": run.get("dag_depth", 0),
        "dag_layers": run.get("dag_layers", []),
    }
    if autonomous and sdir is not None and bandit is not None and distiller is not None:
        enrichment_ranking: list[str] = []
        if hasattr(bandit, "select_enrichment"):
            enrich_cands = [
                name
                for name, node in P.REG.nodes.items()
                if node.kind == "tool"
                and str(P.parse_port(node.out).dom).startswith("enrich:findings:")
                and len(node.ins) == 1
                and P.product_is_subtype(
                    P.PortSpec(tools_re.ArtifactPath, domain),
                    P.parse_port(node.ins[0]),
                    P.LAT,
                )
            ]
            if enrich_cands:
                try:
                    enrichment_ranking = bandit.select_enrichment(
                        domain, enrich_cands, budget_s=eff_budget
                    )
                except ValueError:
                    enrichment_ranking = []
        exec_payload["autonomous"] = {
            "solver": eff_solver,
            "retrieval_mode": eff_retrieval,
            "state_dir": str(sdir),
            "compiled_macros": compiled_macros,
            "bandit_arms": len(set(bandit.ok) | set(bandit.fail)),
            "bandit_version": int(getattr(bandit, "_version", 0)),
            "distiller_records": len(distiller.records),
            "enrichment_ranking": enrichment_ranking,
        }
    return {
        "verdict": _dump_verdict(verdict),
        "execution": exec_payload,
        "findings": _dump_findings(all_findings),
        "route": {"domain": domain, "goals": [str(g) for g in request.goals],
                  "rationale": request.rationale},
    }


def analyze_batch(
    paths: list[str | Path],
    ask: str | None = None,
    budget_s: float | None = None,
    approve: bool = False,
    *,
    solver: str | None = None,
    retrieval_mode: str | None = None,
    auto_adapt: bool | None = None,
    autonomous: bool = False,
    parallel_waves: bool = True,
    max_workers: int | None = None,
    correlate: bool = False,
) -> dict[str, Any]:
    """Warm single-process multi-core batch analysis: pays startup & state I/O once."""
    import parallel_batch  # noqa: PLC0415

    shared: tuple[Path, Any, Any, list[str]] | None = None
    if autonomous:
        sdir = state_dir()
        bandit, distiller, compiled_macros = _load_autonomous_state(sdir)
        shared = (sdir, bandit, distiller, compiled_macros)

    telemetry_buf: list[str] = []

    def _one(item: Path) -> dict[str, Any]:
        return analyze(
            item,
            ask=ask,
            budget_s=budget_s,
            approve=approve,
            solver=solver,
            retrieval_mode=retrieval_mode,
            auto_adapt=auto_adapt,
            autonomous=autonomous,
            parallel_waves=parallel_waves,
            _shared_state=shared,
            _telemetry_buf=telemetry_buf,
        )

    batch = parallel_batch.run_parallel_batch(paths, _one, max_workers=max_workers)
    _flush_telemetry_buf(telemetry_buf)
    if shared is not None:
        _persist_autonomous_state(*shared)
    if correlate or autonomous:
        import campaign_correlator  # noqa: PLC0415

        batch["correlation"] = campaign_correlator.correlate_batch_results(batch)
    return batch


# --------------------------------------------------------------------------- #
# MCP (stdio, JSON-RPC 2.0) -- minimal but protocol-correct
# --------------------------------------------------------------------------- #

TOOL_SCHEMA = {
    "name": "scan",
    "description": "Route a natural-language question about a file, plan, execute and return a verdict.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "ask": {"type": "string"},
            "budget_s": {"type": "number"},
            "approve": {"type": "boolean"},
            "solver": {"type": "string", "enum": ["best_first", "astar", "idastar", "mcts", "pddl", "hypergraph"]},
            "retrieval_mode": {"type": "string", "enum": ["keyword", "scaled"]},
            "auto_adapt": {"type": "boolean"},
            "autonomous": {"type": "boolean"},
        },
        "required": ["path"],
    },
}


def _mcp_result(call_id: Any, payload: Any, is_error: bool = False) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": call_id,
        "result": {
            "content": [{"type": "text", "text": _fast_dumps(payload)}],
            "isError": is_error,
        },
    }


def serve_mcp() -> None:
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = _fast_loads(line)
        except ValueError:
            continue
        method = message.get("method")
        call_id = message.get("id")

        if method == "initialize":
            response = {
                "jsonrpc": "2.0", "id": call_id,
                "result": {
                    "protocolVersion": message.get("params", {}).get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "re-workbench", "version": "0.1"},
                },
            }
        elif method == "tools/list":
            response = {"jsonrpc": "2.0", "id": call_id, "result": {"tools": [TOOL_SCHEMA]}}
        elif method == "tools/call":
            params = message.get("params", {})
            args = params.get("arguments", {})
            try:
                envelope = analyze(
                    args["path"],
                    args.get("ask"),
                    args.get("budget_s"),
                    bool(args.get("approve", False)),
                    solver=str(args["solver"]) if "solver" in args and args["solver"] is not None else None,
                    retrieval_mode=(
                        str(args["retrieval_mode"])
                        if "retrieval_mode" in args and args["retrieval_mode"] is not None
                        else None
                    ),
                    auto_adapt=bool(args["auto_adapt"]) if "auto_adapt" in args and args["auto_adapt"] is not None else None,
                    autonomous=bool(args.get("autonomous", False)),
                )
                response = _mcp_result(call_id, envelope)
            except Exception as exc:  # noqa: BLE001 -- report, do not kill the session
                response = _mcp_result(call_id, {"error": str(exc)}, is_error=True)
        elif call_id is None:
            continue  # notification: no response, ever
        else:
            response = {
                "jsonrpc": "2.0", "id": call_id,
                "error": {"code": -32601, "message": f"unknown method {method}"},
            }

        out.write(_fast_dumps(response) + "\n")
        out.flush()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def main(argv: list[str] | None = None) -> int:
    _silence_libraries()
    args = list(sys.argv[1:] if argv is None else argv)
    if "--mcp" in args:
        serve_mcp()
        return 0
    if not args:
        sys.stderr.write("usage: re-workbench scan|scan-batch|daemon ...\n")
        return 64

    cmd = args[0]
    rest = args[1:]

    if cmd == "watch":
        import watch_daemon  # noqa: PLC0415

        return int(watch_daemon.main(rest))

    if cmd == "setup-vendor":
        import vendor_bootstrap  # noqa: PLC0415

        return int(vendor_bootstrap.main(rest))

    if cmd == "verify-formal":
        import convergence_formal_verifier  # noqa: PLC0415

        cert = convergence_formal_verifier.verify_all_theorems()
        sys.stdout.write(_fast_dumps(cert) + "\n")
        sys.stdout.flush()
        return 0 if cert.get("all_theorems_proved") else 1

    if cmd == "plugin-init":
        import plugin_sdk  # noqa: PLC0415

        pos_args: list[str] = []
        out_dir = str(Path(__file__).with_name("plugins"))
        mode = "both"
        p_idx = 0
        while p_idx < len(rest):
            tok = rest[p_idx]
            if tok == "--out" and p_idx + 1 < len(rest):
                out_dir = rest[p_idx + 1]
                p_idx += 2
            elif tok == "--mode" and p_idx + 1 < len(rest):
                mode = rest[p_idx + 1]
                p_idx += 2
            elif not tok.startswith("-"):
                pos_args.append(tok)
                p_idx += 1
            else:
                p_idx += 1
        if len(pos_args) < 2:
            sys.stderr.write("plugin-init: usage: plugin-init <name> <domain> [--out DIR] [--mode py|toml|both]\n")
            return 64
        info = plugin_sdk.scaffold_plugin(pos_args[0], pos_args[1], out_dir, mode=mode)
        sys.stdout.write(_fast_dumps(info) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "plugin-validate":
        import plugin_sdk  # noqa: PLC0415

        target_files = [t for t in rest if not t.startswith("-")]
        if not target_files:
            sys.stderr.write("plugin-validate: missing <path>\n")
            return 64
        run_trunc = "--truncation-check" in rest
        report = plugin_sdk.validate_plugin(target_files[0], run_truncation_check=run_trunc)
        sys.stdout.write(_fast_dumps(report) + "\n")
        sys.stdout.flush()
        return 0 if report.get("valid") else 2

    if cmd == "stream":
        import streaming_pipeline  # noqa: PLC0415

        return int(streaming_pipeline.main(rest))

    if cmd == "index-add":
        import behavioral_index  # noqa: PLC0415
        import evidence_bundle  # noqa: PLC0415

        target_files = []
        label_val: str | None = None
        auto_flag = False
        i_idx = 0
        while i_idx < len(rest):
            tok = rest[i_idx]
            if tok == "--label" and i_idx + 1 < len(rest):
                label_val = rest[i_idx + 1]
                i_idx += 2
            elif tok == "--autonomous":
                auto_flag = True
                i_idx += 1
            elif not tok.startswith("-"):
                target_files.append(tok)
                i_idx += 1
            else:
                i_idx += 1
        if not target_files:
            sys.stderr.write("index-add: missing <file>\n")
            return 64
        tpath = Path(target_files[0])
        env = analyze(tpath, autonomous=auto_flag)
        art_meta = evidence_bundle.hash_artifact(tpath)
        rec = behavioral_index.index_scan_result(
            env,
            artifact_sha256=art_meta["sha256"],
            label=label_val or tpath.name,
            domain=env.get("route", {}).get("domain"),
        )
        sys.stdout.write(_fast_dumps(rec) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "index-query":
        import behavioral_index  # noqa: PLC0415

        target_files = []
        top_k = 10
        min_jaccard = 0.0
        auto_flag = False
        q_idx = 0
        while q_idx < len(rest):
            tok = rest[q_idx]
            if tok == "--top-k" and q_idx + 1 < len(rest):
                top_k = int(rest[q_idx + 1])
                q_idx += 2
            elif tok == "--min-jaccard" and q_idx + 1 < len(rest):
                min_jaccard = float(rest[q_idx + 1])
                q_idx += 2
            elif tok == "--autonomous":
                auto_flag = True
                q_idx += 1
            elif not tok.startswith("-"):
                target_files.append(tok)
                q_idx += 1
            else:
                q_idx += 1
        if not target_files:
            sys.stderr.write("index-query: missing <file>\n")
            return 64
        env = analyze(target_files[0], autonomous=auto_flag)
        matches = behavioral_index.query_similar(env, top_k=top_k, min_jaccard=min_jaccard)
        sys.stdout.write(_fast_dumps({"count": len(matches), "matches": matches}) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "bench-gate":
        import benchmark_gate  # noqa: PLC0415

        return int(benchmark_gate.main(rest))

    if cmd == "drift-check":
        import conformal_monitor  # noqa: PLC0415

        return int(conformal_monitor.main(rest))

    if cmd == "pareto":
        import pareto_frontier  # noqa: PLC0415

        return int(pareto_frontier._main(["pareto", *rest]))

    if cmd == "threat-graph":
        import corpus_threat_graph  # noqa: PLC0415

        return int(corpus_threat_graph.main(rest))

    if cmd == "recalibrate-drifted":
        import ledger_recalibrator  # noqa: PLC0415

        return int(ledger_recalibrator.main(rest))

    if cmd == "openapi":
        import openapi_spec  # noqa: PLC0415

        return int(openapi_spec.main(rest))

    if cmd == "policy-audit":
        import policy_optimizer  # noqa: PLC0415

        return int(policy_optimizer.main(rest))

    if cmd == "generate-sdk":
        import sdk_client_generator  # noqa: PLC0415

        return int(sdk_client_generator.main(rest))

    if cmd == "stix-export":
        import stix2_exporter  # noqa: PLC0415

        return int(stix2_exporter.main(rest))

    if cmd == "export-dag":
        import dag_dot_exporter  # noqa: PLC0415

        return int(dag_dot_exporter.main(rest))

    if cmd == "corpus-diff":
        import corpus_diff_report  # noqa: PLC0415

        return int(corpus_diff_report.main(rest))

    if cmd == "synth-yara":
        import yara_rule_synthesizer  # noqa: PLC0415

        return int(yara_rule_synthesizer.main(rest))

    if cmd == "intoto-statement":
        import in_toto_statement  # noqa: PLC0415

        return int(in_toto_statement.main(rest))

    if cmd == "certify-verdict":
        import verdict_certificate  # noqa: PLC0415

        return int(verdict_certificate.main(rest))

    if cmd == "synth-sigma":
        import sigma_rule_synthesizer  # noqa: PLC0415

        return int(sigma_rule_synthesizer.main(rest))

    if cmd == "schedule-triage":
        import triage_queue_scheduler  # noqa: PLC0415

        return int(triage_queue_scheduler.main(rest))

    if cmd == "shapley-verdict":
        import shapley_rule_attribution  # noqa: PLC0415

        return int(shapley_rule_attribution.main(rest))

    if cmd == "oci-bundle":
        import oci_cosign_bundle  # noqa: PLC0415

        return int(oci_cosign_bundle.main(rest))

    if cmd == "tlog-consistency":
        import merkle_log_consistency  # noqa: PLC0415

        return int(merkle_log_consistency.main(rest))

    if cmd == "k8s-admission":
        import k8s_admission_webhook  # noqa: PLC0415

        return int(k8s_admission_webhook.main(rest))

    if cmd == "pr-comment":
        import github_sarif_pr_comment  # noqa: PLC0415

        return int(github_sarif_pr_comment.main(rest))

    if cmd == "banzhaf-verdict":
        import banzhaf_power_index  # noqa: PLC0415

        return int(banzhaf_power_index.main(rest))

    if cmd == "spdx-export":
        import spdx3_sbom_exporter  # noqa: PLC0415

        return int(spdx3_sbom_exporter.main(rest))

    if cmd == "policy-equiv":
        import policy_z3_equivalence  # noqa: PLC0415

        return int(policy_z3_equivalence.main(rest))

    if cmd == "mcp-stdio":
        import mcp_server_stdio  # noqa: PLC0415

        return int(mcp_server_stdio.main(rest))

    if cmd == "mcp-install":
        import mcp_installer  # noqa: PLC0415

        return int(mcp_installer.main(rest))

    if cmd == "synth-policy":
        import policy_z3_synthesizer  # noqa: PLC0415

        return int(policy_z3_synthesizer.main(rest))

    if cmd == "tlog-checkpoint":
        import tlog_signed_checkpoint  # noqa: PLC0415

        return int(tlog_signed_checkpoint.main(rest))

    if cmd == "otel-export":
        import otel_trace_exporter  # noqa: PLC0415

        return int(otel_trace_exporter.main(rest))

    if cmd == "quorum-sign":
        import k_of_n_threshold_signer  # noqa: PLC0415

        return int(k_of_n_threshold_signer.main(["sign", *rest]))

    if cmd == "quorum-verify":
        import k_of_n_threshold_signer  # noqa: PLC0415

        return int(k_of_n_threshold_signer.main(["verify", *rest]))

    if cmd == "critical-path":
        import dag_critical_path  # noqa: PLC0415

        return int(dag_critical_path.main(rest))

    if cmd == "compile-rego":
        import rego_policy_compiler  # noqa: PLC0415

        return int(rego_policy_compiler.main(rest))

    if cmd == "compile-cedar":
        import cedar_policy_compiler  # noqa: PLC0415

        return int(cedar_policy_compiler.main(rest))

    if cmd == "generate-k8s-manifests":
        import k8s_helm_chart_generator  # noqa: PLC0415

        return int(k8s_helm_chart_generator.main(rest))

    if cmd == "coalition-core":
        import verdict_coalition_core  # noqa: PLC0415

        return int(verdict_coalition_core.main(rest))

    if cmd == "compile-cel":
        import cel_policy_compiler  # noqa: PLC0415

        return int(cel_policy_compiler.main(rest))

    if cmd == "dag-mincut":
        import dag_min_cut_analyzer  # noqa: PLC0415

        return int(dag_min_cut_analyzer.main(rest))

    if cmd == "slsa-provenance":
        import slsa_provenance_v1  # noqa: PLC0415

        return int(slsa_provenance_v1.main(rest))

    if cmd == "compile-policy-all":
        import policy_multi_target_compiler  # noqa: PLC0415

        return int(policy_multi_target_compiler.main(rest))

    if cmd == "dag-dominators":
        import dag_dominator_tree  # noqa: PLC0415

        return int(dag_dominator_tree.main(rest))

    if cmd == "csaf-export":
        import csaf_vex_exporter  # noqa: PLC0415

        return int(csaf_vex_exporter.main(rest))

    if cmd == "ocsf-export":
        import ocsf_event_exporter  # noqa: PLC0415

        return int(ocsf_event_exporter.main(rest))

    if cmd == "dag-centrality":
        import dag_betweenness_centrality  # noqa: PLC0415

        return int(dag_betweenness_centrality.main(rest))

    if cmd == "policy-minimize":
        import policy_z3_conflict_minimizer  # noqa: PLC0415

        return int(policy_z3_conflict_minimizer.main(rest))

    if cmd == "dag-articulation":
        import dag_tarjan_bridges  # noqa: PLC0415

        return int(dag_tarjan_bridges.main(rest))

    if cmd == "sarif-diff":
        import github_sarif_baseline_gate  # noqa: PLC0415

        return int(github_sarif_baseline_gate.main(rest))

    if cmd == "dag-spectral":
        import dag_spectral_analysis  # noqa: PLC0415

        return int(dag_spectral_analysis.main(rest))

    if cmd == "owen-verdict":
        import verdict_owen_coalition  # noqa: PLC0415

        return int(verdict_owen_coalition.main(rest))

    if cmd == "export-all":
        import exchange_format_matrix  # noqa: PLC0415

        return int(exchange_format_matrix.main(rest))

    if cmd == "steiner-plan":
        import dag_steiner_plan  # noqa: PLC0415

        return int(dag_steiner_plan.main(rest))

    if cmd == "deegan-packel":
        import verdict_deegan_packel  # noqa: PLC0415

        return int(verdict_deegan_packel.main(rest))

    if cmd == "audit-pack":
        import verifiable_audit_pack  # noqa: PLC0415

        return int(verifiable_audit_pack.main(rest))

    if cmd == "apk-core":
        import apk_native_so_analyzer  # noqa: PLC0415

        return int(apk_native_so_analyzer.main(rest))

    if cmd == "apkid-scan":
        import apkid_layer_adapter  # noqa: PLC0415

        return int(apkid_layer_adapter.main(rest))

    if cmd == "magika-verify":
        import magika_content_verifier  # noqa: PLC0415

        return int(magika_content_verifier.main(rest))

    if cmd == "sbom-scan":
        import supply_chain_trivy_syft  # noqa: PLC0415

        return int(supply_chain_trivy_syft.main(rest))

    if cmd == "oci-scan":
        import oci_container_layer_scanner  # noqa: PLC0415

        return int(oci_container_layer_scanner.main(rest))

    if cmd == "pkg-scan":
        import package_ecosystem_deep_scanner  # noqa: PLC0415

        return int(package_ecosystem_deep_scanner.main(rest))

    if cmd == "scan-dir":
        import workspace_sept_deep_scanner  # noqa: PLC0415

        return int(workspace_sept_deep_scanner.main(rest))

    if cmd == "sast-scan":
        import opengrep_ast_scanner  # noqa: PLC0415

        return int(opengrep_ast_scanner.main(rest))

    if cmd == "secret-scan":
        import gitleaks_secret_scanner  # noqa: PLC0415

        return int(gitleaks_secret_scanner.main(rest))

    if cmd == "apk-sast":
        import apk_jadx_sast_bridge  # noqa: PLC0415

        return int(apk_jadx_sast_bridge.main(rest))

    if cmd == "explain-deep":
        import deep_verdict_explainer  # noqa: PLC0415

        return int(deep_verdict_explainer.main(rest))

    if cmd == "cfg-scan":
        import elf_pe_callgraph_taint  # noqa: PLC0415

        return int(elf_pe_callgraph_taint.main(rest))

    if cmd == "wasm-scan":
        import wasm_bytecode_deep_analyzer  # noqa: PLC0415

        return int(wasm_bytecode_deep_analyzer.main(rest))

    if cmd == "deep-pack":
        import signed_deep_verdict_pack  # noqa: PLC0415

        return int(signed_deep_verdict_pack.main(rest))

    if cmd == "fw-scan":
        import firmware_elf_iot_analyzer  # noqa: PLC0415

        return int(firmware_elf_iot_analyzer.main(rest))

    if cmd == "campaign-correlate":
        import campaign_correlator_graph  # noqa: PLC0415

        return int(campaign_correlator_graph.main(rest))

    if cmd == "doc-deep":
        import document_payload_deep_extractor  # noqa: PLC0415

        return int(document_payload_deep_extractor.main(rest))

    if cmd == "pcv-prove":
        import policy_proof_carrying_verdict  # noqa: PLC0415

        return int(policy_proof_carrying_verdict.main(rest))

    if cmd == "auto-deep":
        import universal_artifact_router  # noqa: PLC0415

        return int(universal_artifact_router.main(rest))

    if cmd == "health-audit":
        import community_health_audit  # noqa: PLC0415

        return int(community_health_audit.main(rest))

    if cmd == "evasion-audit":
        import adversarial_evasion_audit  # noqa: PLC0415

        return int(adversarial_evasion_audit.main(rest))

    if cmd == "diff-binary":
        import binary_patch_diff_analyzer  # noqa: PLC0415

        return int(binary_patch_diff_analyzer.main(rest))

    if cmd == "apk-arm64":
        import apk_arm64_so_disasm  # noqa: PLC0415

        return int(apk_arm64_so_disasm.main(rest))

    if cmd == "apk-jni":
        import apk_jni_bridge_tracer  # noqa: PLC0415

        return int(apk_jni_bridge_tracer.main(rest))

    if cmd == "apk-cert-c2":
        import apk_cert_c2_extractor  # noqa: PLC0415

        return int(apk_cert_c2_extractor.main(rest))

    if cmd == "frida-probe":
        import adb_frida_dynamic_bridge  # noqa: PLC0415

        return int(adb_frida_dynamic_bridge.main(rest))

    if cmd == "unpack-ram":
        import runtime_memory_unpacker  # noqa: PLC0415

        return int(runtime_memory_unpacker.main(rest))

    if cmd == "deobf-unicorn":
        import native_unicorn_z3_deobf  # noqa: PLC0415

        return int(native_unicorn_z3_deobf.main(rest))

    if cmd == "kernel-pcap":
        import kernel_pcap_trace_analyzer  # noqa: PLC0415

        return int(kernel_pcap_trace_analyzer.main(rest))

    if cmd == "vm-devirt":
        import vm_handler_devirt_analyzer  # noqa: PLC0415

        return int(vm_handler_devirt_analyzer.main(rest))

    if cmd == "concolic-c2":
        import concolic_c2_protocol_fuzzer  # noqa: PLC0415

        return int(concolic_c2_protocol_fuzzer.main(rest))

    if cmd == "cfg-fingerprint":
        import cross_binary_cfg_fingerprint  # noqa: PLC0415

        return int(cross_binary_cfg_fingerprint.main(rest))

    if cmd == "web-scan":
        import web_url_surface_analyzer  # noqa: PLC0415

        return int(web_url_surface_analyzer.main(rest))

    if cmd == "net-recon":
        import ip_domain_recon_analyzer  # noqa: PLC0415

        return int(ip_domain_recon_analyzer.main(rest))

    if cmd == "iac-scan":
        import iac_cicd_supplychain_analyzer  # noqa: PLC0415

        return int(iac_cicd_supplychain_analyzer.main(rest))

    if cmd == "ml-scan":
        import ml_model_supplychain_analyzer  # noqa: PLC0415

        return int(ml_model_supplychain_analyzer.main(rest))

    if cmd == "evm-scan":
        import smart_contract_evm_analyzer  # noqa: PLC0415

        return int(smart_contract_evm_analyzer.main(rest))

    if cmd == "email-scan":
        import email_phishing_forensics  # noqa: PLC0415

        return int(email_phishing_forensics.main(rest))

    if cmd == "setup-tools":
        import setup_tools  # noqa: PLC0415

        return int(setup_tools.main(rest))

    if cmd == "unpack-deep":
        import primitive_recursive_unpacker  # noqa: PLC0415

        return int(primitive_recursive_unpacker.main(rest))

    if cmd == "decl-scan":
        import primitive_declarative_text  # noqa: PLC0415

        return int(primitive_declarative_text.main(rest))

    if cmd == "resolve-ref":
        import primitive_live_resolver  # noqa: PLC0415

        return int(primitive_live_resolver.main(rest))

    if cmd == "forensic-scan":
        import primitive_forensic_binary  # noqa: PLC0415

        return int(primitive_forensic_binary.main(rest))

    if cmd == "gen-poc":
        import argparse  # noqa: PLC0415

        import datalog_poc_reasoner  # noqa: PLC0415
        import models as _models  # noqa: PLC0415

        gp = argparse.ArgumentParser(
            prog="entrypoint.py gen-poc",
            description="Unified Z3 Datalog multi-hop proof reasoner & non-destructive PoC generator.",
        )
        gp.add_argument("target", nargs="?", help="Target artifact path to analyze.")
        gp.add_argument(
            "--profile",
            choices=sorted(_models.POLICY_PROFILES),
            default="balanced",
            help="Policy profile (balanced, strict, malware-only).",
        )
        gp.add_argument(
            "--budget-s",
            "--budget",
            dest="budget_s",
            type=float,
            default=15.0,
            help="Scan budget in seconds.",
        )
        gp.add_argument(
            "--write-dir",
            dest="write_dir",
            default=None,
            help="Optional directory to write proof_trace.json, reproducer_<idx>.py, and domain_companion files.",
        )
        gp.add_argument("--live-network", dest="live_network", action="store_true", help="Enable opt-in HTTP-Range live network scan for remote HF model repos.")
        gp.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON report to stdout.")
        gp.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
        gp.add_argument("--self-check", dest="self_check", action="store_true", help="Run built-in Z3 Datalog & PoC self-check.")
        gp_opts = gp.parse_args(rest)
        if gp_opts.self_check:
            sc_args = ["--self-check"] + (["--compact"] if (gp_opts.compact or gp_opts.as_json) else [])
            return int(datalog_poc_reasoner.main(sc_args))
        if not gp_opts.target:
            sys.stderr.write(
                "gen-poc: usage: gen-poc <target> [--profile balanced] [--budget-s 15] [--live-network] [--write-dir <dir>] [--json]\n"
            )
            return 64
        poc_res = datalog_poc_reasoner.reason_and_generate_poc(
            gp_opts.target,
            budget_s=float(gp_opts.budget_s),
            profile=str(gp_opts.profile),
            live_network=bool(gp_opts.live_network),
        )
        if gp_opts.write_dir:
            poc_res["written_bundle"] = datalog_poc_reasoner.write_poc_bundle(poc_res, gp_opts.write_dir)
        if gp_opts.compact or gp_opts.as_json:
            sys.stdout.write(_fast_dumps(poc_res) + "\n")
        else:
            sys.stdout.write(json.dumps(poc_res, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "tlog-append":
        import evidence_transparency_log  # noqa: PLC0415

        tl_files: list[str] = []
        tl_db: str | None = None
        tl_sha = ""
        tl_verdict = ""
        tl_idx = 0
        while tl_idx < len(rest):
            tok = rest[tl_idx]
            if tok == "--db" and tl_idx + 1 < len(rest):
                tl_db = rest[tl_idx + 1]
                tl_idx += 2
            elif tok == "--sha256" and tl_idx + 1 < len(rest):
                tl_sha = rest[tl_idx + 1]
                tl_idx += 2
            elif tok == "--verdict" and tl_idx + 1 < len(rest):
                tl_verdict = rest[tl_idx + 1]
                tl_idx += 2
            elif not tok.startswith("-"):
                tl_files.append(tok)
                tl_idx += 1
            else:
                tl_idx += 1
        if not tl_files:
            sys.stderr.write("tlog-append: usage: tlog-append <json_file> [--db PATH] [--sha256 HEX] [--verdict DEC]\n")
            return 64
        payload = _fast_loads(Path(tl_files[0]).read_text(encoding="utf-8"))
        out = evidence_transparency_log.TransparencyLog(tl_db).append(
            payload, artifact_sha256=tl_sha, verdict=tl_verdict
        )
        sys.stdout.write(_fast_dumps(out) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "tlog-verify":
        import evidence_transparency_log  # noqa: PLC0415

        tl_db = None
        tl_idx = 0
        while tl_idx < len(rest):
            tok = rest[tl_idx]
            if tok == "--db" and tl_idx + 1 < len(rest):
                tl_db = rest[tl_idx + 1]
                tl_idx += 2
            elif not tok.startswith("-") and tl_db is None:
                tl_db = tok
                tl_idx += 1
            else:
                tl_idx += 1
        ver = evidence_transparency_log.TransparencyLog(tl_db).verify_chain()
        sys.stdout.write(_fast_dumps(ver) + "\n")
        sys.stdout.flush()
        return 0 if ver.get("valid") else 1

    if cmd == "rule-coverage":
        import rule_coverage_analyzer  # noqa: PLC0415

        rc_fmt = "summary"
        include_z3 = False
        compact = False
        out_file: str | None = None
        rc_idx = 0
        while rc_idx < len(rest):
            tok = rest[rc_idx]
            if tok == "--format" and rc_idx + 1 < len(rest):
                rc_fmt = rest[rc_idx + 1].strip().lower()
                rc_idx += 2
            elif tok == "--out" and rc_idx + 1 < len(rest):
                out_file = rest[rc_idx + 1]
                rc_idx += 2
            elif tok == "--include-z3":
                include_z3 = True
                rc_idx += 1
            elif tok == "--compact":
                compact = True
                rc_idx += 1
            else:
                rc_idx += 1
        if rc_fmt not in ("summary", "navigator"):
            sys.stderr.write(f"rule-coverage: unsupported --format {rc_fmt!r} (expected summary|navigator)\n")
            return 64
        indent = None if compact else 2
        if rc_fmt == "navigator":
            payload_text = rule_coverage_analyzer.export_navigator_json(include_z3=include_z3, indent=indent)
        else:
            report = rule_coverage_analyzer.analyze_rule_coverage(include_z3=include_z3)
            payload_text = (
                json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                if indent is None
                else json.dumps(report, sort_keys=True, indent=indent, ensure_ascii=False)
            )
        if out_file:
            out_p = Path(out_file)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(payload_text + "\n", encoding="utf-8")
            sys.stdout.write(_fast_dumps({"saved": str(out_p), "format": rc_fmt}) + "\n")
        else:
            sys.stdout.write(payload_text + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "repro-manifest":
        import repro_manifest  # noqa: PLC0415

        rm_root: str | None = None
        rm_verify: str | None = None
        rm_out: str | None = None
        no_formal = False
        no_cost = False
        rm_idx = 0
        while rm_idx < len(rest):
            tok = rest[rm_idx]
            if tok == "--root" and rm_idx + 1 < len(rest):
                rm_root = rest[rm_idx + 1]
                rm_idx += 2
            elif tok == "--verify" and rm_idx + 1 < len(rest):
                rm_verify = rest[rm_idx + 1]
                rm_idx += 2
            elif tok == "--out" and rm_idx + 1 < len(rest):
                rm_out = rest[rm_idx + 1]
                rm_idx += 2
            elif tok == "--no-formal":
                no_formal = True
                rm_idx += 1
            elif tok == "--no-cost-audit":
                no_cost = True
                rm_idx += 1
            else:
                rm_idx += 1
        if rm_verify:
            ver = repro_manifest.verify_repro_manifest(rm_verify, repo_root=rm_root)
            sys.stdout.write(_fast_dumps(ver) + "\n")
            sys.stdout.flush()
            return 0 if ver.get("valid") else 1
        manifest = repro_manifest.build_repro_manifest(
            rm_root,
            include_formal=not no_formal,
            include_cost_audit=not no_cost,
        )
        if rm_out:
            out_p = Path(rm_out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            sys.stdout.write(
                _fast_dumps({
                    "saved": str(out_p),
                    "schema": manifest.get("schema"),
                    "manifest_sha256": manifest.get("manifest_sha256"),
                })
                + "\n"
            )
        else:
            sys.stdout.write(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "policy-check":
        import policy_engine  # noqa: PLC0415

        target_files = []
        policy_path: str | None = None
        ask_val = None
        auto_flag = False
        pc_idx = 0
        while pc_idx < len(rest):
            tok = rest[pc_idx]
            if tok == "--policy" and pc_idx + 1 < len(rest):
                policy_path = rest[pc_idx + 1]
                pc_idx += 2
            elif tok == "--ask" and pc_idx + 1 < len(rest):
                ask_val = rest[pc_idx + 1]
                pc_idx += 2
            elif tok == "--autonomous":
                auto_flag = True
                pc_idx += 1
            elif not tok.startswith("-"):
                target_files.append(tok)
                pc_idx += 1
            else:
                pc_idx += 1
        if not target_files or not policy_path:
            sys.stderr.write("policy-check: usage: policy-check <file> --policy <policy.toml|json> [--ask Q] [--autonomous]\n")
            return 64
        env = analyze(target_files[0], ask=ask_val, autonomous=auto_flag)
        report = policy_engine.evaluate_policy(env, policy_path)
        sys.stdout.write(_fast_dumps(report) + "\n")
        sys.stdout.flush()
        return EXIT.get(str(report.get("policy_decision", "")), 3)

    if cmd == "keygen":
        import ed25519_signer  # noqa: PLC0415

        out_dir_val: str | None = None
        prefix_val = "rewb_ed25519"
        overwrite_flag = False
        k_idx = 0
        while k_idx < len(rest):
            tok = rest[k_idx]
            if tok == "--out-dir" and k_idx + 1 < len(rest):
                out_dir_val = rest[k_idx + 1]
                k_idx += 2
            elif tok == "--prefix" and k_idx + 1 < len(rest):
                prefix_val = rest[k_idx + 1]
                k_idx += 2
            elif tok == "--overwrite":
                overwrite_flag = True
                k_idx += 1
            else:
                k_idx += 1
        kp = ed25519_signer.generate_keypair(
            out_dir=out_dir_val, prefix=prefix_val, overwrite=overwrite_flag
        )
        sys.stdout.write(_fast_dumps(kp) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "sign-bundle":
        import ed25519_signer  # noqa: PLC0415

        target_files = []
        key_path: str | None = None
        out_file = None
        s_idx = 0
        while s_idx < len(rest):
            tok = rest[s_idx]
            if tok == "--key" and s_idx + 1 < len(rest):
                key_path = rest[s_idx + 1]
                s_idx += 2
            elif tok == "--out" and s_idx + 1 < len(rest):
                out_file = rest[s_idx + 1]
                s_idx += 2
            elif not tok.startswith("-"):
                target_files.append(tok)
                s_idx += 1
            else:
                s_idx += 1
        if not target_files or not key_path:
            sys.stderr.write("sign-bundle: usage: sign-bundle <bundle.json> --key <priv.pem> [--out FILE]\n")
            return 64
        payload = _fast_loads(Path(target_files[0]).read_text(encoding="utf-8"))
        signed = ed25519_signer.sign_payload(payload, key_path)
        if out_file:
            saved = ed25519_signer.save_attestation(signed, out_file)
            sys.stdout.write(
                _fast_dumps({
                    "saved": str(saved),
                    "schema_version": signed.get("schema_version"),
                    "key_id": signed.get("key_id"),
                    "payload_sha256": signed.get("payload_sha256"),
                })
                + "\n"
            )
        else:
            sys.stdout.write(_fast_dumps(signed) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "verify-signed-bundle":
        import ed25519_signer  # noqa: PLC0415

        target_files = []
        pub_path: str | None = None
        target_art = None
        vs_idx = 0
        while vs_idx < len(rest):
            tok = rest[vs_idx]
            if tok == "--pub" and vs_idx + 1 < len(rest):
                pub_path = rest[vs_idx + 1]
                vs_idx += 2
            elif tok == "--target" and vs_idx + 1 < len(rest):
                target_art = rest[vs_idx + 1]
                vs_idx += 2
            elif not tok.startswith("-"):
                target_files.append(tok)
                vs_idx += 1
            else:
                vs_idx += 1
        if not target_files or not pub_path:
            sys.stderr.write(
                "verify-signed-bundle: usage: verify-signed-bundle <signed.json> --pub <pub.pem> [--target FILE]\n"
            )
            return 64
        att = ed25519_signer.load_attestation(target_files[0])
        ver = ed25519_signer.verify_attestation(att, pub_path, target_path=target_art)
        sys.stdout.write(_fast_dumps(ver) + "\n")
        sys.stdout.flush()
        return 0 if ver.get("valid") else 1

    if cmd == "diff":
        import supply_chain_diff  # noqa: PLC0415

        return int(supply_chain_diff.main(rest))

    if cmd == "explain":
        import counterfactual_explainer  # noqa: PLC0415

        target_files = [t for t in rest if not t.startswith("-")]
        if not target_files:
            sys.stderr.write("explain: missing <file>\n")
            return 64
        ask_val = None
        auto_flag = "--autonomous" in rest
        for i, tok in enumerate(rest):
            if tok == "--ask" and i + 1 < len(rest):
                ask_val = rest[i + 1]
        env = analyze(target_files[0], ask=ask_val, autonomous=auto_flag)
        proof = counterfactual_explainer.explain_verdict_counterfactual(env)
        sys.stdout.write(_fast_dumps(proof) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "bundle":
        import evidence_bundle  # noqa: PLC0415

        target_files = []
        out_file: str | None = None
        ask_val = None
        auto_flag = False
        b_idx = 0
        while b_idx < len(rest):
            tok = rest[b_idx]
            if tok == "--out" and b_idx + 1 < len(rest):
                out_file = rest[b_idx + 1]
                b_idx += 2
            elif tok == "--ask" and b_idx + 1 < len(rest):
                ask_val = rest[b_idx + 1]
                b_idx += 2
            elif tok == "--autonomous":
                auto_flag = True
                b_idx += 1
            elif not tok.startswith("-"):
                target_files.append(tok)
                b_idx += 1
            else:
                b_idx += 1
        if not target_files:
            sys.stderr.write("bundle: missing <file>\n")
            return 64
        env = analyze(target_files[0], ask=ask_val, autonomous=auto_flag)
        b_doc = evidence_bundle.export_evidence_bundle(env, target_path=target_files[0])
        if out_file:
            saved = evidence_bundle.save_evidence_bundle(b_doc, out_file)
            sys.stdout.write(_fast_dumps({"saved": str(saved), "schema_version": b_doc.get("schema_version")}) + "\n")
        else:
            sys.stdout.write(_fast_dumps(b_doc) + "\n")
        sys.stdout.flush()
        return 0

    if cmd == "verify-bundle":
        import evidence_bundle  # noqa: PLC0415

        target_files = []
        target_art: str | None = None
        v_idx = 0
        while v_idx < len(rest):
            tok = rest[v_idx]
            if tok == "--target" and v_idx + 1 < len(rest):
                target_art = rest[v_idx + 1]
                v_idx += 2
            elif not tok.startswith("-"):
                target_files.append(tok)
                v_idx += 1
            else:
                v_idx += 1
        if not target_files:
            sys.stderr.write("verify-bundle: missing <bundle.json>\n")
            return 64
        loaded = evidence_bundle.load_evidence_bundle(target_files[0])
        ver = evidence_bundle.verify_evidence_bundle(loaded, target_path=target_art)
        sys.stdout.write(_fast_dumps(ver) + "\n")
        sys.stdout.flush()
        return 0 if ver.get("valid") else 2

    if cmd == "graph":
        import graph_visualizer  # noqa: PLC0415

        g_fmt = "mermaid"
        g_domain: str | None = None
        g_dir = "LR"
        g_idx = 0
        while g_idx < len(rest):
            tok = rest[g_idx]
            if tok == "--format" and g_idx + 1 < len(rest):
                g_fmt = rest[g_idx + 1].strip().lower()
                g_idx += 2
            elif tok == "--domain" and g_idx + 1 < len(rest):
                g_domain = rest[g_idx + 1].strip()
                g_idx += 2
            elif tok == "--direction" and g_idx + 1 < len(rest):
                g_dir = rest[g_idx + 1].strip().upper()
                g_idx += 2
            else:
                g_idx += 1
        if g_fmt == "json":
            sys.stdout.write(graph_visualizer.export_topology_json() + "\n")
        elif g_fmt == "mermaid":
            sys.stdout.write(
                graph_visualizer.export_mermaid_dag(direction=g_dir, domain_filter=g_domain) + "\n"
            )
        else:
            sys.stderr.write(f"graph: unsupported --format {g_fmt!r} (expected mermaid|json)\n")
            return 64
        sys.stdout.flush()
        return 0

    if cmd == "daemon":
        import warm_daemon  # noqa: PLC0415

        action = rest[0] if rest else "status"
        port = 0
        idx = 1
        while idx < len(rest):
            if rest[idx] == "--port" and idx + 1 < len(rest):
                port = int(rest[idx + 1])
                idx += 2
            else:
                idx += 1
        if action == "start":
            info = warm_daemon.daemon_start(port=port)
            sys.stdout.write(_fast_dumps(info) + "\n")
            sys.stdout.flush()
            return 0
        if action == "stop":
            info = warm_daemon.daemon_stop()
            sys.stdout.write(_fast_dumps(info) + "\n")
            sys.stdout.flush()
            return 0
        if action == "status":
            info = warm_daemon.daemon_status()
            sys.stdout.write(_fast_dumps(info) + "\n")
            sys.stdout.flush()
            return 0
        sys.stderr.write(f"daemon: unknown action {action!r} (expected start|stop|status)\n")
        return 64

    if cmd not in ("scan", "scan-batch"):
        sys.stderr.write("usage: re-workbench scan <file> [--ask Q] [--budget S] [--autonomous] [--daemon]\n")
        return 64

    paths: list[str] = []
    ask: str | None = None
    budget: float | None = None
    approve = False
    solver: str | None = None
    retrieval_mode: str | None = None
    auto_adapt: bool | None = None
    autonomous = False
    parallel_waves = True
    use_daemon = False
    correlate = False
    deep = False
    out_format = "json"
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if tok == "--ask" and idx + 1 < len(rest):
            ask = rest[idx + 1]
            idx += 2
        elif tok in ("--budget", "--budget-s") and idx + 1 < len(rest):
            budget = float(rest[idx + 1])
            idx += 2
        elif tok == "--deep":
            deep = True
            idx += 1
        elif tok == "--solver" and idx + 1 < len(rest):
            solver = rest[idx + 1]
            idx += 2
        elif tok == "--retrieval-mode" and idx + 1 < len(rest):
            retrieval_mode = rest[idx + 1]
            idx += 2
        elif tok == "--approve":
            approve = True
            idx += 1
        elif tok == "--auto-adapt":
            auto_adapt = True
            idx += 1
        elif tok == "--autonomous":
            autonomous = True
            idx += 1
        elif tok == "--no-parallel-waves":
            parallel_waves = False
            idx += 1
        elif tok == "--daemon":
            use_daemon = True
            idx += 1
        elif tok == "--correlate":
            correlate = True
            idx += 1
        elif tok == "--format" and idx + 1 < len(rest):
            out_format = rest[idx + 1].strip().lower()
            idx += 2
        elif tok == "--json":
            idx += 1
        elif not tok.startswith("-"):
            paths.append(tok)
            idx += 1
        else:
            idx += 1

    if not paths:
        sys.stderr.write(f"{cmd}: missing file(s)\n")
        return 64

    if out_format not in ("json", "sarif", "stix", "stix2", "spdx3", "csaf", "ocsf", "html", "bundle", "cyclonedx"):
        sys.stderr.write(
            f"{cmd}: unsupported --format {out_format!r} (expected json|sarif|stix|stix2|spdx3|csaf|ocsf|html|bundle|cyclonedx)\n"
        )
        return 64

    def _emit_output(payload: Any, target_path: str | None = None) -> None:
        if out_format == "json":
            sys.stdout.write(_fast_dumps(payload) + "\n")
        elif out_format == "html":
            import html_report_generator  # noqa: PLC0415

            sys.stdout.write(
                html_report_generator.render_html_report(payload, target_path=target_path) + "\n"
            )
        elif out_format == "bundle":
            import evidence_bundle  # noqa: PLC0415

            bundle = evidence_bundle.export_evidence_bundle(payload, target_path=target_path)
            sys.stdout.write(_fast_dumps(bundle) + "\n")
        elif out_format == "cyclonedx":
            import cyclonedx_exporter  # noqa: PLC0415

            sys.stdout.write(
                cyclonedx_exporter.export_cyclonedx_str(payload, target_path=target_path) + "\n"
            )
        elif out_format == "stix2":
            import stix2_exporter  # noqa: PLC0415

            if isinstance(payload, dict) and isinstance(payload.get("results"), list):
                stix_doc = stix2_exporter.export_stix2_batch(payload)
            else:
                stix_doc = stix2_exporter.export_stix2_bundle(payload, artifact_path=target_path)
            sys.stdout.write(_fast_dumps(stix_doc) + "\n")
        elif out_format == "spdx3":
            import spdx3_sbom_exporter  # noqa: PLC0415

            if isinstance(payload, dict) and isinstance(payload.get("results"), list):
                spdx_doc = spdx3_sbom_exporter.export_spdx3_batch(payload)
            else:
                spdx_doc = spdx3_sbom_exporter.export_spdx3_document(payload, artifact_path=target_path)
            sys.stdout.write(_fast_dumps(spdx_doc) + "\n")
        elif out_format == "csaf":
            import csaf_vex_exporter  # noqa: PLC0415

            if isinstance(payload, dict) and isinstance(payload.get("results"), list):
                csaf_doc = csaf_vex_exporter.export_csaf_batch(payload)
            else:
                csaf_doc = csaf_vex_exporter.export_csaf_vex(payload, artifact_path=target_path)
            sys.stdout.write(_fast_dumps(csaf_doc) + "\n")
        elif out_format == "ocsf":
            import ocsf_event_exporter  # noqa: PLC0415

            if isinstance(payload, dict) and isinstance(payload.get("results"), list):
                ocsf_doc: Any = ocsf_event_exporter.export_ocsf_batch(payload)
            else:
                ocsf_doc = ocsf_event_exporter.export_ocsf_finding(payload, artifact_path=target_path)
            sys.stdout.write(_fast_dumps(ocsf_doc) + "\n")
        else:
            import sarif_stix_exporter  # noqa: PLC0415

            sys.stdout.write(
                sarif_stix_exporter.export_report(payload, fmt=out_format, target_path=target_path) + "\n"
            )
        sys.stdout.flush()

    def _daemon_call(route_path: str, body: dict[str, Any]) -> dict[str, Any]:
        import warm_daemon  # noqa: PLC0415

        st = warm_daemon.daemon_status()
        if not st.get("running"):
            warm_daemon.daemon_start()
        try:
            import async_daemon_client  # noqa: PLC0415

            return async_daemon_client.get_client().request("POST", route_path, body)
        except Exception:
            return warm_daemon.daemon_request(route_path, body)

    if cmd == "scan":
        if use_daemon:
            envelope = _daemon_call(
                "/scan",
                {
                    "path": str(Path(paths[0]).resolve()),
                    "ask": ask,
                    "budget_s": budget,
                    "approve": approve,
                    "solver": solver,
                    "retrieval_mode": retrieval_mode,
                    "auto_adapt": auto_adapt,
                    "autonomous": autonomous,
                    "parallel_waves": parallel_waves,
                    "deep": deep,
                },
            )
        elif deep:
            import deep_budget_orchestrator  # noqa: PLC0415

            envelope = deep_budget_orchestrator.run_deep_scan(
                paths[0],
                budget_s=budget if budget is not None else 10.0,
                approve=approve,
            )
        else:
            envelope = analyze(
                paths[0],
                ask,
                budget,
                approve,
                solver=solver,
                retrieval_mode=retrieval_mode,
                auto_adapt=auto_adapt,
                autonomous=autonomous,
                parallel_waves=parallel_waves,
            )
        _emit_output(envelope, target_path=paths[0])
        return EXIT.get(envelope["verdict"]["decision"], 3)

    # scan-batch
    if use_daemon:
        batch_out = _daemon_call(
            "/scan_batch",
            {
                "paths": [str(Path(p).resolve()) for p in paths],
                "ask": ask,
                "budget_s": budget,
                "approve": approve,
                "solver": solver,
                "retrieval_mode": retrieval_mode,
                "auto_adapt": auto_adapt,
                "autonomous": autonomous,
                "parallel_waves": parallel_waves,
                "correlate": correlate,
            },
        )
    else:
        batch_out = analyze_batch(
            paths,
            ask=ask,
            budget_s=budget,
            approve=approve,
            solver=solver,
            retrieval_mode=retrieval_mode,
            auto_adapt=auto_adapt,
            autonomous=autonomous,
            parallel_waves=parallel_waves,
            correlate=correlate,
        )
    _emit_output(batch_out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
