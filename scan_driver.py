"""scan_driver.py -- L1 scan driver extracted from entrypoint.py to break SCC #4.

Provides `analyze`, `analyze_batch`, persistent autonomous state management,
telemetry, and fast JSON serialization without importing CLI/daemon/router
wrappers (`entrypoint`, `warm_daemon`, `watch_daemon`, `mcp_server_stdio`,
`streaming_pipeline`, `deep_budget_orchestrator`, `universal_artifact_router`,
`datalog_poc_reasoner`).

Heavy runtime modules (`consumers`, `planner_runtime`, `router`, `tools_re`,
`models`) are imported lazily inside functions so cold `import scan_driver`
and `import entrypoint` stay fast.
"""
from __future__ import annotations

import json
import logging
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

try:
    import fast_serializer as _fast_ser
except ImportError:
    _fast_ser = None

try:
    import orjson as _orjson
except ImportError:
    _orjson = None


def _load_runtime() -> tuple[Any, Any, Any, Any]:
    """Lazily import core planner/router/model modules on first scan."""
    import consumers  # noqa: F401, PLC0415 -- registers the vertical nodes
    import planner_runtime as P  # noqa: PLC0415
    import router  # noqa: PLC0415
    import tools_re  # noqa: PLC0415
    from models import FindingsDoc  # noqa: PLC0415

    return P, router, tools_re, FindingsDoc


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
TELEMETRY = Path(tempfile.gettempdir()) / "rg_cache" / "router_queries.jsonl"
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


def _save_atomic(save_fn: Any, dest: Path) -> None:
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
        from loguru import logger  # noqa: PLC0415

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
    import consumers  # noqa: F401, PLC0415 -- ensure vertical nodes registered
    import online_adaptation as OA  # noqa: PLC0415
    import planner_runtime as P  # noqa: PLC0415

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
    import planner_runtime as P  # noqa: PLC0415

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
    P, router, tools_re, FindingsDoc = _load_runtime()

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

    from verdict import VerdictDoc, decide  # noqa: PLC0415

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

    def _merge_findings(docs: list[Any], authority: str = "format") -> Any:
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
