"""run_suite.py -- the only trustworthy way to run the suite.

Two failures this exists to prevent:
  * a test that raises before printing PASS produced an EMPTY line, which a
    `Select-String PASS` runner reported as a blank -- indistinguishable from
    success in a wall of output;
  * a test that exits non-zero but still prints PASS.

So: require exit code 0 AND exactly "PASS=True". Anything else is a failure and
is shown with its output tail.

    python run_suite.py [--workers N] [--no-cache|--all] [--only SUBSTR] [--clear-cache] [--full]
"""
import argparse
import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable
TMP = Path(tempfile.gettempdir())
CACHE_SCHEMA = "rewb.suite_cache.v1"
CACHE_PATH = TMP / "rewb_suite_cache.json"
_PY_REF_RE = re.compile(r"[A-Za-z0-9_./\\-]+\.py")
_FILE_MEMO: dict[tuple[Path, int, int], tuple[str, tuple[Path, ...]]] = {}
SAMPLES = TMP / "rg_samples"
if not SAMPLES.is_dir() and (TMP / "rgtest").is_dir():
    shutil.copytree(TMP / "rgtest", SAMPLES, dirs_exist_ok=True)
APK_DIR = TMP / "rg_apk"
APK_SAMPLE = next(
    (p for p in sorted(APK_DIR.glob("*.apk"), key=lambda x: x.stat().st_size, reverse=True)
     if p.is_file() and not p.name.startswith("config.")),
    APK_DIR / "sample.apk",
)
SAMPLE_DIR = Path(os.environ.get("REWB_SAMPLE_DIR") or HERE.parent)
REAL_PDF = next((p for p in sorted(SAMPLE_DIR.glob("*.pdf")) if p.is_file()), TMP / "rg_bench" / "sample.pdf")
PDF_SAMPLE = REAL_PDF if REAL_PDF.is_file() else (TMP / "rg_bench" / "sample.pdf")

SUITE = [
    ("verify_cache_ttl.py", []),
    ("verify_truncation.py", []),
    ("verify_approval.py", [str(APK_SAMPLE)]),
    ("verify_clean_samples.py", [str(APK_SAMPLE),
                                 str(APK_DIR / "config.mdpi.apk"),
                                 str(APK_DIR / "small.so")]),
    ("verify_determinism.py", [str(APK_SAMPLE)]),
    ("verify_ghidra_vertical.py", [str(APK_DIR / "small.so")]),
    ("verify_entrypoint.py", [str(SAMPLES / "orig.exe"), str(APK_SAMPLE),
                              str(PDF_SAMPLE)]),
    ("verify_router.py", [str(SAMPLES / "orig.exe"), str(APK_DIR / "lib.so"),
                          str(APK_SAMPLE), str(PDF_SAMPLE)]),
    ("verify_wsl.py", [str(APK_DIR / "small.so")]),
    ("verify_verdict.py", [str(SAMPLES / "orig.exe"), str(APK_SAMPLE)]),
    ("verify_fault_injection.py", [str(SAMPLES / "orig.exe"), str(APK_SAMPLE)]),
    ("verify_vertical.py", [str(SAMPLES / "orig.exe")]),
    ("verify_expansion.py", [str(SAMPLES / "packed.exe")]),
    ("verify_multigoal.py", [str(SAMPLES / "packed.exe")]),
    ("verify_schema_fault.py", [str(SAMPLES / "orig.exe")]),
    ("verify_ordered_bind.py", [str(SAMPLES / "orig.exe")]),
    ("verify_postcondition.py", [str(SAMPLES / "packed.exe")]),
    ("verify_yara.py", [str(SAMPLES / "packed.exe"), str(SAMPLES / "orig.exe")]),
    ("verify_plugin_gate.py", []),
    # P0 regressions found by measurement: price-blind fingerprint, lattice
    # mutation, dead negative cache, env overrides that never reached the
    # planner. Also locks the structural precheck (128s -> 0.05s).
    ("verify_p0_fixes.py", []),
    # Locks the price contract: derivation is monotone, off-switch works, and
    # with the flag on every measured tool is priced from its own p90.
    ("verify_cost_model.py", []),
    # Locks empirical p90 (exact ceil(0.9*n)), pure-stdlib ledger, cache/failure
    # exclusion, and p90=None refusal across planner/budget/map_elites/plugins.
    ("verify_latency_ledger.py", []),
    # Locks the packing contract: the cut sits between two MEASURED bands, and
    # the sampler never feeds zlib the same bytes twice (0.25 ratio bug).
    ("verify_packing.py", [str(SAMPLES / "packed.exe"), str(SAMPLES / "orig.exe")]),
    # Locks the plan-shape search: fixed genome order, DERIVED A* weight pole,
    # Pareto-only replacement, two identical sweeps.
    ("verify_map_elites.py", [str(SAMPLES / "orig.exe")]),
    ("typed_graph.py", []),
    # R2-R5 scaling retrieval, advanced planning, runtime healing, online adaptation, and integration.
    ("verify_retrieval_scaling.py", []),
    ("verify_advanced_planner.py", []),
    ("verify_runtime_healing.py", []),
    ("verify_online_adaptation.py", []),
    ("verify_integration_r2_r5.py", []),
    ("verify_m5_regressions.py", []),
    # Phase 3: Cold-Start Auto-Probe, machine tool onboarding, solver="pddl",
    # zero-weight bandit cost feedback, auto-speculative, and --autonomous persistence.
    ("verify_autonomous_onboarding.py", []),
    # Phase 4: Multi-layer archive/carver bridges, typed @REG.adapter traversal,
    # downstream enrichment/PDF consumers, DAG depth/lineage, and authority isolation.
    ("verify_deep_graph.py", []),
    # Phase 5: O((|H|+|V|)log|V|) hypergraph_plan, PE mapped-section vs overlay,
    # and Tier 3-4.5 selective extraction (NSIS, MSI, XAPK, .app.tar.gz->Mach-O, OLE2, PDF).
    ("verify_tier45_hypergraph.py", []),
    # Phase 6: Wave-parallel DAG execution, in-process singletons, zero-copy mmap &
    # native Rust/C++ accelerators, SIMD CAS, Tier-5 analyzers, multi-core batch, warm daemon.
    ("verify_speedups.py", []),
    # Wave 7 & Wave 8: 80-tool native/formal/forensic engines, compiled bitmask hypergraph,
    # zero-weight IG-bandit, disk-backed CAS, and exact cache invalidation.
    ("verify_wave7_wave8.py", []),
    # Wave 9: 85-tool frontier (stream carver, image polyglot, JVM bytecode, crypto
    # attribution, structured data) + HTTP/1.1 Keep-Alive warm_daemon transport.
    ("verify_wave9.py", []),
    # Wave 10: 88-tool PDF OCR bridge, Unix archive carver, Script AST/SIMD auditor,
    # and cross-file batch Campaign Correlator.
    ("verify_wave10.py", []),
    # Wave 11: 94-tool Go/Rust attribution, OLE2/MSI compound, ELF hardening,
    # recursive extraction bridges, built-in YARA-X, fast_serializer, watch_daemon.
    ("verify_wave11.py", []),
    # Wave 12: 99-tool PE Authenticode, .NET IL opcodes, Mach-O codesign, SIMD IOC,
    # Windows LNK, OASIS SARIF/STIX export, and Keep-Alive WarmDaemonClient.
    ("verify_wave12.py", []),
    # Wave 13+14: 107-tool shellcode/RTF-EML/firmware/EVTX/entropy/overlay/toolchain/PDF-active,
    # HTML dashboard, graph visualizer, YARA disk cache, and #270 Batch-Turbo.
    ("verify_wave13_14.py", []),
    # Wave 15+16: 126-tool Stage 1-3 Convergent Kill-Chain DAG, stacked bridges,
    # Signify X.509, Oletools macro deobf, Malduck config, and YARA-Forge Core.
    ("verify_wave15_16.py", []),
    # Wave 17: Breakthroughs (Counterfactual Verdicts, Supply-Chain Diff, Signed
    # Evidence Bundles) and Community Open-Source Governance Files.
    ("verify_wave17.py", []),
    # Wave 18: Z3 Formal Kill-Chain Proof, Zero-CDN Live Explorer UI, Community Plugin SDK.
    ("verify_wave18.py", []),
    # Wave 19: Zero-Buffering NDJSON Streaming, Behavioral DNA Index, Unified Regression Gate.
    ("verify_wave19.py", []),
    # Wave 20: Zero-Weight Policy-as-Code, OWASP CycloneDX 1.5 SBOM/VEX, Live Explorer UI v2.
    ("verify_wave20.py", []),
    # Wave 21: Ed25519 Signed Evidence Bundles, Prometheus 0.0.4 Live Metrics, CHANGELOG.
    ("verify_wave21.py", []),
    # Wave 22 (v1.0.0): Non-Parametric KS + Split-Conformal Drift Monitor, Docker, ARCHITECTURE.md.
    ("verify_wave22.py", []),
    # Wave 23 (v1.1.0): Pareto Frontier, Bipartite Threat Graph + Tarjan Pivots, Surgical Recalibrator.
    ("verify_wave23.py", []),
    # Wave 24 (v1.2.0): OpenAPI 3.1.0 Generator, Formal Policy Auditor, Live Explorer UI v3.
    ("verify_wave24.py", []),
    # Wave 25 (v1.3.0): Python/TS SDK Generator, ATT&CK Navigator v4.5 Rule Coverage, SLSA Repro Manifest.
    ("verify_wave25.py", []),
    # Wave 26 (v1.4.0): STIX 2.1 Exporter, DAG DOT/Mermaid Exporter, Corpus Diff Report.
    ("verify_wave26.py", []),
    # Wave 27 (v1.5.0): YARA Rule Synthesizer, in-toto v1 + DSSE PAE, Proof-Carrying Verdict Certificate.
    ("verify_wave27.py", []),
    # Wave 28 (v1.6.0): Sigma 2.0 Synthesizer, Exact SEPT/EDF Triage Scheduler, Cryptographic Transparency Log.
    ("verify_wave28.py", []),
    # Wave 29 (v1.7.0): Exact Shapley Verdict Attribution, Sigstore v0.3 OCI Bundle, Daemon Admission Guard.
    ("verify_wave29.py", []),
    # Wave 30 (v1.8.0): RFC 6962 Merkle Consistency Proofs, K8s AdmissionReview v1, GitHub PR Security Gate.
    ("verify_wave30.py", []),
    # Wave 31 (v1.9.0): Exact Banzhaf Power Index, SPDX 3.0.1 JSON-LD SBOM, 22-Route Daemon/OpenAPI Sync.
    ("verify_wave31.py", []),
    # Wave 32 (v2.0.0): Z3 Policy Equivalence Prover, MCP Stdio JSON-RPC 2.0 Server, Live Explorer UI v4.
    ("verify_wave32.py", []),
    # Wave 33 (v2.1.0): Z3 Minimal Policy Synthesizer, C2SP Signed Merkle Checkpoint, OTLP/JSON Trace Exporter.
    ("verify_wave33.py", []),
    # Wave 34 (v2.2.0): M-of-N Ed25519 Quorum Signer, DAG Critical-Path / Brent Speedup, OPA Rego v1 Compiler.
    ("verify_wave34.py", []),
    # Wave 35 (v2.3.0): AWS Cedar v4 Policy Compiler, Hardened K8s Manifest Generator, Cooperative Game Core / MWC Analyzer.
    ("verify_wave35.py", []),
    # Wave 36 (v2.4.0): K8s CEL ValidatingAdmissionPolicy Compiler, Edmonds-Karp DAG Min-Cut, Official SLSA Provenance v1.0.
    ("verify_wave36.py", []),
    # Wave 37 (v2.5.0): Multi-Target Policy Compiler Bundle, Cooper-Harvey-Kennedy Dominators, OASIS CSAF 2.0 VEX.
    ("verify_wave37.py", []),
    # Wave 38 (v2.6.0): OCSF v1.3.0 Detection Finding, Brandes Betweenness Centrality, 12-Tool MCP Stdio Server v2.
    ("verify_wave38.py", []),
    # Wave 39 (v2.7.0): Z3 SMT Policy Minimizer, Iterative Tarjan Articulation/Bridges, SARIF 2.1.0 Fingerprint Diff Gate.
    ("verify_wave39.py", []),
    # Wave 40 (v2.8.0): Algebraic Graph Spectral Analyzer, Exact Owen Coalition Value, 6-Standard Security Exchange Bundle.
    ("verify_wave40.py", []),
    # Wave 41 (v2.9.0): Directed Steiner Multi-Target Planner, Deegan-Packel MWC Power Index, Offline-Verifiable Audit Pack.
    ("verify_wave41.py", []),
    # Wave 42 (v3.0.0): Deep Multi-Branch Convergent Engine, APK Native .so/.dex Core & 24-Rule Z3 Proof.
    ("verify_wave42.py", []),
    # Wave 43 (v3.1.0): APKiD + Magika + Trivy/Syft/Quark External Deep Layers & 26/26 Z3 Proof.
    ("verify_wave43.py", []),
    # Wave 44 (v3.2.0): OCI Container Layer Scanner, Ecosystem Package Deep Scanner, SEPT Workspace Scanner & 28/28 Z3 Proof.
    ("verify_wave44.py", []),
    # Wave 45 (v3.3.0): Opengrep v2.1.0 AST SAST, Gitleaks v8.30.1 Secret Scanner & 30/30 Z3 Proof.
    ("verify_wave45.py", []),
    # Wave 46 (v3.4.0): JADX->Opengrep APK SAST Bridge, 18-Tool MCP Server v3, Unified Shapley/Counterfactual Deep Explainer.
    ("verify_wave46.py", []),
    # Wave 47 (v3.5.0): Native CFG Reachability, WASM Deep Bytecode, Signed Deep Verdict Pack & 32/32 Z3 Proof.
    ("verify_wave47.py", []),
    # Wave 48 (v3.6.0): Firmware/IoT Deep Analyzer, 25-Route Warm Daemon/OpenAPI, Live Explorer v5 9 Tabs & 34/34 Z3 Proof.
    ("verify_wave48.py", []),
    # Wave 49 (v3.7.0): Campaign Correlator Graph, PDF/OOXML Stage-2 Extractor, 25-Route SDK v2 & 36/36 Z3 Proof.
    ("verify_wave49.py", []),
    # Wave 50 (v4.0.0): Proof-Carrying Verdicts, Universal auto-deep Router, Community Health Auditor & V4 Architecture Guide.
    ("verify_wave50.py", []),
    # Wave 51 (v4.1.0): Adversarial Evasion Robustness Audit, Binary/APK Trojanization Diff, 20-Tool MCP v4 & 38/38 Z3 Proof.
    ("verify_wave51.py", []),
    # Wave 52 (v4.2.0): Unconditional 8-Layer APK Deep Core (ARM64 Disasm, JNI Bridge Tracer, Cert/C2 Extractor) & 40/40 Z3 Proof.
    ("verify_wave52.py", []),
    # Wave 53 (v4.3.0): 37.8x JADX Speedup, .init_array ARM64, Cert Mismatch, Layer 9 ADB/Frida & 42/42 Z3 Proof.
    ("verify_wave53.py", []),
    # Wave 54 (v4.4.0): 80/80 Milestone -- Complete 15-Layer Exhaustive Stack (Layers 10-15) & 48/48 Z3 Proof.
    ("verify_wave54.py", []),
    # Wave 55 (v5.0.0): MAJOR RELEASE -- 16-Branch 15-Layer Live Auto-Deep, Proc-Maps/Frida, 24 MCP Tools & 48/48 Z3.
    ("verify_wave55.py", []),
    # Wave 56 (v5.1.0): 50/50 Z3 Milestone, Live Explorer v6 (10 Tabs) & 28 OpenAPI 3.1.0 Routes.
    ("verify_wave56.py", []),
    # Wave 57 (v5.2.0): Web/URL/Domain/IP Surface, Network Auto-Deep, 52/52 Z3 & AST-Cached Fast Suite.
    ("verify_wave57.py", []),
]

# Slow, data-dependent, or environment-dependent checks. Not part of the commit
# gate: they answer "is the graph still healthy", not "does the code still work".
FULL_SUITE = [
    # 17s: one planner call per (seed domain x target). Its whole point is to
    # re-derive expectations from REG, so it belongs with the slow checks.
    ("verify_graph_oracle.py", []),
    ("bench_limits.py", [str(SAMPLES / "orig.exe"), str(APK_SAMPLE),
                         str(APK_DIR / "small.so")]),
    ("bench_tools.py", [str(SAMPLES / "packed.exe"), str(SAMPLES / "orig.exe"),
                        str(APK_SAMPLE), str(APK_DIR / "lib.so")]),
]


def default_workers() -> int:
    return max(4, min(12, os.cpu_count() or 4))


def _resolve_cache_path(path: Path | None = None) -> Path:
    if path is not None:
        return Path(path)
    override = os.environ.get("REWB_SUITE_CACHE")
    return Path(override) if override else CACHE_PATH


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _resolve_module(mod_name: str, base_dir: Path, root_res: Path) -> Path | None:
    if not mod_name:
        return None
    parts = [p for p in mod_name.split(".") if p]
    if not parts:
        return None
    for cand in (
        base_dir.joinpath(*parts).with_suffix(".py"),
        base_dir.joinpath(*parts, "__init__.py"),
    ):
        if os.path.isfile(cand):
            res = cand.resolve()
            if _is_within(res, root_res):
                return res
    return None


def _scan_py_file(resolved: Path, root_res: Path) -> tuple[str, tuple[Path, ...]]:
    st = os.stat(resolved)
    key = (resolved, st.st_mtime_ns, st.st_size)
    cached = _FILE_MEMO.get(key)
    if cached is not None:
        return cached

    raw = resolved.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    deps: set[Path] = set()
    try:
        tree = ast.parse(raw.decode("utf-8", errors="replace"), filename=str(resolved))
    except SyntaxError:
        result = (digest, ())
        _FILE_MEMO[key] = result
        return result

    parent = resolved.parent
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                hit = _resolve_module(alias.name, root_res, root_res)
                if hit:
                    deps.add(hit)
        elif isinstance(node, ast.ImportFrom):
            base_dir = parent
            if node.level > 1:
                for _ in range(node.level - 1):
                    base_dir = base_dir.parent
            elif node.level == 0:
                base_dir = root_res
            mod = node.module or ""
            if mod:
                hit = _resolve_module(mod, base_dir, root_res)
                if hit:
                    deps.add(hit)
            for alias in node.names:
                if alias.name == "*":
                    continue
                sub = f"{mod}.{alias.name}" if mod else alias.name
                hit = _resolve_module(sub, base_dir, root_res)
                if hit:
                    deps.add(hit)
        elif isinstance(node, ast.Call):
            fn = node.func
            fn_name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if fn_name in {"import_module", "__import__"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    hit = _resolve_module(arg0.value, root_res, root_res)
                    if hit:
                        deps.add(hit)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and ".py" in node.value:
            for match in _PY_REF_RE.findall(node.value):
                rel = match.replace("\\", "/").lstrip("./")
                for base in (root_res, parent):
                    cand = base / rel
                    if os.path.isfile(cand):
                        res = cand.resolve()
                        if _is_within(res, root_res):
                            deps.add(res)
                            break

    deps.discard(resolved)
    result = (digest, tuple(sorted(deps)))
    _FILE_MEMO[key] = result
    return result


def collect_local_deps(entry_path: Path, root: Path = HERE) -> list[Path]:
    """Return sorted transitive local .py dependency closure (including entry_path)."""
    resolved = entry_path.resolve()
    if not os.path.isfile(resolved):
        return []
    root_res = root.resolve()
    seen: set[Path] = {resolved}
    stack = [resolved]
    while stack:
        cur = stack.pop()
        _, direct = _scan_py_file(cur, root_res)
        for dep in direct:
            if dep not in seen:
                seen.add(dep)
                stack.append(dep)
    return sorted(seen)


def compute_check_hash(name: str, args: list[str], *, root: Path = HERE) -> str:
    """Compute SHA-256 over check script, transitive local .py closure, args, run_suite.py, and Python version."""
    h = hashlib.sha256()
    h.update(f"py:{sys.version}\0".encode())
    root_res = root.resolve()
    runner_path = Path(__file__).resolve()
    if os.path.isfile(runner_path):
        runner_digest, _ = _scan_py_file(runner_path, root_res)
        h.update(f"runner:{runner_digest}\0".encode())
    h.update(f"check:{name}\0".encode())
    for arg in args:
        h.update(f"arg:{arg}\0".encode())
    target = root_res / name
    if not os.path.isfile(target):
        h.update(b"MISSING\0")
        return h.hexdigest()
    for dep in collect_local_deps(target, root_res):
        dep_digest, _ = _scan_py_file(dep, root_res)
        rel = dep.relative_to(root_res).as_posix()
        h.update(f"file:{rel}:{dep_digest}\0".encode())
    return h.hexdigest()


def load_cache(path: Path | None = None) -> dict:
    p = _resolve_cache_path(path)
    if not p.is_file():
        return {"schema": CACHE_SCHEMA, "entries": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("schema") == CACHE_SCHEMA and isinstance(data.get("entries"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"schema": CACHE_SCHEMA, "entries": {}}


def save_cache(data: dict, path: Path | None = None) -> None:
    p = _resolve_cache_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".rewb_suite_cache_", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
        os.replace(tmp_name, p)
    except OSError:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass


def clear_cache(path: Path | None = None) -> bool:
    p = _resolve_cache_path(path)
    if p.is_file():
        p.unlink()
        return True
    return False


def _run_one(
    name: str,
    args: list[str],
    env: dict[str, str] | None = None,
    *,
    cache_entries: dict[str, dict] | None = None,
    use_cache: bool = True,
) -> dict:
    target = HERE / name
    if not target.exists():
        return {"check": name, "status": "MISSING", "detail": "", "cached": False}

    digest = compute_check_hash(name, args, root=HERE)
    if use_cache and cache_entries is not None:
        entry = cache_entries.get(name)
        if isinstance(entry, dict) and entry.get("hash") == digest:
            return {
                "check": name,
                "status": "PASS",
                "exit": 0,
                "detail": "[CACHED]",
                "cached": True,
                "hash": digest,
            }

    check_env = dict(env or os.environ)
    sub_tmp: tempfile.TemporaryDirectory[str] | None = None
    if "REWB_LATENCY_LEDGER" not in check_env or "REWB_STATE_DIR" not in check_env:
        sub_tmp = tempfile.TemporaryDirectory(prefix=f"rg_chk_{target.stem}_")
        if "REWB_LATENCY_LEDGER" not in check_env and "REWB_COST__LEDGER_PATH" not in check_env:
            isolated = Path(sub_tmp.name) / "latency_ledger.jsonl"
            committed = HERE / "latency_ledger.jsonl"
            if committed.is_file():
                shutil.copy2(committed, isolated)
            check_env["REWB_LATENCY_LEDGER"] = str(isolated)
        if "REWB_STATE_DIR" not in check_env:
            state_tmp = Path(sub_tmp.name) / "state"
            state_tmp.mkdir(parents=True, exist_ok=True)
            check_env["REWB_STATE_DIR"] = str(state_tmp)
    try:
        run = subprocess.run(
            [PY, str(target), *args], capture_output=True, text=True,
            encoding="utf-8", cwd=HERE, env=check_env, timeout=3600,
        )
    finally:
        if sub_tmp is not None:
            sub_tmp.cleanup()
    stdout = run.stdout or ""
    tail = [line for line in stdout.strip().splitlines() if line.strip()][-1:] or [""]
    ok = run.returncode == 0 and "PASS=True" in stdout
    if name == "typed_graph.py":  # self-check prints "ok", not PASS=
        ok = run.returncode == 0 and "ok " in stdout
    return {
        "check": name,
        "status": "PASS" if ok else "FAIL",
        "exit": run.returncode,
        "detail": tail[0][:110] if tail else "(no output)",
        "cached": False,
        "hash": digest,
    }


def _report(rows: list[dict], *, elapsed_s: float | None = None) -> int:
    if not rows:
        print("0/0 passed")
        return 1
    width = max(len(row["check"]) for row in rows)
    for row in rows:
        print(f"{row['check']:<{width}}  {row['status']:<5} exit={row.get('exit')}  {row['detail']}")
    failed = [row for row in rows if row["status"] != "PASS"]
    cached_n = sum(1 for row in rows if row.get("cached"))
    ran_n = len(rows) - cached_n
    extra = f" ({cached_n} cached, {ran_n} ran"
    if elapsed_s is not None:
        extra += f", {elapsed_s:.2f}s"
    extra += ")"
    print(f"\n{len(rows) - len(failed)}/{len(rows)} passed{extra}")
    if failed:
        print(json.dumps(failed, indent=2, ensure_ascii=False))
    return 1 if failed else 0


def _parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run the tool-graph verification suite with AST-closure SHA-256 caching.")
    ap.add_argument("--full", action="store_true", help="Also run slow FULL_SUITE checks.")
    ap.add_argument("--workers", type=int, default=None, help="Parallel worker count (default: max(4, min(12, cpu_count))).")
    ap.add_argument("--no-cache", action="store_true", help="Ignore AST-closure cache and execute all selected checks.")
    ap.add_argument("--all", dest="run_all", action="store_true", help="Alias for --no-cache.")
    ap.add_argument("--only", type=str, default=None, help="Run only checks whose filename contains this substring.")
    ap.add_argument("--clear-cache", action="store_true", help="Delete the suite cache file in TMP.")
    return ap.parse_args(argv)


def main(argv: list[str]) -> int:
    opts = _parse_args(argv)
    if opts.clear_cache:
        removed = clear_cache()
        if not (opts.only or opts.full or opts.no_cache or opts.run_all or opts.workers is not None):
            print(f"cache cleared ({'removed' if removed else 'absent'}): {_resolve_cache_path()}")
            return 0

    use_cache = not (opts.no_cache or opts.run_all)
    cache_data = load_cache()
    cache_entries: dict[str, dict] = cache_data.setdefault("entries", {})

    selected = list(SUITE)
    if opts.only:
        needle = opts.only.lower()
        selected = [(n, a) for n, a in SUITE if needle in n.lower()]
        if not selected:
            print(f"No suite checks match --only {opts.only!r}")
            return 1

    # Each check gets its own isolated temp REWB_LATENCY_LEDGER + REWB_STATE_DIR
    # inside _run_one so parallel execution never pollutes live state or races.
    base_env = dict(os.environ)
    workers = max(1, opts.workers) if opts.workers is not None else default_workers()
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        rows = list(
            pool.map(
                lambda item: _run_one(
                    item[0],
                    item[1],
                    env=base_env,
                    cache_entries=cache_entries,
                    use_cache=use_cache,
                ),
                selected,
            )
        )

    cache_dirty = False
    for row in rows:
        name = row["check"]
        digest = row.get("hash")
        if row["status"] == "PASS" and digest and not row.get("cached"):
            cache_entries[name] = {"hash": digest}
            cache_dirty = True
        elif row["status"] != "PASS" and name in cache_entries:
            del cache_entries[name]
            cache_dirty = True
    if cache_dirty:
        save_cache(cache_data)

    elapsed_s = time.perf_counter() - t0
    if opts.full:
        print("--- fast suite ---")
        _report(rows, elapsed_s=elapsed_s)
        print("\n--- full (benchmarks) ---")
        t1 = time.perf_counter()
        bench_rows = [
            _run_one(name, args, env=base_env, cache_entries=None, use_cache=False)
            for name, args in FULL_SUITE
        ]
        rows += bench_rows
        return _report(rows, elapsed_s=elapsed_s + (time.perf_counter() - t1))
    return _report(rows, elapsed_s=elapsed_s)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
