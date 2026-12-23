"""run_suite.py -- the only trustworthy way to run the suite.

Two failures this exists to prevent:
  * a test that raises before printing PASS produced an EMPTY line, which a
    `Select-String PASS` runner reported as a blank -- indistinguishable from
    success in a wall of output;
  * a test that exits non-zero but still prints PASS.

Require exit code 0 and one PASS marker. Report SKIP separately, never as PASS.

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

from ci_runner import CI_CHECKS, classify_result

HERE = Path(__file__).resolve().parent
PY = sys.executable
TMP = Path(tempfile.gettempdir())
CACHE_SCHEMA = "rewb.suite_cache.v2"
CACHE_PATH = TMP / "rewb_suite_cache.json"
_PY_REF_RE = re.compile(r"[A-Za-z0-9_./\\-]+\.py")
_SKIP_DIRS = frozenset({
    ".git", "__pycache__", "vendor", ".rewb_state", ".venv", "venv",
    "node_modules", "_twins", "build", "dist", ".ruff_cache", ".mypy_cache",
})
_EXTRA_DYNAMIC_DEPS: dict[str, tuple[str, ...]] = {
    # These checks invoke the local runner by substring, not by filename.
    "verify_wave57.py": ("verify_cache_ttl.py",),
    "verify_wave58.py": ("verify_cache_ttl.py",),
    "verify_wave61.py": ("verify_cache_ttl.py", "suite_xdist_plugin.py"),
    "plugin_loader.py": ("inproc_tools.py",),
    "workspace_sept_deep_scanner.py": (
        "magika_content_verifier.py",
        "package_ecosystem_deep_scanner.py",
        "oci_container_layer_scanner.py",
        "apk_native_so_analyzer.py",
    ),
    "warm_daemon.py": ("inproc_tools.py", "native_accelerators.py", "yara_builtin_rules.py"),
    "content_cas.py": ("models.py", "domain_types.py"),
    "online_adaptation.py": ("models.py", "domain_types.py"),
}
# Keep the runtime inputs in sync with setup.runtime_assets().
_SHARED_CONFIG_FILES: tuple[str, ...] = (
    "ci_runner.py",
    "rewb_config.toml",
    "pyproject.toml",
    "latency_ledger.jsonl",
    "tool_manifest.json",
    "rules/declarative_formats.toml",
)
_SHARED_CONFIG_GLOBS: tuple[tuple[str, str], ...] = (
    ("plugins", "*.toml"),
    ("plugins/packs", "*/*.toml"),
    ("plugins/packs", "*/*.py"),
    ("rules/yara", "*.yar"),
    ("integrations", "*"),
)
_file_ast_cache: dict[str, dict] = {}
_file_hash_cache: dict[Path, str] = {}
# These checks discover samples outside the checkout that aren't in argv.
# Always rerun rather than guessing which file (including fallbacks) they used.
_DISCOVERS_SAMPLES = frozenset({
    "verify_p0_fixes.py", "verify_integration_r2_r5.py", "verify_m5_regressions.py",
    "verify_autonomous_onboarding.py", "verify_deep_graph.py", "verify_tier45_hypergraph.py",
    "verify_speedups.py", "verify_wave7_wave8.py", "verify_wave13_14.py", "verify_wave15_16.py",
    *(f"verify_wave{i}.py" for i in (*range(9, 13), *range(17, 22))),
})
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
    ("verify_determinism.py", [str(APK_SAMPLE)] if APK_SAMPLE.is_file() else []),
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
    # Wave 58 (v5.3.0): 26-Tool MCP v6, 30-Route OpenAPI, Explorer v7 (11 Tabs), Subfinder/Dnsx, Memoized Suite & 54/54 Z3.
    ("verify_wave58.py", []),
    # Wave 59 (v5.4.0): 85/85 Milestone -- tlsx v1.5.0, katana v1.9.0, ripgrep 16.0.0 AVX2, SUITE-Append-Safe AST Cache & 56/56 Z3.
    ("verify_wave59.py", []),
    # Wave 60 (v5.5.0): IaC/CI-CD Supply-Chain Surface, Rust fd Walker, 58/58 Z3 & 86/86 Fast-Cached Suite.
    ("verify_wave60.py", []),
    # Wave 61 (v5.6.0): 60/60 Z3 Milestone, suite_xdist_plugin + LPT Scheduling, 27-Tool MCP & 31-Route OpenAPI.
    ("verify_wave61.py", []),
    # Wave 62 (v5.7.0): AI/ML Model Supply-Chain Surface, Explorer v8 (12 Tabs), 62/62 Z3 & 88/88 Suite.
    ("verify_wave62.py", []),
    # Wave 63 (v5.8.0): Smart Contract/EVM Surface, 28-Tool MCP, 32-Route OpenAPI, 64/64 Z3 & 89/89 Suite.
    ("verify_wave63.py", []),
    # Wave 64 (v6.0.0): MAJOR RELEASE -- 90/90 Milestone, 30-Tool MCP, 34-Route OpenAPI & SDK v3, 66/66 Z3 & V6 Omni Architecture.
    ("verify_wave64.py", []),
    # Wave 65 (v6.1.0): Email/Phishing Forensics Surface, 68/68 Z3 & 91/91 Suite.
    ("verify_wave65.py", []),
    # Wave 66 (v6.2.0): Hardening Wave -- All 6 P0 + 14 P1 Fixes, Permanent fusion_parity Gate #6 & 92/92 Suite.
    ("verify_wave66.py", []),
    # Wave 67 (v6.3.0): Cross-OS setup-tools, Pinned SHA-256 tool_manifest.json, ci_runner.py & 93/93 Suite.
    ("verify_wave67.py", []),
    # Wave 68 (v7.0.0): MAJOR ARCHITECTURE -- 5-Primitive Universal Decomposition Engine, 72/72 Z3 & 94/94 Suite.
    ("verify_wave68.py", []),
    # Wheel/build installs must carry runtime assets (ledger, config, rules, plugins, integrations).
    ("verify_wheel_assets.py", []),
    # Findings bridge + non-APK input families (URL/domain/IP/live-ref/scripts/docs/email/RTF/pkg/workspace).
    ("verify_findings_model_bridge.py", []),
    ("verify_input_families.py", []),
    ("verify_pkg_archive_extended.py", []),
    ("verify_script_workspace_extended.py", []),
    ("verify_adversarial_edge_cases.py", []),
    ("verify_doc_script_web_extended.py", []),
]

# Slow, data-dependent, or environment-dependent checks. Not part of the commit
# gate: they answer "is the graph still healthy", not "does the code still work".
FULL_SUITE = [
    # One planner call per (seed domain x target). Its whole point is to
    # re-derive expectations from REG, so it belongs with the slow checks.
    ("verify_graph_oracle.py", []),
    ("verify_multiseed.py", [str(SAMPLES / "orig.exe")] if (SAMPLES / "orig.exe").is_file() else []),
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


def _index_local_py(root_res: Path) -> set[str]:
    found: set[str] = set()
    root_str = str(root_res)
    for dirpath, dirnames, filenames in os.walk(root_str):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        rel_dir = os.path.relpath(dirpath, root_str)
        prefix = "" if rel_dir == "." else rel_dir.replace("\\", "/") + "/"
        for fn in filenames:
            if fn.endswith(".py"):
                found.add(prefix + fn)
    return found


def _extract_ast_refs(raw: bytes, filename: str) -> dict:
    imports: set[str] = set()
    from_imports: list[list] = []
    py_refs: set[str] = set()
    try:
        tree = ast.parse(raw.decode("utf-8", errors="replace"), filename=filename)
    except SyntaxError:
        return {"imports": [], "from_imports": [], "py_refs": []}

    # A package's PEP 562 exports are lazy, not imports of every child module.
    lazy_calls = {
        call for stmt in tree.body if isinstance(stmt, ast.FunctionDef) and stmt.name == "__getattr__"
        for call in ast.walk(stmt) if isinstance(call, ast.Call)
    }
    lazy_imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            names = [a.name for a in node.names if a.name != "*"]
            from_imports.append([node.level, node.module or "", names])
        elif isinstance(node, ast.Call):
            fn = node.func
            fn_name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            if fn_name in {"import_module", "__import__"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    (lazy_imports if node in lazy_calls else imports).add(arg0.value)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and _PY_REF_RE.fullmatch(node.value):
            py_refs.add(node.value.replace("\\", "/").lstrip("./"))

    return {
        "imports": sorted(imports),
        "lazy_imports": sorted(lazy_imports),
        "from_imports": from_imports,
        "py_refs": sorted(py_refs),
    }


def _resolve_mod_rel(mod_name: str, base_rel: str, local_py: set[str]) -> str | None:
    if not mod_name:
        return None
    parts = [p for p in mod_name.split(".") if p]
    if not parts:
        return None
    rel_stem = "/".join(parts)
    prefix = f"{base_rel}/" if base_rel else ""
    if not base_rel and parts[0] == "toolgraph_sec":
        prefix = "src/"
    for cand in (f"{prefix}{rel_stem}.py", f"{prefix}{rel_stem}/__init__.py"):
        if cand in local_py:
            return cand
    return None


def _read_file_hash(abs_path: Path, run_hashes: dict[Path, str] | None) -> tuple[str, bytes | None]:
    if run_hashes is not None:
        cached = run_hashes.get(abs_path)
        if cached is not None:
            return cached, None
    raw = abs_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if run_hashes is not None:
        run_hashes[abs_path] = digest
    return digest, raw


def _cached_refs(
    abs_path: Path, run_hashes: dict[Path, str] | None, ast_dirty: list[bool] | None,
) -> tuple[str, dict]:
    digest, raw = _read_file_hash(abs_path, run_hashes)
    refs = _file_ast_cache.get(digest)
    if refs is None:
        if raw is None:
            raw = abs_path.read_bytes()
        refs = _extract_ast_refs(raw, str(abs_path))
        _file_ast_cache[digest] = refs
        if ast_dirty is not None:
            ast_dirty[0] = True
    return digest, refs


def _direct_deps_rel(
    rel_path: str,
    root_res: Path,
    local_py: set[str],
    run_hashes: dict[Path, str] | None,
    ast_dirty: list[bool] | None = None,
) -> tuple[str, list[str]]:
    digest, refs = _cached_refs(root_res / rel_path, run_hashes, ast_dirty)

    parent_rel = rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""
    parent_parts = parent_rel.split("/") if parent_rel else []
    deps: set[str] = set()

    imports = list(refs.get("imports", ()))
    if not rel_path.endswith("/__init__.py"):
        imports.extend(refs.get("lazy_imports", ()))
    for mod in imports:
        hit = _resolve_mod_rel(mod, "", local_py)
        if hit:
            deps.add(hit)

    for level, mod, names in refs.get("from_imports", ()):
        if level == 0:
            base_rel = ""
        else:
            up = level - 1
            if up > len(parent_parts):
                continue
            base_rel = "/".join(parent_parts[: len(parent_parts) - up])
        if mod:
            hit = _resolve_mod_rel(mod, base_rel, local_py)
            if hit:
                deps.add(hit)
        for name in names:
            sub = f"{mod}.{name}" if mod else name
            hit = _resolve_mod_rel(sub, base_rel, local_py)
            if hit:
                deps.add(hit)

    # Explicit package imports may use its lazy API. Implicit parents below
    # still contribute their source and ordinary imports, not all exports.
    for dep in tuple(deps):
        if dep.endswith("/__init__.py"):
            _, package = _cached_refs(root_res / dep, run_hashes, ast_dirty)
            for mod in package.get("lazy_imports", ()):
                hit = _resolve_mod_rel(mod, "", local_py)
                if hit:
                    deps.add(hit)

    # These files list scripts as registry entries or exclusions, not inputs.
    registry = rel_path in {"ci_runner.py", "run_suite.py", "setup.py", "src/toolgraph_sec/tools/plugin_loader.py"}
    for ref in () if registry else refs.get("py_refs", ()):
        if ref in local_py:
            deps.add(ref)
        elif parent_rel:
            cand = f"{parent_rel}/{ref}"
            if cand in local_py:
                deps.add(cand)

    for extra in _EXTRA_DYNAMIC_DEPS.get(rel_path, ()):
        if extra in local_py:
            deps.add(extra)

    # Importing a package module also executes its parent initializers.
    for dep in tuple(deps):
        if dep.startswith("src/toolgraph_sec/"):
            for parent in Path(dep).parents:
                init = (parent / "__init__.py").as_posix()
                if init in local_py:
                    deps.add(init)
    deps.discard(rel_path)
    return digest, sorted(deps)


def collect_local_deps(
    entry_path: Path,
    root: Path = HERE,
    *,
    _local_py: set[str] | None = None,
    _run_hashes: dict[Path, str] | None = None,
    _ast_dirty: list[bool] | None = None,
) -> list[Path]:
    """Return sorted transitive local .py dependency closure (including entry_path)."""
    resolved = entry_path.resolve()
    if not os.path.isfile(resolved):
        return []
    root_res = root.resolve()
    try:
        entry_rel = resolved.relative_to(root_res).as_posix()
    except ValueError:
        return [resolved]
    local_py = _local_py if _local_py is not None else _index_local_py(root_res)
    local_py = local_py | {entry_rel}
    seen: set[str] = {entry_rel}
    stack = [entry_rel]
    while stack:
        cur = stack.pop()
        _, direct = _direct_deps_rel(cur, root_res, local_py, _run_hashes, _ast_dirty)
        for dep in direct:
            if dep not in seen:
                seen.add(dep)
                stack.append(dep)
    return sorted(root_res / rel for rel in seen)


_RUNNER_IGNORED_ASSIGNS = frozenset({"SUITE", "FULL_SUITE"})


def compute_runner_logic_hash(runner_path: Path | None = None) -> str:
    """Hash run_suite.py AST excluding top-level SUITE / FULL_SUITE assignments.

    Appending new verify_wave*.py checks to SUITE or FULL_SUITE leaves this
    fingerprint unchanged so unrelated cached checks stay [CACHED].
    """
    p = Path(runner_path).resolve() if runner_path is not None else Path(__file__).resolve()
    raw = p.read_bytes()
    try:
        tree = ast.parse(raw.decode("utf-8", errors="replace"), filename=str(p))
    except SyntaxError:
        return hashlib.sha256(raw).hexdigest()

    filtered = []
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and stmt.targets and all(
            isinstance(t, ast.Name) and t.id in _RUNNER_IGNORED_ASSIGNS for t in stmt.targets
        ):
            continue
        if (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and stmt.target.id in _RUNNER_IGNORED_ASSIGNS
        ):
            continue
        filtered.append(stmt)
    dumped = ast.dump(ast.Module(body=filtered, type_ignores=[]), include_attributes=False)
    return hashlib.sha256(dumped.encode()).hexdigest()


def compute_shared_inputs_hash(root: Path = HERE) -> str:
    """Hash shared config/data files and REWB_* env vars (excluding REWB_SUITE_CACHE)."""
    root_res = root.resolve()
    h = hashlib.sha256()
    for rel in _SHARED_CONFIG_FILES:
        p = root_res / rel
        if p.is_file():
            h.update(f"cfg:{rel}:{hashlib.sha256(p.read_bytes()).hexdigest()}\0".encode())
    for sub_dir, pattern in _SHARED_CONFIG_GLOBS:
        d = root_res / sub_dir
        if d.is_dir():
            for p in sorted(d.glob(pattern)):
                if p.is_file():
                    rel = p.relative_to(root_res).as_posix()
                    h.update(f"cfg:{rel}:{hashlib.sha256(p.read_bytes()).hexdigest()}\0".encode())
    for item in sorted(
        f"{k}={v}" for k, v in os.environ.items() if k.startswith("REWB_") and k != "REWB_SUITE_CACHE"
    ):
        h.update(f"env:{item}\0".encode())
    return h.hexdigest()


def compute_check_hash(
    name: str,
    args: list[str],
    *,
    root: Path = HERE,
    _local_py: set[str] | None = None,
    _run_hashes: dict[Path, str] | None = None,
    _runner_digest: str | None = None,
    _shared_digest: str | None = None,
    _ast_dirty: list[bool] | None = None,
    _fixture_hashes: dict[Path, bytes] | None = None,
) -> str:
    """Compute SHA-256 over check script, transitive local .py closure, shared config/env, args, runner AST logic, and Python version."""
    h = hashlib.sha256()
    h.update(f"py:{sys.version}\0".encode())
    root_res = root.resolve()
    if _runner_digest is not None:
        h.update(f"runner:{_runner_digest}\0".encode())
    else:
        runner_path = Path(__file__).resolve()
        if os.path.isfile(runner_path):
            runner_digest = compute_runner_logic_hash(runner_path)
            h.update(f"runner:{runner_digest}\0".encode())
    shared_digest = _shared_digest if _shared_digest is not None else compute_shared_inputs_hash(root_res)
    h.update(f"shared:{shared_digest}\0".encode())
    h.update(f"check:{name}\0".encode())
    if name == "verify_wave67.py":
        # The self-check needs every registered file to exist, not its contents.
        for script in CI_CHECKS:
            if not (root_res / script).is_file():
                h.update(f"missing:{script}\0".encode())
    for arg in args:
        h.update(f"arg:{arg}\0".encode())
        fixture = root_res / arg
        if fixture.is_file():
            if _fixture_hashes is None:
                _fixture_hashes = {}
            if fixture not in _fixture_hashes:
                with fixture.open("rb") as stream:
                    _fixture_hashes[fixture] = hashlib.file_digest(stream, "sha256").digest()
            h.update(_fixture_hashes[fixture])
    target = root_res / name
    if not os.path.isfile(target):
        h.update(b"MISSING\0")
        return h.hexdigest()

    local_py = _local_py if _local_py is not None else _index_local_py(root_res)
    entry_rel = target.relative_to(root_res).as_posix()
    if entry_rel not in local_py:
        local_py = local_py | {entry_rel}

    seen_digests: dict[str, str] = {}
    stack = [entry_rel]
    while stack:
        cur = stack.pop()
        if cur in seen_digests:
            continue
        dep_digest, direct = _direct_deps_rel(cur, root_res, local_py, _run_hashes, _ast_dirty)
        seen_digests[cur] = dep_digest
        for dep in direct:
            if dep not in seen_digests:
                stack.append(dep)

    for rel in sorted(seen_digests):
        h.update(f"file:{rel}:{seen_digests[rel]}\0".encode())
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
    precomputed_hash: str | None = None,
) -> dict:
    target = HERE / name
    if not target.exists():
        return {"check": name, "status": "MISSING", "detail": "", "cached": False}

    check_env = dict(env or os.environ)
    sub_tmp: tempfile.TemporaryDirectory[str] | None = None
    # A caller-set REWB_LATENCY_LEDGER pointing at a fresh temp path used to
    # skip seeding: every check then saw an empty ledger, priced zero tools and
    # failed with plan.infeasible. Seed any missing/empty ledger, keep a real one.
    ledger_setting = (
        check_env.get("REWB_LATENCY_LEDGER") or check_env.get("REWB_COST__LEDGER_PATH")
    )
    ledger_ready = False
    if ledger_setting:
        ledger_candidate = Path(ledger_setting)
        if not ledger_candidate.is_absolute():
            ledger_candidate = HERE / ledger_candidate
        ledger_ready = (
            ledger_candidate.is_file() and ledger_candidate.stat().st_size > 0
        )
    if not ledger_ready or "REWB_STATE_DIR" not in check_env:
        sub_tmp = tempfile.TemporaryDirectory(prefix=f"rg_chk_{target.stem}_")
        if not ledger_ready:
            isolated = Path(sub_tmp.name) / "latency_ledger.jsonl"
            committed = HERE / "latency_ledger.jsonl"
            if committed.is_file():
                shutil.copy2(committed, isolated)
            check_env["REWB_LATENCY_LEDGER"] = str(isolated)
        if "REWB_STATE_DIR" not in check_env:
            state_tmp = Path(sub_tmp.name) / "state"
            state_tmp.mkdir(parents=True, exist_ok=True)
            check_env["REWB_STATE_DIR"] = str(state_tmp)
    t_run = time.perf_counter()
    try:
        run = subprocess.run(
            [PY, str(target), *args], capture_output=True, text=True,
            encoding="utf-8", cwd=HERE, env=check_env, timeout=3600,
        )
    finally:
        if sub_tmp is not None:
            sub_tmp.cleanup()
    run_elapsed_s = round(time.perf_counter() - t_run, 4)
    stdout = run.stdout or ""
    tail = [line for line in stdout.strip().splitlines() if line.strip()][-1:] or [""]
    status = classify_result(run.returncode, stdout)
    if name == "typed_graph.py":  # self-check prints "ok", not PASS=
        status = "PASS" if run.returncode == 0 and "ok " in stdout else "FAIL"
    return {
        "check": name,
        "status": status,
        "exit": run.returncode,
        "detail": tail[0][:110] if tail else "(no output)",
        "cached": False,
        "hash": precomputed_hash,
        "elapsed_s": run_elapsed_s,
    }


def sort_lpt(
    items: list[tuple[int, str, list[str], str]],
    cache_entries: dict[str, dict],
) -> list[tuple[int, str, list[str], str]]:
    """Order uncached checks Longest-Processing-Time-First using cached elapsed_s."""
    def _prior_s(item: tuple[int, str, list[str], str]) -> tuple[float, int]:
        entry = cache_entries.get(item[1])
        prior = float(entry.get("elapsed_s", 0.0)) if isinstance(entry, dict) else 0.0
        return (-prior, item[0])

    return sorted(items, key=_prior_s)


def _report(rows: list[dict], *, elapsed_s: float | None = None) -> int:
    if not rows:
        print("0/0 passed")
        return 1
    width = max(len(row["check"]) for row in rows)
    for row in rows:
        print(f"{row['check']:<{width}}  {row['status']:<5} exit={row.get('exit')}  {row['detail']}")
    failed = [row for row in rows if row["status"] not in ("PASS", "SKIP")]
    skipped = sum(row["status"] == "SKIP" for row in rows)
    cached_n = sum(1 for row in rows if row.get("cached"))
    ran_n = len(rows) - cached_n
    extra = f" ({cached_n} cached, {ran_n} ran"
    if elapsed_s is not None:
        extra += f", {elapsed_s:.2f}s"
    extra += ")"
    print(f"\n{len(rows) - len(failed) - skipped}/{len(rows)} passed, {skipped} skipped{extra}")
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
    ap.add_argument("--xdist", action="store_true", help="Run selected checks via pytest -p suite_xdist_plugin -n auto.")
    return ap.parse_args(argv)


def main(argv: list[str]) -> int:
    opts = _parse_args(argv)
    if opts.clear_cache:
        removed = clear_cache()
        if not (opts.only or opts.full or opts.no_cache or opts.run_all or opts.xdist or opts.workers is not None):
            print(f"cache cleared ({'removed' if removed else 'absent'}): {_resolve_cache_path()}")
            return 0

    selected = list(SUITE)
    if opts.only:
        needle = opts.only.lower()
        selected = [(n, a) for n, a in SUITE if needle in n.lower()]
        if not selected:
            print(f"No suite checks match --only {opts.only!r}")
            return 1

    if opts.xdist:
        n_workers = str(max(1, opts.workers)) if opts.workers is not None else "auto"
        xdist_env = dict(os.environ)
        xdist_env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        cmd = [
            PY, "-m", "pytest", "-p", "xdist", "-p", "suite_xdist_plugin",
            "-n", n_workers,
            *[str(HERE / n) for n, _ in selected],
        ]
        return subprocess.run(cmd, cwd=HERE, env=xdist_env).returncode

    use_cache = not (opts.no_cache or opts.run_all)
    cache_data = load_cache()
    cache_entries: dict[str, dict] = cache_data.setdefault("entries", {})
    persisted_ast = cache_data.get("file_ast")
    if isinstance(persisted_ast, dict):
        _file_ast_cache.update(persisted_ast)

    # Pre-compute all AST-closure SHA-256 digests once on the main thread using
    # per-run _file_hash_cache + content-addressed _file_ast_cache (zero 12-thread
    # GIL contention and zero redundant file reads or ast.parse calls).
    t0 = time.perf_counter()
    _file_hash_cache.clear()
    local_py = _index_local_py(HERE)
    runner_digest = compute_runner_logic_hash(Path(__file__).resolve())
    shared_digest = compute_shared_inputs_hash(HERE)
    ast_dirty = [False]
    fixture_hashes: dict[Path, bytes] = {}
    digests = [
        "" if n in _DISCOVERS_SAMPLES else compute_check_hash(
            n,
            a,
            root=HERE,
            _local_py=local_py,
            _run_hashes=_file_hash_cache,
            _runner_digest=runner_digest,
            _shared_digest=shared_digest,
            _ast_dirty=ast_dirty,
            _fixture_hashes=fixture_hashes,
        )
        for n, a in selected
    ]

    # Fast path: split cached hits from checks that actually need subprocesses.
    rows: list[dict | None] = [None] * len(selected)
    to_run: list[tuple[int, str, list[str], str]] = []
    for idx, ((name, args), digest) in enumerate(zip(selected, digests, strict=True)):
        entry = cache_entries.get(name) if use_cache and digest else None
        if isinstance(entry, dict) and entry.get("hash") == digest and os.path.isfile(HERE / name):
            rows[idx] = {
                "check": name,
                "status": "PASS",
                "exit": 0,
                "detail": "[CACHED]",
                "cached": True,
                "hash": digest,
            }
        else:
            to_run.append((idx, name, args, digest))

    # Each check gets its own isolated temp REWB_LATENCY_LEDGER + REWB_STATE_DIR
    # inside _run_one so parallel execution never pollutes live state or races.
    base_env = dict(os.environ)
    if to_run:
        scheduled = sort_lpt(to_run, cache_entries)
        workers = max(1, opts.workers) if opts.workers is not None else default_workers()
        with ThreadPoolExecutor(max_workers=min(workers, len(scheduled))) as pool:
            ran_rows = list(
                pool.map(
                    lambda item: _run_one(
                        item[1],
                        item[2],
                        env=base_env,
                        precomputed_hash=item[3],
                    ),
                    scheduled,
                )
            )
        for (idx, _, _, _), row in zip(scheduled, ran_rows, strict=True):
            rows[idx] = row

    final_rows: list[dict] = [r for r in rows if r is not None]
    cache_dirty = ast_dirty[0]
    for row in final_rows:
        name = row["check"]
        digest = row.get("hash")
        if row["status"] == "PASS" and digest and not row.get("cached"):
            cache_entries[name] = {
                "hash": digest,
                "elapsed_s": round(float(row.get("elapsed_s", 0.0)), 4),
            }
            cache_dirty = True
        elif (not digest or row["status"] != "PASS") and name in cache_entries:
            del cache_entries[name]
            cache_dirty = True
    if cache_dirty:
        # Persist only active content-addressed AST entries (bounded to current run).
        cache_data["file_ast"] = {
            h: _file_ast_cache[h]
            for h in set(_file_hash_cache.values())
            if h in _file_ast_cache
        }
        save_cache(cache_data)

    elapsed_s = time.perf_counter() - t0
    if opts.full:
        print("--- fast suite ---")
        _report(final_rows, elapsed_s=elapsed_s)
        print("\n--- full (benchmarks) ---")
        t1 = time.perf_counter()
        bench_rows = [_run_one(name, args, env=base_env) for name, args in FULL_SUITE]
        final_rows += bench_rows
        return _report(final_rows, elapsed_s=elapsed_s + (time.perf_counter() - t1))
    return _report(final_rows, elapsed_s=elapsed_s)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
