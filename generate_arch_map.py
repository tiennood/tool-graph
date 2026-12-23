"""generate_arch_map.py -- Deterministic AST architecture mapper & hidden-bug auditor.

Scans Python sources (package, root scripts/shims, scripts/ and integrations/) via stdlib `ast` (zero external
dependencies) and emits `docs/ARCHITECTURE_MAP.md` containing:
  1. Conceptual Mermaid architecture diagram with measured module counts.
  2. Hub-module table (top imported core modules).
  3. Hidden architectural bug audit:
       - Syntax / UTF-8 BOM encoding defects
       - Circular import SCCs (Tarjan strongly connected components)
       - Zero-indegree orphan/scratch modules
       - Unwired `verify_*.py` scripts vs `ci_runner.CI_CHECKS`

Usage:
    python generate_arch_map.py [--write] [--json] [--impact MODULE] [--diff BASELINE.json]
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
from collections import defaultdict, deque
from importlib.util import resolve_name
from pathlib import Path
from typing import Any, NamedTuple

HERE = Path(__file__).resolve().parent
OUT_PATH = HERE / "docs" / "ARCHITECTURE_MAP.md"

SKIP_DIRS = frozenset({
    ".git",
    "__pycache__",
    "build",
    "dist",
    "vendor",
    "_twins",
    ".corpus_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".hypothesis",
    ".venv",
    "venv",
})

SUBPACKAGE_LAYERS: dict[str, str] = {
    "servers": "L0_Entrypoints",
    "core": "L1_Core_Planner",
    "routing": "L1_Core_Planner",
    "primitives": "L2_Primitives",
    "analyzers": "L3_Analyzers",
    "fusion": "L4_Fusion_Z3",
    "exporters": "L5_Exporters_Enforce",
    "tools": "L6_Tooling_CI",
}

FORBIDDEN_SUBPACKAGE_EDGES: dict[str, frozenset[str]] = {
    "core": frozenset({"primitives", "analyzers", "routing", "fusion", "exporters", "servers"}),
    "primitives": frozenset({"analyzers", "routing", "fusion", "exporters", "servers"}),
    "analyzers": frozenset({"routing", "fusion", "exporters", "servers"}),
    "fusion": frozenset({"servers"}),
    "exporters": frozenset({"servers"}),
    "tools": frozenset({"routing", "fusion", "exporters", "servers"}),
}

KNOWN_CLIS = frozenset({
    "entrypoint",
    "warm_daemon",
    "ci_runner",
    "run_suite",
    "benchmark_gate",
    "corpus_eval",
    "setup",
    "vendor_bootstrap",
    "setup_tools",
    "generate_arch_map",
    "install_git_hooks",
    "inproc_tools",
    "suite_xdist_plugin",
    "bench_heuristic",
    "diag_androguard",
    "measure_unseen",
    "mime_spine",
    "proof_lab_chain",
    "proof_lab_c_target",
    "proof_lab_c_external_oracle",
    "proof_lab_ns_sandbox",
    "proof_lab_upstream_cjson",
    "proof_lab_cjson_candidate_loop",
    "proof_lab_t3_benchmark",
    "proof_lab_upstream_stb",
    "proof_lab_node_chain",
    "proof_lab_node_boundary",
})


def _subpackage(path: Path | None, root: Path = HERE) -> str:
    if path is None:
        return "<repo_root>"
    pkg = root / "src" / "toolgraph_sec"
    if pkg in path.parents:
        rel = path.relative_to(pkg).parts
        return rel[0] if len(rel) > 1 else "<pkg_root>"
    return "<repo_root>"


def classify_layer(mod: str, path: Path | None = None, root: Path = HERE) -> str:
    if mod.startswith("verify_"):
        return "L7_Verify"
    subpkg = _subpackage(path, root)
    if subpkg in SUBPACKAGE_LAYERS:
        return SUBPACKAGE_LAYERS[subpkg]
    if mod in {"entrypoint", "warm_daemon", "watch_daemon", "mcp_server_stdio", "mcp_server", "streaming_pipeline"} or mod.startswith(("openapi_", "explorer_", "sdk_")):
        return "L0_Entrypoints"
    if mod in {"universal_artifact_router", "router", "typed_graph", "planner_runtime", "planner_types", "scan_driver", "cost_model", "advanced_planner", "models", "config", "verdict", "consumers", "tools_re", "compiled_hypergraph", "map_elites", "hashing", "online_adaptation", "retrieval_scaling", "runtime_healing", "plugin_loader"}:
        return "L1_Core_Planner"
    if mod.startswith("primitive_") or mod == "fixpoint_decomposer":
        return "L2_Primitives"
    if mod.startswith(("convergent_", "convergence_", "counterfactual_", "proof_", "differential_", "behavioral_", "threat_graph", "campaign_", "evasion_")):
        return "L4_Fusion_Z3"
    if mod.endswith("_exporter") or mod in {"enforcement_adapters", "github_sarif_baseline_gate", "github_sarif_pr_comment", "ed25519_signer", "audit_pack", "slsa_provenance", "policy_bundle_exporter"}:
        return "L5_Exporters_Enforce"
    if mod in {"ci_runner", "run_suite", "benchmark_gate", "corpus_eval", "setup", "setup_tools", "vendor_bootstrap", "generate_arch_map", "install_git_hooks", "suite_xdist_plugin", "bench_heuristic", "diag_androguard", "measure_unseen", "mime_spine"}:
        return "L6_Tooling_CI"
    if any(mod.endswith(s) for s in ("_analyzer", "_scanner", "_extractor", "_verifier", "_forensics", "_bridge", "_tracer", "_audit", "_unpacker", "_sandbox", "_adapter")) or mod.startswith(("yara_", "apk_", "pe_", "elf_", "macho_", "dex_", "native_", "inproc_")):
        return "L3_Analyzers"
    return "L6_Aux"


class SourceInventory(NamedTuple):
    modules: dict[str, Path]
    graph: dict[str, set[str]]
    sources: dict[Path, str]
    syntax_issues: list[str]


class _AuditDetails(NamedTuple):
    inventory: SourceInventory
    python_files_breakdown: dict[str, int]
    shim_count: int
    shim_issues: list[str]
    dynamic_static_edges: dict[str, set[str]]
    dynamic_expr_calls: dict[str, list[str]]


def _source_files(root: Path) -> list[Path]:
    files = {p for p in root.glob("*") if p.suffix in {".py", ".toml", ".yml", ".yaml", ".json", ".md"}}
    files.update(p for p in root.rglob("*.py") if not (SKIP_DIRS & set(p.relative_to(root).parts)))
    for sub in (root / ".github" / "workflows", root / "integrations"):
        if sub.is_dir():
            files.update(sub.glob("*"))
    files = {p for p in files if p.is_file() and not (SKIP_DIRS & set(p.relative_to(root).parts))}
    if (root / ".git").exists():
        try:
            listing = subprocess.check_output(
                ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                cwd=root, stderr=subprocess.DEVNULL, timeout=15,
            )
            files.intersection_update(root / name for name in listing.decode("utf-8", "surrogateescape").split("\0"))
        except (OSError, subprocess.SubprocessError):
            pass
        else:
            return sorted(files, key=Path.as_posix)
    # ponytail: archive fallback handles this repo's simple globs, not Git negation or nested ignore files.
    ignore = root / ".gitignore"
    if ignore.is_file():
        patterns = [s for s in ignore.read_text(encoding="utf-8").splitlines() if s and not s.startswith("#")]
        files = {p for p in files if not any(p.relative_to(root).match(s) for s in patterns)}
    return sorted(files, key=Path.as_posix)


def _extract_imports(
    tree: ast.AST,
    package: str,
    aliases: dict[str, str],
) -> tuple[set[str], set[str], list[str]]:
    names: set[str] = set()
    dyn_static: set[str] = set()
    dyn_exprs: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            try:
                base = resolve_name("." * node.level + (node.module or ""), package)
            except ImportError:  # relative import outside the package
                continue
            names.add(base)
            names.update(f"{base}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Call):
            fn = node.func
            call_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if call_name in {"import_module", "__import__"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    target = arg0.value
                    resolved = aliases.get(target) or aliases.get(target.rsplit(".", 1)[-1])
                    if resolved:
                        dyn_static.add(resolved)
                else:
                    dyn_exprs.append(f"{call_name}({ast.unparse(arg0)})")
    static = {aliases[name] for name in names if name in aliases}
    return static, dyn_static, sorted(set(dyn_exprs))


def _tarjan_sccs(graph: dict[str, set[str]]) -> list[list[str]]:
    idx_cnt = [0]
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        indices[v] = lowlink[v] = idx_cnt[0]
        idx_cnt[0] += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(graph[v]):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    for v in sorted(graph):
        if v not in indices:
            strongconnect(v)
    return sccs


def _audit_inventory(root: Path = HERE) -> _AuditDetails:
    """Read the working tree once, extracting canonical graph, shim health, and dynamic imports."""
    files = _source_files(root)
    pkg = root / "src" / "toolgraph_sec"
    mods = {p.stem: p for p in files if p.parent == root and p.suffix == ".py"}
    # The package body replaces its same-named compatibility shim.
    mods.update({p.stem: p for p in files if pkg in p.parents and p.stem != "__init__"})
    aliases = {m: m for m in mods}
    aliases.update({
        ".".join(p.relative_to(root / "src").with_suffix("").parts): m
        for m, p in mods.items() if pkg in p.parents
    })
    # Audit every Python file, but count only canonical modules in the import graph.
    sources = {p: p.read_text(encoding="utf-8", errors="replace") for p in files}
    graph: dict[str, set[str]] = {m: set() for m in mods}
    syntax_issues: list[str] = []
    shim_issues: list[str] = []
    shim_count = 0
    dyn_static_edges: dict[str, set[str]] = {}
    dyn_expr_calls: dict[str, list[str]] = {}
    py_breakdown: dict[str, int] = defaultdict(int)

    for p, src in sources.items():
        if p.suffix != ".py":
            continue
        rel = p.relative_to(root)
        name = rel.as_posix()
        is_canonical = mods.get(p.stem) == p
        is_shim = p.parent == root and not is_canonical and p.stem in mods and pkg in mods[p.stem].parents
        if is_canonical:
            py_breakdown["canonical"] += 1
        elif is_shim:
            py_breakdown["root_shims"] += 1
            shim_count += 1
        elif pkg in p.parents and p.stem == "__init__":
            py_breakdown["package_inits"] += 1
        elif rel.parts[0] in {"scripts", "promote", "integrations"}:
            py_breakdown[rel.parts[0]] += 1
        else:
            py_breakdown["other"] += 1

        if src.startswith("\ufeff"):
            syntax_issues.append(f"{name}: UTF-8 BOM (U+FEFF) breaks strict AST parsers")
        try:
            tree = ast.parse(src.removeprefix("\ufeff"), filename=name)
        except SyntaxError as exc:
            syntax_issues.append(f"{name}: SyntaxError line {exc.lineno}: {exc.msg}")
            continue

        if is_shim:
            expected_target = ".".join(mods[p.stem].relative_to(root / "src").with_suffix("").parts)
            defs = [n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            if expected_target not in src:
                shim_issues.append(f"{name}: does not reference canonical target '{expected_target}'")
            elif defs:
                shim_issues.append(f"{name}: defines symbols {defs} instead of thin re-export shim")
            continue

        if not is_canonical:
            continue
        m = p.stem
        package = ".".join(p.parent.relative_to(root / "src").parts) if pkg in p.parents else ""
        static, dyn_static, dyn_exprs = _extract_imports(tree, package, aliases)
        graph[m] = static - {m}
        extra_dyn = dyn_static - static - {m}
        if extra_dyn:
            dyn_static_edges[m] = extra_dyn
        if dyn_exprs:
            dyn_expr_calls[m] = dyn_exprs

    return _AuditDetails(
        inventory=SourceInventory(mods, graph, sources, syntax_issues),
        python_files_breakdown=dict(sorted(py_breakdown.items())),
        shim_count=shim_count,
        shim_issues=shim_issues,
        dynamic_static_edges=dyn_static_edges,
        dynamic_expr_calls=dyn_expr_calls,
    )


def source_inventory(root: Path = HERE) -> SourceInventory:
    """Read the working tree once per scan or batch of impact queries."""
    return _audit_inventory(root).inventory


def scan_repo(root: Path = HERE) -> dict[str, Any]:
    details = _audit_inventory(root)
    mods, graph, sources, syntax_issues = details.inventory
    in_deg: dict[str, int] = {m: 0 for m in mods}

    for deps in graph.values():
        for d in deps:
            in_deg[d] += 1

    sccs = _tarjan_sccs(graph)
    combined_graph = {m: set(deps) | details.dynamic_static_edges.get(m, set()) for m, deps in graph.items()}
    dynamic_sccs = _tarjan_sccs(combined_graph)

    ci_set: set[str] = set()
    local_hw_set: set[str] = set()
    ci_runner_path = root / "ci_runner.py"
    if ci_runner_path in sources:
        ci_tree = ast.parse(sources[ci_runner_path].removeprefix("\ufeff"))
        for stmt in ci_tree.body:
            target_id = ""
            val_node = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                target_id = stmt.targets[0].id
                val_node = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                target_id = stmt.target.id
                val_node = stmt.value
            if val_node is not None and target_id in {"CI_CHECKS", "LOCAL_HARDWARE_ONLY_CHECKS"}:
                items = ast.literal_eval(val_node)
                stems = {Path(str(s)).stem for s in items}
                if target_id == "CI_CHECKS":
                    ci_set = stems
                else:
                    local_hw_set = stems

    all_verify = {m for m in mods if m.startswith("verify_")}
    unwired_verify = sorted(all_verify - ci_set)
    unaccounted_verify = sorted(all_verify - ci_set - local_hw_set)

    # Separate true zero-indegree breakdown from unexplained orphans (never false-flag real CLIs/text refs)
    orphans: list[str] = []
    zero_verify: list[str] = []
    zero_cli: list[str] = []
    zero_text_ref: list[str] = []
    isolated: list[str] = []
    for m in sorted(mods):
        if in_deg[m] > 0:
            continue
        if not graph[m]:
            isolated.append(m)
        if m.startswith("verify_"):
            zero_verify.append(m)
            continue
        if m in KNOWN_CLIS:
            zero_cli.append(m)
            continue
        pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(m)}(?:\.py)?(?![A-Za-z0-9_])")
        referenced = any(
            p != mods[m] and p != root / f"{m}.py" and p != root / "src" / "toolgraph_sec" / "__init__.py"
            and m in blob and pat.search(blob)
            for p, blob in sources.items()
        )
        if referenced:
            zero_text_ref.append(m)
        else:
            orphans.append(m)

    layer_of = {m: classify_layer(m, mods[m], root) for m in mods}
    subpkg_of = {m: _subpackage(mods[m], root) for m in mods}
    layer_counts: dict[str, int] = defaultdict(int)
    layer_edges: dict[tuple[str, str], int] = defaultdict(int)
    subpkg_counts: dict[str, int] = defaultdict(int)
    subpkg_edges: dict[tuple[str, str], int] = defaultdict(int)
    layer_violations: list[dict[str, str]] = []

    for m in sorted(mods):
        lm = layer_of[m]
        sm = subpkg_of[m]
        layer_counts[lm] += 1
        subpkg_counts[sm] += 1
        if lm == "L7_Verify":
            continue
        forbidden_targets = FORBIDDEN_SUBPACKAGE_EDGES.get(sm, frozenset())
        for d in sorted(graph[m]):
            ld = layer_of[d]
            if ld == "L7_Verify":
                continue
            if lm != ld:
                layer_edges[(lm, ld)] += 1
            sd = subpkg_of[d]
            if sm != sd:
                subpkg_edges[(sm, sd)] += 1
                if sd in forbidden_targets:
                    layer_violations.append({"from": f"{sm}/{m}", "to": f"{sd}/{d}", "rule": f"{sm}->{sd}"})

    top_hubs = sorted(in_deg.items(), key=lambda x: (-x[1], x[0]))[:15]
    return {
        "total_modules": len(mods),
        "python_files_checked": sum(p.suffix == ".py" for p in sources),
        "python_files_breakdown": details.python_files_breakdown,
        "total_edges": sum(len(v) for v in graph.values()),
        "layer_counts": dict(sorted(layer_counts.items())),
        "layer_edges": {f"{a}->{b}": c for (a, b), c in sorted(layer_edges.items(), key=lambda x: (-x[1], x[0]))},
        "subpackage_counts": dict(sorted(subpkg_counts.items())),
        "subpackage_edges": {f"{a}->{b}": c for (a, b), c in sorted(subpkg_edges.items(), key=lambda x: (-x[1], x[0]))},
        "layer_violations": layer_violations,
        "top_hubs": top_hubs,
        "top_hub_layers": {m: layer_of[m] for m, _ in top_hubs},
        "syntax_issues": syntax_issues,
        "shim_count": details.shim_count,
        "shim_issues": details.shim_issues,
        "circular_import_sccs": sccs,
        "dynamic_import_sccs": dynamic_sccs,
        "dynamic_static_edges": {m: sorted(deps) for m, deps in sorted(details.dynamic_static_edges.items())},
        "dynamic_expr_calls": dict(sorted(details.dynamic_expr_calls.items())),
        "orphans": orphans,
        "zero_indegree_breakdown": {
            "total": len(zero_verify) + len(zero_cli) + len(zero_text_ref) + len(orphans),
            "verify": len(zero_verify),
            "known_cli": len(zero_cli),
            "text_ref_only": zero_text_ref,
            "unexplained_orphans": orphans,
            "isolated_in0_out0": isolated,
        },
        "ci_verify_count": len(ci_set),
        "local_hardware_verify_count": len(local_hw_set),
        "unwired_verify_count": len(unwired_verify),
        "unwired_verify": unwired_verify,
        "unaccounted_verify_count": len(unaccounted_verify),
        "unaccounted_verify": unaccounted_verify,
    }


def render_markdown(scan: dict[str, Any]) -> str:
    lc = scan["layer_counts"]
    lines = [
        "# toolgraph-sec Architecture Map (AST-Generated)",
        "",
        f"> Auto-generated from real Python AST (`python generate_arch_map.py --write`). "
        f"**{scan['total_modules']}** canonical `.py` modules · **{scan['total_edges']}** local import edges · "
        f"**{scan['ci_verify_count']}** registered CI checks (`ci_runner.py`).",
        "",
        "## 1. Layer Architecture (Conceptual Arrows, Measured Module Counts)",
        "",
        "```mermaid",
        "flowchart TD",
        f'    L0["L0: Entrypoints & Servers ({lc.get("L0_Entrypoints", 0)})<br/>entrypoint, warm_daemon, mcp_server_stdio"]' ,
        f'    L5["L5: Exporters & Enforcement ({lc.get("L5_Exporters_Enforce", 0)})<br/>enforcement_adapters, SARIF/STIX, OCSF, SLSA"]',
        f'    L1["L1: Core Router & Planner ({lc.get("L1_Core_Planner", 0)})<br/>universal_artifact_router, typed_graph, planner_runtime, models"]',
        f'    L2["L2: 5 Universal Primitives ({lc.get("L2_Primitives", 0)})<br/>unpacker, declarative_text, live_resolver, forensic_binary"]',
        f'    L3["L3: Vertical & Deep Analyzers ({lc.get("L3_Analyzers", 0)})<br/>PE/ELF/Mach-O, APK/DEX, PDF/OOXML, Sol, Email, ML, IaC, Web"]',
        f'    L4["L4: Convergence & Z3 Proofs ({lc.get("L4_Fusion_Z3", 0)})<br/>convergent_apk_fusion, convergence_formal_verifier (72 rules)"]',
        f'    L6["L6: Tooling, Gates & Eval ({lc.get("L6_Tooling_CI", 0)})<br/>benchmark_gate, ci_runner, corpus_eval, setup_tools"]',
        "    L0 --> L1",
        "    L0 --> L5",
        "    L5 --> L1",
        "    L1 --> L2",
        "    L1 --> L3",
        "    L1 --> L4",
        "    L2 --> L1",
        "    L3 --> L1",
        "    L4 --> L1",
        "    L6 --> L1",
        "```",
        "",
        "## 2. Core Hub Modules (Highest In-Degree)",
        "",
        "| Module | Imported By (Modules) | Layer | Role |",
        "|---|---:|---|---|",
    ]
    roles = {
        "typed_graph": "Product lattice (`Type x Domain`), memoized `is_subtype`/`supertypes`",
        "tools_re": "Tool registry (`@REG.tool`, `TOOL_P90` empirical pricing)",
        "models": "Pydantic schemas, `normalize_finding()`, `strip_host_path()`, 4-key envelope",
        "consumers": "Downstream verdict & consumer contracts",
        "planner_runtime": "64-bit Steiner/RPG hypergraph planner (`plan`, `_rpg`)",
        "cost_model": "Zero-weight `log2(1 + empirical_p90)` costing + Kendall audit",
        "convergence_formal_verifier": "Z3 SMT formal verification of 72 kill-chain rules",
        "config": "TOML runtime configuration & policy thresholds",
        "convergent_apk_fusion": "Multi-branch Boolean MITRE ATT&CK kill-chain fusion",
        "router": "Core hypergraph routing & guard checks",
        "verdict": "Deterministic count-based verdict engine (`high>=1 -> block`, `med>=2 -> warn`)",
        "ed25519_signer": "Ed25519 DSSE signing for audit packs & proof-carrying verdicts",
    }
    hub_layers = scan.get("top_hub_layers") or {}
    for mod, deg in scan["top_hubs"]:
        lines.append(f"| `{mod}.py` | {deg} | `{hub_layers.get(mod, classify_layer(mod))}` | {roles.get(mod, 'Core subsystem')} |")

    py_bd = scan.get("python_files_breakdown") or {}
    bd_summary = ", ".join(f"{k}={v}" for k, v in py_bd.items())
    lines.extend([
        "",
        "## 3. Hidden Architectural Issues Detected by AST Audit",
        "",
        "Any agent editing this repository MUST read these before refactoring:",
        "",
        f"### A. Syntax / Encoding Defects ({len(scan['syntax_issues'])})",
        f"Checked {scan['python_files_checked']} Python files ({bd_summary})." if bd_summary
        else f"Checked {scan['python_files_checked']} Python files, including shims, package initializers and scripts.",
    ])
    if scan["syntax_issues"]:
        for item in scan["syntax_issues"]:
            lines.append(f"- `{item}`")
    else:
        lines.append("- None (`0` syntax or BOM defects).")

    dyn_sccs = scan.get("dynamic_import_sccs") or []
    dyn_static = scan.get("dynamic_static_edges") or {}
    dyn_exprs = scan.get("dynamic_expr_calls") or {}
    lines.extend([
        "",
        f"### B. Circular Import SCCs (Static: {len(scan['circular_import_sccs'])}, With Dynamic Literals: {len(dyn_sccs)})",
        "Inspect lazy imports before moving them to module scope." if (scan["circular_import_sccs"] or dyn_sccs) else "- None detected.",
    ])
    for idx, comp in enumerate(scan["circular_import_sccs"], 1):
        lines.append(f"{idx}. **Static Cycle ({len(comp)} modules)**: `{'`, `'.join(comp)}`")
    for idx, comp in enumerate(dyn_sccs, 1):
        lines.append(f"{idx}. **Dynamic-Import Cycle ({len(comp)} modules)**: `{'`, `'.join(comp)}`")
    lines.append(
        f"- Dynamic import coverage: `{sum(len(v) for v in dyn_static.values())}` internal static-literal edges "
        f"across `{len(dyn_static)}` modules; `{len(dyn_exprs)}` modules with variable `import_module`/`__import__`."
    )

    zbd = scan.get("zero_indegree_breakdown") or {}
    text_only = zbd.get("text_ref_only") or []
    lines.extend([
        "",
        f"### C. Zero-Indegree & Orphan Audit (Unexplained Orphans: {len(scan['orphans'])})",
        f"- **Zero-indegree total**: `{zbd.get('total', 0)}` "
        f"(`{zbd.get('verify', 0)}` verify, `{zbd.get('known_cli', 0)}` known CLI, "
        f"`{len(text_only)}` text-ref-only, `{len(scan['orphans'])}` unexplained).",
        f"- **Text-reference-only modules**: `{'`, `'.join(text_only)}`" if text_only else "- **Text-reference-only modules**: None.",
        f"- **Unexplained orphans**: `{'`, `'.join(scan['orphans'])}`" if scan["orphans"] else "- **Unexplained orphans**: None.",
        "",
        "### D. Verification Registry (Not Execution Results)",
        f"- **`ci_runner.CI_CHECKS`**: `{scan['ci_verify_count']}` registered portable checks.",
        f"- **`ci_runner.LOCAL_HARDWARE_ONLY_CHECKS`**: `{scan['local_hardware_verify_count']}` registered hardware/fixture checks.",
        f"- **Unaccounted `verify_*.py`**: `{scan['unaccounted_verify_count']}` (`{scan['unaccounted_verify']}`).",
        "",
        f"### E. Physical Subpackage Boundaries & Shim Audit (Shim Issues: {len(scan.get('shim_issues') or [])}, Upward Violations: {len(scan.get('layer_violations') or [])})",
        f"- **Compatibility shims audited**: `{scan.get('shim_count', 0)}` (`{len(scan.get('shim_issues') or [])}` drift/logic issues).",
    ])
    violations = scan.get("layer_violations") or []
    if violations:
        by_rule: dict[str, int] = defaultdict(int)
        for v in violations:
            by_rule[v["rule"]] += 1
        rule_summary = ", ".join(f"`{k}` ({c})" for k, c in sorted(by_rule.items(), key=lambda x: (-x[1], x[0])))
        lines.append(f"- **Subpackage upward edges**: {rule_summary}.")
    else:
        lines.append("- **Subpackage upward edges**: None.")
    lines.append("")
    return "\n".join(lines)


def impact_analysis(target: str, root: Path = HERE, *, inventory: SourceInventory | None = None) -> dict[str, Any]:
    """Report static direct/transitive callers and text references; dynamic imports may not be visible."""
    mods, graph, sources, _ = inventory or source_inventory(root)
    mod_name = Path(target).stem if target.endswith(".py") else target.strip()
    if mod_name.startswith("toolgraph_sec."):
        mod_name = mod_name.rsplit(".", 1)[-1]
    pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(mod_name)}(?:\.py)?(?![A-Za-z0-9_])")

    rev: dict[str, set[str]] = defaultdict(set)
    for m, deps in graph.items():
        for d in deps:
            rev[d].add(m)
    ast_importers = {mods[m] for m in rev.get(mod_name, set())}

    visited: dict[str, int] = {}
    queue: deque[tuple[str, int]] = deque((m, 1) for m in sorted(rev.get(mod_name, set())))
    while queue:
        cur, depth = queue.popleft()
        if cur in visited:
            continue
        visited[cur] = depth
        for nxt in sorted(rev.get(cur, set())):
            if nxt not in visited and nxt != mod_name:
                queue.append((nxt, depth + 1))

    callers = ast_importers.copy()
    text_refs: list[dict[str, Any]] = []
    for f, src in sources.items():
        if f == mods.get(mod_name) or f == root / f"{mod_name}.py" or mod_name not in src:
            continue
        for lineno, line in enumerate(src.splitlines(), 1):
            if mod_name in line and pat.search(line):
                callers.add(f)
                text_refs.append({"file": f.relative_to(root).as_posix(), "line": lineno, "snippet": line.strip()[:120]})
                if len(text_refs) >= 50:
                    break

    trans_mods = sorted(visited)
    return {
        "target": target,
        "module": mod_name,
        "ast_importers": sorted(p.name for p in ast_importers),
        "transitive_importers": trans_mods,
        "transitive_count": len(trans_mods),
        "transitive_non_verify_count": sum(not m.startswith("verify_") for m in trans_mods),
        "max_impact_depth": max(visited.values(), default=0),
        "text_and_workflow_refs": text_refs,
        "total_callers": len(callers),
        "safe_to_delete": not callers,
    }


def diff_scans(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compare two `scan_repo()` JSON snapshots to track architectural drift."""
    old_lc = baseline.get("layer_counts") or {}
    new_lc = current.get("layer_counts") or {}
    layer_delta = {
        k: new_lc.get(k, 0) - old_lc.get(k, 0)
        for k in sorted(set(old_lc) | set(new_lc))
        if new_lc.get(k, 0) != old_lc.get(k, 0)
    }
    old_viol = {(v["from"], v["to"]) for v in (baseline.get("layer_violations") or [])}
    new_viol = {(v["from"], v["to"]) for v in (current.get("layer_violations") or [])}
    return {
        "total_modules_delta": current["total_modules"] - baseline.get("total_modules", 0),
        "python_files_checked_delta": current["python_files_checked"] - baseline.get("python_files_checked", 0),
        "total_edges_delta": current["total_edges"] - baseline.get("total_edges", 0),
        "layer_counts_delta": layer_delta,
        "static_sccs": {"before": len(baseline.get("circular_import_sccs") or []), "after": len(current["circular_import_sccs"])},
        "dynamic_sccs": {"before": len(baseline.get("dynamic_import_sccs") or []), "after": len(current["dynamic_import_sccs"])},
        "orphans": {"before": len(baseline.get("orphans") or []), "after": len(current["orphans"])},
        "shim_issues": {"before": len(baseline.get("shim_issues") or []), "after": len(current["shim_issues"])},
        "layer_violations_added": [f"{a} -> {b}" for a, b in sorted(new_viol - old_viol)],
        "layer_violations_removed": [f"{a} -> {b}" for a, b in sorted(old_viol - new_viol)],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate AST architecture map & impact analysis")
    parser.add_argument("--write", action="store_true", help="Write docs/ARCHITECTURE_MAP.md")
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    parser.add_argument("--impact", help="Analyze blast radius of deleting/editing a module or symbol")
    parser.add_argument("--diff", type=Path, help="Compare current scan against a previous --json snapshot")
    args = parser.parse_args(argv)
    if args.impact:
        print(json.dumps(impact_analysis(args.impact, HERE), indent=2))
        return 0
    scan = scan_repo(HERE)
    if args.write:
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUT_PATH.write_text(render_markdown(scan), encoding="utf-8", newline="\n")
    if args.diff:
        baseline = json.loads(args.diff.read_bytes())
        print(json.dumps(diff_scans(baseline, scan), indent=2))
    elif args.json:
        print(json.dumps(scan, indent=2))
    else:
        print(f"Scanned {scan['total_modules']} modules ({scan['total_edges']} edges, {scan['python_files_checked']} .py): "
              f"syntax_issues={len(scan['syntax_issues'])}, shim_issues={len(scan['shim_issues'])}, "
              f"sccs={len(scan['circular_import_sccs'])}, dyn_sccs={len(scan['dynamic_import_sccs'])}, "
              f"orphans={len(scan['orphans'])}, layer_violations={len(scan['layer_violations'])}, "
              f"unwired_verify={scan['unwired_verify_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
