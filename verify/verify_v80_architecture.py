"""verify_v80_architecture.py -- CI #72: v8.0 zero-SCC architecture, PEP 562 layout, and cold-start invariants.

Pure stdlib, offline, zero PII. Verifies:
  1. `generate_arch_map.scan_repo()` reports 0 circular import SCCs, 0 orphans, 0 syntax/BOM issues.
  2. `src/toolgraph_sec` PEP 562 lazy import completes in < 500 ms and exposes
     `core`, `primitives`, `analyzers`, `fusion`, `exporters`, `servers`.
  3. `import entrypoint` cold start completes in < 1500 ms.
  4. `planner_runtime` registers >= 125 `@REG.tool` nodes with 0 Kendall inversions in `cost_model.audit()`.
   5. Relative imports from the canonical source tree drive impact analysis and CI selection.
   6. Auxiliary Python files are audited without adding duplicate import graph nodes.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
for _p in (HERE / "src", HERE):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
__import__("toolgraph_sec")

EXPECTED_SUBPACKAGES = ("core", "primitives", "analyzers", "fusion", "exporters", "servers")


def _subproc_env(*, include_src: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    parts: list[str] = []
    if prev := env.get("PYTHONPATH", ""):
        parts.append(prev)
    if include_src:
        parts.append(str(HERE / "src"))
    parts.append(str(HERE))
    env["PYTHONPATH"] = os.pathsep.join(parts)
    return env


def check_arch_acyclic() -> dict[str, object]:
    import generate_arch_map as gam  # noqa: PLC0415

    scan = gam.scan_repo(HERE)
    sccs = scan.get("circular_import_sccs") or []
    orphans = scan.get("orphans") or []
    syntax_issues = scan.get("syntax_issues") or []
    passed = len(sccs) == 0 and len(orphans) == 0 and len(syntax_issues) == 0
    return {
        "passed": passed,
        "circular_import_scc_count": len(sccs),
        "orphan_count": len(orphans),
        "syntax_issue_count": len(syntax_issues),
        "total_modules": scan.get("total_modules"),
    }


def check_source_impact() -> dict[str, object]:
    import ci_runner  # noqa: PLC0415
    import generate_arch_map as gam  # noqa: PLC0415

    # A literal module name here would select this verifier via a direct text match.
    module = "_" + "paths"
    inventory = gam.source_inventory(HERE)
    impact = gam.impact_analysis(f"toolgraph_sec.core.{module}", HERE, inventory=inventory)
    importers = {Path(path).name for path in impact["ast_importers"]}
    package = HERE / "src" / "toolgraph_sec"
    expected = (package / "routing/planner_runtime.py", package / "core/config.py")
    missing = [p.name for p in expected if inventory.modules.get(p.stem) != p or p.name not in importers]
    target = package / "core" / f"{module}.py"
    canonical_target = inventory.modules.get(module) == target
    checks = ci_runner.resolve_impacted_ci_checks([target.relative_to(HERE).as_posix()])
    selected = f"verify/{Path(__file__).name}" in checks
    return {
        "passed": canonical_target and not missing and impact["safe_to_delete"] is False and selected,
        "canonical_target": canonical_target,
        "missing_importers": sorted(missing),
        "safe_to_delete": impact["safe_to_delete"],
        "verifier_selected": selected,
    }


def check_auxiliary_sources() -> dict[str, object]:
    import generate_arch_map as gam  # noqa: PLC0415

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        files = {
            "src/toolgraph_sec/core/primary.py": "from . import support",
            "src/toolgraph_sec/core/support.py": "",
            "scripts/caller.py": "import primary",
            ".gitignore": "_probe.py\n",
            "scripts/_probe.py": "ignored =",
        }
        broken = ("primary.py", "src/toolgraph_sec/__init__.py", "src/toolgraph_sec/core/__init__.py", "scripts/broken.py")
        files.update(dict.fromkeys(broken, "\ufeffbroken ="))
        for name, text in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        scan = gam.scan_repo(root)
        inventory = gam.source_inventory(root)
        impact = gam.impact_analysis("primary", root, inventory=inventory)
    issues = {issue.split(": ", 1)[0] for issue in scan["syntax_issues"] if "SyntaxError" in issue}
    boms = {issue.split(": ", 1)[0] for issue in scan["syntax_issues"] if "UTF-8 BOM" in issue}
    checks = {
        "syntax_and_bom": issues == boms == set(broken),
        "canonical_graph": inventory.graph == {"primary": {"support"}, "support": set()},
        "script_reference": (
            not scan["orphans"] and not impact["safe_to_delete"]
            and {ref["file"] for ref in impact["text_and_workflow_refs"]} == {"scripts/caller.py"}
        ),
    }
    return {"passed": all(checks.values()), **checks}


def check_pkg_lazy_import() -> dict[str, object]:
    code = (
        "import json, time; "
        "t0 = time.perf_counter(); "
        "import toolgraph_sec; "
        "import_ms = (time.perf_counter() - t0) * 1000.0; "
        f"subs = {EXPECTED_SUBPACKAGES!r}; "
        "loaded = [s for s in subs if getattr(toolgraph_sec, s, None) is not None]; "
        "print(json.dumps({'import_ms': round(import_ms, 2), 'loaded': loaded, "
        "'version': getattr(toolgraph_sec, '__version__', '')}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(HERE),
        env=_subproc_env(include_src=True),
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return {"passed": False, "returncode": proc.returncode, "stderr": (proc.stderr or "").strip()[-400:]}
    data = json.loads((proc.stdout or "").strip().splitlines()[-1])
    import_ms = float(data["import_ms"])
    loaded = list(data["loaded"])
    passed = import_ms < 500.0 and loaded == list(EXPECTED_SUBPACKAGES)
    return {
        "passed": passed,
        "import_ms": import_ms,
        "threshold_ms": 500.0,
        "subpackages": loaded,
        "version": data.get("version", ""),
    }


def check_entrypoint_cold_start() -> dict[str, object]:
    code = (
        "import json, time; "
        "t0 = time.perf_counter(); "
        "import entrypoint; "
        "import_ms = (time.perf_counter() - t0) * 1000.0; "
        "print(json.dumps({'import_ms': round(import_ms, 2), 'has_analyze': callable(getattr(entrypoint, 'analyze', None))}))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(HERE),
        env=_subproc_env(include_src=False),
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        return {"passed": False, "returncode": proc.returncode, "stderr": (proc.stderr or "").strip()[-400:]}
    data = json.loads((proc.stdout or "").strip().splitlines()[-1])
    import_ms = float(data["import_ms"])
    has_analyze = bool(data.get("has_analyze"))
    passed = import_ms < 1500.0 and has_analyze
    return {
        "passed": passed,
        "import_ms": import_ms,
        "threshold_ms": 1500.0,
        "has_analyze": has_analyze,
    }


def check_planner_and_cost_model() -> dict[str, object]:
    import cost_model  # noqa: PLC0415
    import planner_runtime  # noqa: PLC0415

    node_count = len(planner_runtime.REG.nodes)
    audit = cost_model.audit()
    inversions = int(audit.get("inversions", -1))
    tools_compared = int(audit.get("tools", 0))
    passed = node_count >= 125 and inversions == 0 and tools_compared > 0
    return {
        "passed": passed,
        "registered_nodes": node_count,
        "min_nodes": 125,
        "kendall_inversions": inversions,
        "tools_compared": tools_compared,
    }


def main() -> int:
    results = {
        "arch_acyclic": check_arch_acyclic(),
        "source_impact": check_source_impact(),
        "auxiliary_sources": check_auxiliary_sources(),
        "pkg_lazy_import": check_pkg_lazy_import(),
        "entrypoint_cold_start": check_entrypoint_cold_start(),
        "planner_and_cost_model": check_planner_and_cost_model(),
    }
    all_ok = all(bool(v.get("passed")) for v in results.values())
    print(json.dumps(results, indent=2))
    print(f"PASS={all_ok}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
