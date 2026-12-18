"""verify_v80_architecture.py -- CI #72: v8.0 zero-SCC architecture, PEP 562 layout, and cold-start invariants.

Pure stdlib, offline, zero PII. Verifies:
  1. `generate_arch_map.scan_repo()` reports 0 circular import SCCs, 0 orphans, 0 syntax/BOM issues.
  2. `src/toolgraph_sec` PEP 562 lazy import completes in < 500 ms and exposes
     `core`, `primitives`, `analyzers`, `fusion`, `exporters`, `servers`.
  3. `import entrypoint` cold start completes in < 1500 ms.
  4. `planner_runtime` registers >= 125 `@REG.tool` nodes with 0 Kendall inversions in `cost_model.audit()`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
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
