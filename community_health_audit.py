"""community_health_audit.py -- Single-Command Open-Source Invariant Auditor (`rewb.community_health.v1`).

Read-only verification of all flagship `tool-graph` community & mathematical
invariants:
  (a) `cost_model.audit()`: `0` Kendall inversions across live priceable tools
  (b) `convergence_formal_verifier.verify_all_theorems()`: `>= 36` Z3-proved rules
  (c) `openapi_spec.build_openapi_spec()`: `>= 25` documented HTTP routes
  (d) `mcp_server_stdio.TOOL_DEFINITIONS`: `>= 18` MCP stdio tools
  (e) `live_explorer_ui`: `>= 9` pure-DOM tabs with `0` `innerHTML` occurrences
  (f) `benchmark_gate.check_pii_hygiene_gate()`: `0` `*test*` files, `0` PII/secrets
  (g) Required open-source governance files (`LICENSE`, `CHANGELOG.md`,
      `README.md`, `pyproject.toml`, `SECURITY.md`, `CONTRIBUTING.md`) present.

Zero hand-tuned weights, zero repo mutations, zero local PII.
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_src = _tg_Path(__file__).resolve().parent / "src"
if _tg_src.is_dir() and str(_tg_src) not in _tg_sys.path:
    _tg_sys.path.insert(0, str(_tg_src))
__import__("toolgraph_sec")

import argparse
import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

__all__ = [
    "REQUIRED_GOVERNANCE_FILES",
    "SCHEMA_VERSION",
    "run_community_health_audit",
]

SCHEMA_VERSION = "rewb.community_health.v1"
REQUIRED_GOVERNANCE_FILES: tuple[str, ...] = (
    "LICENSE",
    "CHANGELOG.md",
    "README.md",
    "pyproject.toml",
    "SECURITY.md",
    "CONTRIBUTING.md",
)


def _check_cost_model() -> dict[str, Any]:
    import cost_model  # noqa: PLC0415
    import planner_runtime  # noqa: F401, PLC0415

    report = cost_model.audit()
    inversions = int(report.get("inversions", -1))
    tools = int(report.get("tools", 0))
    return {
        "passed": inversions == 0 and tools > 0,
        "tools_compared": tools,
        "inversions": inversions,
        "unpriceable": sorted(str(x) for x in (report.get("unpriceable") or [])),
    }


def _check_z3_formal(*, min_rules: int = 36) -> dict[str, Any]:
    import convergence_formal_verifier as cfv  # noqa: PLC0415

    cert = cfv.verify_all_theorems()
    theorems = cert.get("theorems") if isinstance(cert.get("theorems"), dict) else {}
    nv = theorems.get("non_vacuity") if isinstance(theorems.get("non_vacuity"), dict) else {}
    rules_proved = int(
        nv.get("rules_proved")
        or nv.get("rules_checked")
        or len(nv.get("minimal_witnesses") or {})
    )
    all_proved = bool(cert.get("all_theorems_proved"))
    return {
        "passed": all_proved and rules_proved >= min_rules,
        "all_theorems_proved": all_proved,
        "rules_proved": rules_proved,
        "min_required": min_rules,
        "solver": str(cert.get("solver") or "z3"),
    }


def _check_openapi(*, min_routes: int = 25) -> dict[str, Any]:
    import openapi_spec  # noqa: PLC0415

    spec = openapi_spec.build_openapi_spec()
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    route_count = len(paths)
    return {
        "passed": route_count >= min_routes,
        "route_count": route_count,
        "min_required": min_routes,
        "openapi_version": str(spec.get("openapi") or ""),
    }


def _check_mcp_tools(*, min_tools: int = 18) -> dict[str, Any]:
    import mcp_server_stdio  # noqa: PLC0415

    defs = getattr(mcp_server_stdio, "TOOL_DEFINITIONS", [])
    tool_count = len(defs)
    return {
        "passed": tool_count >= min_tools,
        "tool_count": tool_count,
        "min_required": min_tools,
    }


def _check_live_explorer_ui(*, min_tabs: int = 9) -> dict[str, Any]:
    import live_explorer_ui  # noqa: PLC0415

    tab_ids = getattr(live_explorer_ui, "TAB_IDS", ())
    html = live_explorer_ui.render_explorer_html()
    inner_html_hits = html.count("innerHTML")
    tab_count = len(tab_ids) if tab_ids else html.count("data-tab=")
    return {
        "passed": tab_count >= min_tabs and inner_html_hits == 0,
        "tab_count": tab_count,
        "min_required": min_tabs,
        "inner_html_hits": inner_html_hits,
    }


def _check_hygiene(root: Path) -> dict[str, Any]:
    import benchmark_gate  # noqa: PLC0415

    res = benchmark_gate.check_pii_hygiene_gate(root)
    return {
        "passed": bool(res.get("passed")),
        "files_scanned": int(res.get("files_scanned", 0)),
        "test_filenames": list(res.get("test_filenames") or []),
        "hardcoded_user_paths": list(res.get("hardcoded_user_paths") or []),
        "secret_hits": list(res.get("secret_hits") or []),
        "hardcoded_tool_p90": list(res.get("hardcoded_tool_p90") or []),
    }


def _check_governance_files(root: Path) -> dict[str, Any]:
    present = [name for name in REQUIRED_GOVERNANCE_FILES if (root / name).is_file()]
    missing = [name for name in REQUIRED_GOVERNANCE_FILES if name not in present]
    return {
        "passed": len(missing) == 0,
        "present": present,
        "missing": missing,
    }


def run_community_health_audit(
    repo_root: str | Path | None = None,
    *,
    min_z3_rules: int = 36,
    min_openapi_routes: int = 25,
    min_mcp_tools: int = 18,
    min_ui_tabs: int = 9,
) -> dict[str, Any]:
    """Run all 7 read-only open-source community health & mathematical invariant checks."""
    started = time.perf_counter()
    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parent
    checks = {
        "cost_model": _check_cost_model(),
        "z3_formal": _check_z3_formal(min_rules=min_z3_rules),
        "openapi": _check_openapi(min_routes=min_openapi_routes),
        "mcp_tools": _check_mcp_tools(min_tools=min_mcp_tools),
        "live_explorer_ui": _check_live_explorer_ui(min_tabs=min_ui_tabs),
        "pii_and_hygiene": _check_hygiene(root),
        "governance_files": _check_governance_files(root),
    }
    passed_count = sum(1 for item in checks.values() if item.get("passed"))
    all_passed = passed_count == len(checks)
    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "all_passed": all_passed,
        "passed_count": passed_count,
        "total_checks": len(checks),
        "elapsed_ms": round((time.perf_counter() - started) * 1e3, 2),
        "checks": checks,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run tool-graph v4.0.0 community health invariant audit.")
    parser.add_argument("--root", default=None, help="Repository root directory")
    parser.add_argument("--compact", action="store_true", help="Emit single-line compact JSON")
    parser.add_argument("--self-check", action="store_true", help="Run full audit and exit 0 iff all checks pass")
    args = parser.parse_args(argv)

    report = run_community_health_audit(args.root)
    if args.compact:
        print(json.dumps(report, separators=(",", ":"), ensure_ascii=False))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.self_check:
        print(f"PASS={report['all_passed']}")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
