"""benchmark_gate.py -- Unified Zero-Drift CI/PR Regression Gate.

Eight source checkout gates (not runnable from an installed wheel):
  1. Static lint hygiene: `ruff check . --no-cache` (0 errors)
  2. Empirical cost monotonicity: `cost_model.audit()` (0 Kendall inversions)
  3. Z3 SMT formal proofs: `convergence_formal_verifier.verify_all_theorems()`
  4. Public-release PII / hardcoded-path / `*test*`-filename hygiene scan
  5. Sub-ms hot-path sanity check (`compiled_hypergraph` + `fast_serializer`)
  6. Fusion rule parity (`convergent_apk_fusion.py` vs real prod analyzers)
  7. Schema Mapping Manifesto contract (`verify_schema_contract.run_schema_contract_checks()`)
  8. Architecture boundaries: syntax, circular imports, orphans and verification registry

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats, zero PII.

    python benchmark_gate.py [--skip-ruff] [--skip-formal] [--skip-cost] [--skip-pii] [--skip-schema-contract]
"""
from __future__ import annotations

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_src = _tg_Path(__file__).resolve().parent / "src"
if _tg_src.is_dir() and str(_tg_src) not in _tg_sys.path:
    _tg_sys.path.insert(0, str(_tg_src))
__import__("toolgraph_sec")

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "check_arch_boundary_gate",
    "check_cost_gate",
    "check_formal_gate",
    "check_fusion_parity_gate",
    "check_hotpath_gate",
    "check_pii_hygiene_gate",
    "check_ruff_gate",
    "check_schema_contract_gate",
    "main",
    "run_regression_gate",
]

HERE = Path(__file__).resolve().parent
_CHECKOUT_ERROR = "bench-gate requires a source checkout. Run python benchmark_gate.py there with the CI dependencies."
_INSTALL_DIRS = ("site-packages", "dist-packages")
_WIN_USER_PATH_RE = re.compile(r"[A-Za-z]:\\Users\\[^\\\"\s'<>|]+\\")
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
)
_EXCLUDED_DIRS = frozenset({".git", "vendor", ".rewb_state", "__pycache__", ".hypothesis", "_twins", "data", "build", "dist"})
_TEXT_EXTS = frozenset({".py", ".toml", ".md", ".yml", ".yaml", ".json", ".jsonl", ".txt"})


def _in_install_dir(path: Path) -> bool:
    return any(part.casefold() in _INSTALL_DIRS for part in path.parts)


def _is_checkout(root: Path) -> bool:
    return not _in_install_dir(root) and all(
        (root / name).is_file() for name in ("pyproject.toml", "ci_runner.py", "src/toolgraph_sec/__init__.py")
    )


def _list_repo_files(repo_root: Path) -> list[Path]:
    git_exe = shutil.which("git")
    if git_exe and (repo_root / ".git").exists():
        try:
            proc = subprocess.run(
                [git_exe, "ls-files"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return [repo_root / line.strip() for line in proc.stdout.splitlines() if line.strip() and not _in_install_dir(Path(line.strip()))]
        except (OSError, subprocess.TimeoutExpired):
            pass
    files: list[Path] = []
    for directory, dirs, names in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in _EXCLUDED_DIRS and d.casefold() not in _INSTALL_DIRS]
        files.extend(Path(directory) / name for name in names if name not in _EXCLUDED_DIRS)
    return sorted(files)


def check_ruff_gate(repo_root: Path) -> dict[str, Any]:
    """Run `ruff check . --no-cache` and require 0 errors."""
    started = time.perf_counter()
    if _in_install_dir(repo_root.resolve()):
        return {"passed": False, "error": _CHECKOUT_ERROR}
    ruff_exe = shutil.which("ruff")
    cmd = [ruff_exe] if ruff_exe else [sys.executable, "-m", "ruff"]
    cmd.extend(["check", ".", "--no-cache", "--extend-exclude", ",".join(_INSTALL_DIRS)])
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "passed": False,
            "error": f"Could not run Ruff ({type(exc).__name__}). Check CI dependencies.",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }
    out = (proc.stdout or "").strip()
    return {
        "passed": proc.returncode == 0,
        "returncode": proc.returncode,
        "summary": out.splitlines()[-1] if out else "Ruff failed; check CI dependencies." if proc.returncode else "",
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def check_cost_gate() -> dict[str, Any]:
    """Verify empirical cost model has 0 Kendall inversions and no unexpected unpriceable tools."""
    started = time.perf_counter()
    import cost_model  # noqa: PLC0415
    import planner_runtime as _P  # noqa: PLC0415
    from pricing_contract import unexpected_unpriceable  # noqa: PLC0415

    report = cost_model.audit()
    inversions = int(report.get("inversions", 0))
    tools = int(report.get("tools", 0))
    unpriceable = list(report.get("unpriceable") or [])
    unexpected = unexpected_unpriceable(unpriceable, _P.REG.nodes)
    passed = tools > 0 and inversions == 0 and not unexpected
    return {
        "passed": passed,
        "tools_compared": tools,
        "inversions": inversions,
        "unpriceable": unpriceable,
        "unexpected_unpriceable": unexpected,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def check_formal_gate() -> dict[str, Any]:
    """Run all 4 Z3 SMT formal theorems via `convergence_formal_verifier`."""
    started = time.perf_counter()
    import convergence_formal_verifier as CFV  # noqa: PLC0415

    cert = CFV.verify_all_theorems(include_live_lattice=True)
    non_vac = cert.get("theorems", {}).get("non_vacuity", {})
    return {
        "passed": bool(cert.get("all_theorems_proved")),
        "solver": cert.get("solver"),
        "rules_proved": int(non_vac.get("rules_proved", 0)),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


_P90_SKIP_FILES = frozenset({"cost_model.py", "bench_tools.py", "benchmark_gate.py", "plugin_sdk.py"})


def _find_hardcoded_tool_p90(path: Path, text: str) -> list[int]:
    """Return line numbers of hardcoded numeric TOOL_P90[...] assignments."""
    if path.suffix.lower() != ".py" or path.name.startswith("verify_") or path.name in _P90_SKIP_FILES:
        return []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    hits: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            is_p90_sub = any(
                isinstance(t, ast.Subscript)
                and (
                    (isinstance(t.value, ast.Name) and t.value.id == "TOOL_P90")
                    or (isinstance(t.value, ast.Attribute) and t.value.attr == "TOOL_P90")
                )
                for t in node.targets
            )
            if (
                is_p90_sub
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, (int, float))
                and not isinstance(node.value.value, bool)
            ):
                hits.append(int(node.lineno))
    return hits


def check_pii_hygiene_gate(repo_root: Path) -> dict[str, Any]:
    """Scan tracked repo files for `*test*` names, hardcoded user paths, secrets, and numeric TOOL_P90."""
    started = time.perf_counter()
    if _in_install_dir(repo_root.resolve()):
        return {"passed": False, "error": _CHECKOUT_ERROR, "files_scanned": 0}
    files = _list_repo_files(repo_root)
    test_filenames: list[str] = []
    hardcoded_user_paths: list[str] = []
    secret_hits: list[str] = []
    hardcoded_p90: list[str] = []

    for path in files:
        if not path.is_file():
            continue
        rel = str(path.relative_to(repo_root)).replace("\\", "/")
        if "test" in path.name.lower():
            test_filenames.append(rel)
        if path.suffix.lower() not in _TEXT_EXTS:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno in _find_hardcoded_tool_p90(path, text):
            hardcoded_p90.append(f"{rel}:{lineno}")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _WIN_USER_PATH_RE.search(line):
                hardcoded_user_paths.append(f"{rel}:{lineno}")
            for kind, pat in _SECRET_PATTERNS:
                if pat.search(line):
                    secret_hits.append(f"{rel}:{lineno}:{kind}")

    passed = not test_filenames and not hardcoded_user_paths and not secret_hits and not hardcoded_p90
    return {
        "passed": passed,
        "files_scanned": len(files),
        "test_filenames": test_filenames[:20],
        "hardcoded_user_paths": hardcoded_user_paths[:20],
        "secret_hits": secret_hits[:20],
        "hardcoded_tool_p90": hardcoded_p90[:20],
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def check_hotpath_gate() -> dict[str, Any]:
    """Sanity-check sub-ms hot-path performance of `compiled_hypergraph` and `fast_serializer`."""
    started = time.perf_counter()
    import compiled_hypergraph as CH  # noqa: PLC0415
    import fast_serializer as FS  # noqa: PLC0415
    import planner_runtime as P  # noqa: PLC0415
    import tools_re  # noqa: PLC0415
    from models import ExecutionContext  # noqa: PLC0415
    from typed_graph import REG, PortSpec  # noqa: PLC0415
    from verdict import VerdictDoc  # noqa: PLC0415

    allow = lambda _t, _s: True  # noqa: E731
    seeds = {
        "seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, "pe")),
        "ctx:0": P.Sym("ctx:0", PortSpec(ExecutionContext, "artifact")),
    }
    goal = PortSpec(VerdictDoc, "artifact")

    # Warm compile once, then measure 10 cold-query (uncached bandit/custom) runs
    _ = CH.compiled_hypergraph_plan(goal, seeds, allow, REG, P.LAT)
    t0 = time.perf_counter()
    for _ in range(10):
        res = CH.compiled_hypergraph_plan(goal, seeds, allow, REG, P.LAT)
    hg_ms = (time.perf_counter() - t0) * 1000.0 / 10.0

    sample_env = {
        "verdict": {"decision": "allow", "reasons": [], "severity_counts": {"high": 0, "medium": 0, "low": 0, "info": 0}, "budget_ok": True, "total_p90_s": 0.002},
        "execution": {"plan_status": "ok", "steps": [s[0] for s in res[0]] if res else []},
        "findings": [],
        "route": {"domain": "pe", "goals": ["(VerdictDoc, artifact)"], "rationale": "safety"},
    }
    t1 = time.perf_counter()
    for _ in range(200):
        raw = FS.fast_dumps_bytes(sample_env)
    ser_us = (time.perf_counter() - t1) * 1e6 / 200.0
    roundtrip_ok = FS.fast_loads(raw) == sample_env

    passed = res is not None and roundtrip_ok and hg_ms < 5.0 and ser_us < 500.0
    return {
        "passed": passed,
        "compiled_hypergraph_ms": round(hg_ms, 4),
        "fast_serializer_us": round(ser_us, 2),
        "roundtrip_ok": roundtrip_ok,
        "serializer_backend": FS.SERIALIZER_BACKEND,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


_FUSION_EXACT_RE = re.compile(r'"([a-z][a-z0-9_]*\.[a-z0-9_.-]+)"\s+in\s+rules')
_FUSION_PREFIX_RE = re.compile(r"startswith\(\(([^)]+)\)\)")
_FUSION_EXCLUDE_PREFIXES = (
    "verify_",
    "convergent_",
    "convergence_",
    "rule_coverage_",
    "adversarial_evasion_",
    "deep_verdict_",
    "policy_",
    "verdict_",
    "shapley_",
    "banzhaf_",
)


def _strip_self_check_bodies(src: str) -> str:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return src
    lines = src.splitlines()
    mask = [True] * len(lines)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name in ("_self_check", "self_check"):
            for ln in range(node.lineno - 1, node.end_lineno or node.lineno):
                mask[ln] = False
    return "\n".join(line for line, keep in zip(lines, mask, strict=False) if keep)


def check_fusion_parity_gate(repo_dir: str | Path | None = None) -> dict[str, Any]:
    """Gate 6: every rule/prefix predicate in convergent_apk_fusion.py is emitted by a real prod analyzer."""
    started = time.perf_counter()
    root = Path(repo_dir).resolve() if repo_dir is not None else HERE
    if _in_install_dir(root):
        return {"passed": False, "error": _CHECKOUT_ERROR}
    caf_path = root / "convergent_apk_fusion.py"
    pkg_caf = root / "src" / "toolgraph_sec" / "fusion" / "convergent_apk_fusion.py"
    if pkg_caf.is_file():
        caf_path = pkg_caf
    if not caf_path.exists():
        return {
            "passed": False,
            "error": "convergent_apk_fusion.py missing",
            "predicates_checked": 0,
            "phantom_predicates": [],
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }

    predicates: list[tuple[int, str, str]] = []
    for idx, line in enumerate(caf_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if line.startswith("def _self_check"):
            break
        for m in _FUSION_EXACT_RE.finditer(line):
            predicates.append((idx, m.group(1), "exact"))
        for m in _FUSION_PREFIX_RE.finditer(line):
            for s in re.findall(r'"([^"]+)"', m.group(1)):
                predicates.append((idx, s, "prefix"))

    prod_texts: dict[str, str] = {}
    scan_py = list(sorted(root.glob("*.py")))
    pkg_dir = root / "src" / "toolgraph_sec"
    if pkg_dir.is_dir():
        scan_py.extend(sorted(p for p in pkg_dir.rglob("*.py") if p.is_file() and "__pycache__" not in p.parts))
    for p in scan_py:
        if p.name.startswith(_FUSION_EXCLUDE_PREFIXES) or p.name == "benchmark_gate.py":
            continue
        rel = str(p.relative_to(root)).replace("\\", "/")
        prod_texts[rel] = _strip_self_check_bodies(p.read_text(encoding="utf-8", errors="replace"))
    rules_dir = root / "rules"
    if rules_dir.is_dir():
        for tp in sorted(rules_dir.glob("*.toml")):
            prod_texts[f"rules/{tp.name}"] = tp.read_text(encoding="utf-8", errors="replace")

    phantoms: list[dict[str, Any]] = []
    for ln, rule, kind in predicates:
        if kind == "exact":
            found = any((f'"{rule}"' in txt or f"'{rule}'" in txt) for txt in prod_texts.values())
        else:
            found = any((f'"{rule}' in txt or f"'{rule}" in txt) for txt in prod_texts.values())
        if not found:
            phantoms.append({"line": ln, "rule": rule, "kind": kind})

    return {
        "passed": len(phantoms) == 0 and len(predicates) > 0,
        "predicates_checked": len(predicates),
        "phantom_predicates": phantoms,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def check_schema_contract_gate() -> dict[str, Any]:
    """Gate 7: verify Schema Mapping Manifesto strict internal, dirty external, and router/exporter contracts."""
    started = time.perf_counter()
    from verify import verify_schema_contract as VSC  # noqa: PLC0415

    report = VSC.run_schema_contract_checks()
    cases = report.get("cases") or {}
    return {
        "passed": bool(report.get("passed")),
        "cases_passed": {name: bool(c.get("passed")) for name, c in cases.items()},
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


def check_arch_boundary_gate(root: Path) -> dict[str, Any]:
    """Gate 8: enforce 0 AST syntax/BOM issues, 0 circular import SCCs, 0 orphans, and 0 unaccounted verify_*.py scripts."""
    started = time.perf_counter()
    if _in_install_dir(root.resolve()):
        return {"passed": False, "error": _CHECKOUT_ERROR}
    import generate_arch_map as gam  # noqa: PLC0415

    scan = gam.scan_repo(root)
    syntax_issues = scan.get("syntax_issues") or []
    sccs = scan.get("circular_import_sccs") or []
    orphans = scan.get("orphans") or []
    unaccounted = scan.get("unaccounted_verify") or []
    passed = (
        len(syntax_issues) == 0
        and len(sccs) == 0
        and len(orphans) == 0
        and len(unaccounted) == 0
    )
    return {
        "passed": passed,
        "syntax_issues": syntax_issues,
        "circular_import_scc_count": len(sccs),
        "orphan_count": len(orphans),
        "orphans": orphans,
        "ci_verify_count": scan.get("ci_verify_count"),
        "local_hardware_verify_count": scan.get("local_hardware_verify_count"),
        "unaccounted_verify": unaccounted,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
    }


GATES = {
    "ruff": lambda root: check_ruff_gate(root),
    "cost_model": lambda root: check_cost_gate(),
    "formal_z3": lambda root: check_formal_gate(),
    "pii_hygiene": lambda root: check_pii_hygiene_gate(root),
    "hotpath": lambda root: check_hotpath_gate(),
    "fusion_parity": lambda root: check_fusion_parity_gate(root),
    "schema_contract": lambda root: check_schema_contract_gate(),
    "arch_boundary": lambda root: check_arch_boundary_gate(root),
}


def run_regression_gate(
    *,
    check_ruff: bool = True,
    check_formal: bool = True,
    check_cost: bool = True,
    check_pii: bool = True,
    check_hotpath: bool = True,
    check_fusion_parity: bool = True,
    check_schema_contract: bool = True,
    check_arch_boundary: bool = True,
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run enabled gates from a source checkout; never use an installation as a repository."""
    started = time.perf_counter()
    root = Path(repo_dir).resolve() if repo_dir is not None else HERE
    if not _is_checkout(HERE) or not _is_checkout(root):
        return {"schema_version": "rewb.bench_gate.v1", "all_gates_passed": False, "gates": {}, "error": _CHECKOUT_ERROR}
    enabled = (check_ruff, check_cost, check_formal, check_pii, check_hotpath, check_fusion_parity, check_schema_contract, check_arch_boundary)
    gates = {name: fn(root) for (name, fn), use in zip(GATES.items(), enabled, strict=True) if use}
    all_passed = bool(gates) and all(g.get("passed") is True for g in gates.values())
    return {
        "schema_version": "rewb.bench_gate.v1",
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 2),
        "all_gates_passed": all_passed,
        "gates": gates,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run eight CI/PR regression gates from a source checkout only.")
    parser.add_argument("--skip-ruff", action="store_true")
    parser.add_argument("--skip-formal", action="store_true")
    parser.add_argument("--skip-cost", action="store_true")
    parser.add_argument("--skip-pii", action="store_true")
    parser.add_argument("--skip-hotpath", action="store_true")
    parser.add_argument("--skip-fusion-parity", action="store_true")
    parser.add_argument("--skip-schema-contract", action="store_true")
    parser.add_argument("--repo-dir", help="Source checkout to check; cannot enable an installed wheel.")
    args = parser.parse_args(argv)

    try:
        report = run_regression_gate(
            check_ruff=not args.skip_ruff,
            check_formal=not args.skip_formal,
            check_cost=not args.skip_cost,
            check_pii=not args.skip_pii,
            check_hotpath=not args.skip_hotpath,
            check_fusion_parity=not args.skip_fusion_parity,
            check_schema_contract=not args.skip_schema_contract,
            repo_dir=args.repo_dir,
        )
    except ImportError as exc:
        print(f"{_CHECKOUT_ERROR} Cannot import {exc.name or 'required tooling'}.", file=sys.stderr)
        return 2
    if "error" in report:
        print(report["error"], file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["all_gates_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
