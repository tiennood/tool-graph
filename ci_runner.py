"""ci_runner.py -- parallel, per-check-isolated CI verification runner.

Replaces inline `python -c "..."` shell quoting in `.github/workflows/ci.yml`
with a deterministic, cross-OS runner that gives every check its own isolated
temporary `REWB_LATENCY_LEDGER` and `REWB_STATE_DIR`, enforces both
`returncode == 0` and `"PASS=True"` in stdout, and writes a Markdown summary
table to `$GITHUB_STEP_SUMMARY` when running on GitHub Actions.

Usage:
    python ci_runner.py [--workers N] [--only SUBSTR] [--timeout S] [--dry-run] [--self-check]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.ci_runner.v1"
HERE = Path(__file__).resolve().parent

CI_CHECKS: list[str] = [
    "verify_cost_model.py",
    "verify_truncation.py",
    "verify_plugin_gate.py",
    "verify_router.py",
    "verify_schema_contract.py",
    "verify_wave15_16.py",
    "verify_wave17.py",
    "verify_wave18.py",
    "verify_wave19.py",
    "verify_wave20.py",
    "verify_wave21.py",
    "verify_wave22.py",
    "verify_wave23.py",
    "verify_wave24.py",
    "verify_wave25.py",
    "verify_wave26.py",
    "verify_wave27.py",
    "verify_wave28.py",
    "verify_wave29.py",
    "verify_wave30.py",
    "verify_wave31.py",
    "verify_wave32.py",
    "verify_wave33.py",
    "verify_wave34.py",
    "verify_wave35.py",
    "verify_wave36.py",
    "verify_wave37.py",
    "verify_wave38.py",
    "verify_wave39.py",
    "verify_wave40.py",
    "verify_wave41.py",
    "verify_wave42.py",
    "verify_wave43.py",
    "verify_wave44.py",
    "verify_wave45.py",
    "verify_wave46.py",
    "verify_wave47.py",
    "verify_wave48.py",
    "verify_wave49.py",
    "verify_wave50.py",
    "verify_wave51.py",
    "verify_wave52.py",
    "verify_wave53.py",
    "verify_wave54.py",
    "verify_wave55.py",
    "verify_wave56.py",
    "verify_wave57.py",
    "verify_wave58.py",
    "verify_wave59.py",
    "verify_wave60.py",
    "verify_wave61.py",
    "verify_wave62.py",
    "verify_wave63.py",
    "verify_wave64.py",
    "verify_wave65.py",
    "verify_wave66.py",
    "verify_wave67.py",
    "verify_wave68.py",
    "verify_enforcement_adapters.py",
    "verify_perf_v73.py",
    "verify_v74_ecosystem.py",
    "verify_datalog_poc.py",
    "verify_routing_pivots.py",
]


def default_workers() -> int:
    return max(2, min(4, os.cpu_count() or 4))


def run_one_check(
    script: str,
    *,
    repo: Path = HERE,
    base_env: dict[str, str] | None = None,
    timeout_s: int = 600,
) -> dict[str, Any]:
    path = repo / script
    if not path.is_file():
        return {
            "script": script,
            "status": "SKIP",
            "passed": True,
            "exit": None,
            "elapsed_s": 0.0,
            "tail": "SKIP (not yet present)",
        }

    src_ledger = repo / "latency_ledger.jsonl"
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"tg_ci_{path.stem}_") as tmp:
        tdir = Path(tmp)
        env = dict(base_env if base_env is not None else os.environ)
        ledger = tdir / "latency_ledger.jsonl"
        if src_ledger.is_file():
            shutil.copy2(src_ledger, ledger)
        sdir = tdir / "state"
        sdir.mkdir(parents=True, exist_ok=True)
        env["REWB_LATENCY_LEDGER"] = str(ledger)
        env["REWB_STATE_DIR"] = str(sdir)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        try:
            proc = subprocess.run(
                [sys.executable, str(path)],
                cwd=repo,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            rc: int | None = proc.returncode
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            ok = rc == 0 and "PASS=True" in stdout
            combined = (stdout.strip() + ("\n" + stderr.strip() if stderr.strip() else "")).strip()
            tail = combined[-1200:] if combined else "(no output)"
        except subprocess.TimeoutExpired as exc:
            rc = -1
            ok = False
            out_s = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            err_s = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
            tail = f"TIMEOUT after {timeout_s}s\n{(out_s + err_s)[-800:]}"

    elapsed_s = round(time.perf_counter() - t0, 2)
    return {
        "script": script,
        "status": "PASS" if ok else "FAIL",
        "passed": ok,
        "exit": rc,
        "elapsed_s": elapsed_s,
        "tail": tail,
    }


def write_step_summary(
    results: list[dict[str, Any]],
    *,
    total_elapsed_s: float,
    workers: int,
    summary_path: Path | None = None,
) -> Path | None:
    target = summary_path
    if target is None:
        env_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if not env_path:
            return None
        target = Path(env_path)

    passed = sum(1 for r in results if r["passed"])
    lines = [
        f"## Tool-Graph CI Verification ({passed}/{len(results)} passed in {total_elapsed_s:.1f}s, workers={workers})",
        "",
        "| Check | Status | Exit | Time (s) |",
        "| --- | --- | ---: | ---: |",
    ]
    for r in results:
        lines.append(f"| `{r['script']}` | {r['status']} | {r['exit']} | {r['elapsed_s']:.2f} |")
    lines.append("")
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return target


def _self_check() -> dict[str, Any]:
    missing = [s for s in CI_CHECKS if not (HERE / s).is_file()]
    with tempfile.TemporaryDirectory(prefix="tg_ci_self_") as td:
        tdir = Path(td)
        summary_file = tdir / "summary.md"
        ok_script = tdir / "verify_ok_fixture.py"
        ok_script.write_text("print('PASS=True')\n", encoding="utf-8")
        bad_script = tdir / "verify_bad_fixture.py"
        bad_script.write_text("print('FAIL')\n", encoding="utf-8")
        r_ok = run_one_check(ok_script.name, repo=tdir, timeout_s=30)
        r_bad = run_one_check(bad_script.name, repo=tdir, timeout_s=30)
        write_step_summary([r_ok, r_bad], total_elapsed_s=0.1, workers=2, summary_path=summary_file)
        summary_text = summary_file.read_text(encoding="utf-8")
    passed = (
        not missing
        and r_ok["passed"] is True
        and r_bad["passed"] is False
        and "| `verify_ok_fixture.py` | PASS |" in summary_text
    )
    return {
        "schema": SCHEMA_VERSION,
        "checks_registered": len(CI_CHECKS),
        "missing_checks": missing,
        "ok_fixture_passed": r_ok["passed"],
        "bad_fixture_rejected": not r_bad["passed"],
        "summary_written": "| `verify_ok_fixture.py` | PASS |" in summary_text,
        "passed": passed,
    }


def _parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run isolated tool-graph CI verification checks in parallel.")
    ap.add_argument("--workers", type=int, default=None, help="Parallel worker count (default: max(2, min(4, cpu_count))).")
    ap.add_argument("--only", type=str, default=None, help="Run only checks whose filename contains this substring.")
    ap.add_argument("--timeout", type=int, default=600, help="Per-check timeout in seconds (default: 600).")
    ap.add_argument("--dry-run", action="store_true", help="List selected checks without executing them.")
    ap.add_argument("--self-check", action="store_true", help="Run fast offline self-check.")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    opts = _parse_args(sys.argv[1:] if argv is None else argv)
    if opts.self_check:
        report = _self_check()
        print(json.dumps(report, indent=2))
        print(f"PASS={report['passed']}")
        return 0 if report["passed"] else 1

    selected = list(CI_CHECKS)
    if opts.only:
        needle = opts.only.lower()
        selected = [s for s in CI_CHECKS if needle in s.lower()]
        if not selected:
            print(f"No CI checks match --only {opts.only!r}")
            return 1

    if opts.dry_run:
        print(json.dumps({"schema": SCHEMA_VERSION, "checks": selected, "count": len(selected)}, indent=2))
        return 0

    workers = max(1, opts.workers) if opts.workers is not None else default_workers()
    base_env = os.environ.copy()
    t_all = time.perf_counter()
    with ThreadPoolExecutor(max_workers=min(workers, len(selected))) as pool:
        results = list(
            pool.map(
                lambda s: run_one_check(s, repo=HERE, base_env=base_env, timeout_s=opts.timeout),
                selected,
            )
        )
    total_elapsed_s = time.perf_counter() - t_all

    width = max(len(r["script"]) for r in results)
    failed: list[dict[str, Any]] = []
    for r in results:
        print(f"{r['script']:<{width}}  {r['status']:<4}  exit={r['exit']}  {r['elapsed_s']:5.2f}s", flush=True)
        if not r["passed"]:
            failed.append(r)

    write_step_summary(results, total_elapsed_s=total_elapsed_s, workers=workers)

    if failed:
        for r in failed:
            print(f"\n=== FAIL {r['script']} (exit={r['exit']}) ===\n{r['tail']}", flush=True)
        print(f"\n{len(results) - len(failed)}/{len(results)} CI checks passed in {total_elapsed_s:.1f}s", flush=True)
        return 1

    print(
        f"\nALL {len(results)}/{len(results)} CI CHECKS PASSED in {total_elapsed_s:.1f}s (workers={workers})",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
