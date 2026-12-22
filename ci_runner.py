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
    "verify_fixpoint_self_connect.py",
    "verify_adversarial_bypasses.py",
    "verify_routing_pivots.py",
    "verify_advanced_planner.py",
    "verify_determinism.py",
    "verify_online_adaptation.py",
    "verify_retrieval_scaling.py",
    "verify_runtime_healing.py",
    "verify_v77_oss_plugins.py",
    "verify_v80_architecture.py",
    "verify_oss_runtime_contract.py",
    "verify_custom_exchange_export.py",
    "verify_proof_lab_t0_t2.py",
    "verify_proof_lab_c_target.py",
    "verify_proof_lab_c_external_oracle.py",
    "verify_proof_lab_ns_sandbox.py",
    "verify_proof_lab_upstream_cjson.py",
    "verify_proof_lab_cjson_candidate_loop.py",
    "verify_proof_lab_t3_benchmark.py",
    "verify_proof_lab_upstream_stb.py",
    "verify_proof_lab_node_chain.py",
    "verify_wheel_assets.py",
    "verify_findings_model_bridge.py",
    "verify_input_families.py",
    "verify_pkg_archive_extended.py",
    "verify_script_workspace_extended.py",
    "verify_adversarial_edge_cases.py",
    "verify_doc_script_web_extended.py",
]

# Legacy / hardware-coupled verification scripts requiring local Ghidra, WSL, or workstation sample fixtures.
# Explicitly cataloged so every `verify_*.py` in the repository is 100% accounted for (`unaccounted_verify == 0`).
LOCAL_HARDWARE_ONLY_CHECKS: list[str] = [
    "verify_approval.py",
    "verify_autonomous_onboarding.py",
    "verify_cache_ttl.py",
    "verify_clean_samples.py",
    "verify_deep_graph.py",
    "verify_entrypoint.py",
    "verify_expansion.py",
    "verify_fault_injection.py",
    "verify_ghidra_vertical.py",
    "verify_graph_oracle.py",
    "verify_integration_r2_r5.py",
    "verify_latency_ledger.py",
    "verify_m5_regressions.py",
    "verify_map_elites.py",
    "verify_multigoal.py",
    "verify_multiseed.py",
    "verify_ordered_bind.py",
    "verify_p0_fixes.py",
    "verify_packing.py",
    "verify_postcondition.py",
    "verify_schema_fault.py",
    "verify_speedups.py",
    "verify_tier45_hypergraph.py",
    "verify_verdict.py",
    "verify_vertical.py",
    "verify_wave7_wave8.py",
    "verify_wave9.py",
    "verify_wave10.py",
    "verify_wave11.py",
    "verify_wave12.py",
    "verify_wave13_14.py",
    "verify_wsl.py",
    "verify_yara.py",
]

CLEAN_ENV_MASKED_PACKAGES: tuple[str, ...] = ("magika", "androguard", "granian", "pysat")


def default_workers() -> int:
    return max(2, min(4, os.cpu_count() or 4))


def run_one_check(
    script: str,
    *,
    repo: Path = HERE,
    base_env: dict[str, str] | None = None,
    timeout_s: int = 600,
    clean_env: bool = False,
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
        if clean_env:
            clean_site = tdir / "_clean_site"
            clean_site.mkdir(parents=True, exist_ok=True)
            blocked_lit = repr(CLEAN_ENV_MASKED_PACKAGES)
            (clean_site / "sitecustomize.py").write_text(
                "import sys\n"
                f"_BLOCKED = {blocked_lit}\n"
                "class _CleanEnvBlocker:\n"
                "    def find_spec(self, fullname, path, target=None):\n"
                "        if fullname in _BLOCKED or any(fullname.startswith(b + '.') for b in _BLOCKED):\n"
                "            raise ModuleNotFoundError(f'clean-env blocked optional dep: {fullname}', name=fullname)\n"
                "        return None\n"
                "sys.meta_path.insert(0, _CleanEnvBlocker())\n",
                encoding="utf-8",
            )
            prev_pp = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{clean_site}{os.pathsep}{repo}" + (f"{os.pathsep}{prev_pp}" if prev_pp else "")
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


def resolve_impacted_ci_checks(changed_files: list[str], *, repo: Path = HERE) -> list[str]:
    """Resolve all CI_CHECKS transitively or directly referencing any changed module."""
    import generate_arch_map as gam  # noqa: PLC0415

    ci_set = set(CI_CHECKS)
    impacted: set[str] = set()
    frontier: list[str] = []
    seen_mods: set[str] = set()

    for raw in changed_files:
        name = Path(raw.strip()).name
        if not name.endswith(".py"):
            continue
        if name in ci_set:
            impacted.add(name)
        stem = Path(name).stem
        if stem not in seen_mods:
            seen_mods.add(stem)
            frontier.append(stem)

    # 2-hop reverse impact expansion catches hub -> adapter -> verify_* chains
    for _hop in range(2):
        next_frontier: list[str] = []
        for mod in frontier:
            rep = gam.impact_analysis(mod, repo)
            callers = set(rep.get("ast_importers") or [])
            for ref in rep.get("text_and_workflow_refs") or []:
                rf = Path(str(ref.get("file") or "")).name
                if rf.endswith(".py"):
                    callers.add(rf)
            for caller_py in callers:
                if caller_py in ci_set:
                    impacted.add(caller_py)
                c_stem = Path(caller_py).stem
                if not caller_py.startswith("verify_") and c_stem not in seen_mods:
                    seen_mods.add(c_stem)
                    next_frontier.append(c_stem)
        frontier = next_frontier

    return [s for s in CI_CHECKS if s in impacted]


def detect_git_changed_files(repo: Path = HERE) -> list[str]:
    changed: set[str] = set()
    for cmd in (
        ["git", "diff", "--name-only", "HEAD"],
        ["git", "diff", "--name-only", "--cached"],
        ["git", "diff", "--name-only", "origin/main...HEAD"],
    ):
        try:
            proc = subprocess.run(cmd, cwd=repo, capture_output=True, text=True, timeout=10, check=False)
            if proc.returncode == 0:
                for ln in proc.stdout.splitlines():
                    if ln.strip():
                        changed.add(ln.strip())
        except OSError:
            pass
    return sorted(changed)


def _parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run isolated tool-graph CI verification checks in parallel.")
    ap.add_argument("--workers", type=int, default=None, help="Parallel worker count (default: max(2, min(4, cpu_count))).")
    ap.add_argument("--only", type=str, default=None, help="Run only checks whose filename contains this substring.")
    ap.add_argument("--impact-of", type=str, default=None, help="Comma-separated changed files to resolve impacted CI checks.")
    ap.add_argument("--impact-git", action="store_true", help="Auto-detect git changed files and run impacted checks in BOTH full & clean-env modes.")
    ap.add_argument("--clean-env", action="store_true", help="Simulate clean GitHub CI runner (mask optional deps: magika, androguard, granian, pysat).")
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

    dual_mode = False
    selected = list(CI_CHECKS)
    if opts.impact_of or opts.impact_git:
        changed = (
            [x.strip() for x in opts.impact_of.split(",") if x.strip()]
            if opts.impact_of
            else detect_git_changed_files(HERE)
        )
        selected = resolve_impacted_ci_checks(changed, repo=HERE)
        dual_mode = True
        if not selected:
            print(f"No impacted CI checks for changed files: {changed} (0 checks needed)")
            return 0
    elif opts.only:
        needle = opts.only.lower()
        selected = [s for s in CI_CHECKS if needle in s.lower()]
        if not selected:
            print(f"No CI checks match --only {opts.only!r}")
            return 1

    if opts.dry_run:
        print(json.dumps({"schema": SCHEMA_VERSION, "checks": selected, "count": len(selected), "dual_mode": dual_mode}, indent=2))
        return 0

    workers = max(1, opts.workers) if opts.workers is not None else default_workers()
    base_env = os.environ.copy()
    modes = [False, True] if (dual_mode and not opts.clean_env) else [bool(opts.clean_env)]

    for clean_flag in modes:
        mode_label = "CLEAN-ENV" if clean_flag else "FULL-ENV"
        if len(modes) > 1:
            print(f"\n--- Running {len(selected)} impacted check(s) [{mode_label}] ---", flush=True)
        t_all = time.perf_counter()
        with ThreadPoolExecutor(max_workers=min(workers, len(selected))) as pool:
            results = list(
                pool.map(
                    lambda s, cf=clean_flag: run_one_check(
                        s, repo=HERE, base_env=base_env, timeout_s=opts.timeout, clean_env=cf
                    ),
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

        if not dual_mode:
            write_step_summary(results, total_elapsed_s=total_elapsed_s, workers=workers)

        if failed:
            for r in failed:
                print(f"\n=== FAIL [{mode_label}] {r['script']} (exit={r['exit']}) ===\n{r['tail']}", flush=True)
                one_ln = " | ".join(ln.strip() for ln in str(r["tail"]).splitlines()[-5:] if ln.strip())[:360]
                print(f"::error file={r['script']}::[{mode_label}] FAIL (exit={r['exit']}): {one_ln}", flush=True)
            print(f"\n{len(results) - len(failed)}/{len(results)} CI checks passed in {total_elapsed_s:.1f}s [{mode_label}]", flush=True)
            return 1

        print(
            f"\nALL {len(results)}/{len(results)} CI CHECKS PASSED in {total_elapsed_s:.1f}s (workers={workers}, mode={mode_label})",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
