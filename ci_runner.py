"""ci_runner.py -- parallel, per-check-isolated CI verification runner.

Replaces inline `python -c "..."` shell quoting in `.github/workflows/ci.yml`
with a deterministic, cross-OS runner that gives every check its own isolated
temporary `REWB_LATENCY_LEDGER` and `REWB_STATE_DIR`. A zero exit and a stdout
`PASS=True` marker are required to pass. Only explicitly optional checks may
report `SKIP=True`. GitHub Actions gets a Markdown summary.

Impact mode selects the full registry for an incomplete Git comparison, a
non-Python change, or any file without a known check. Only an empty change
list needs no checks.

Usage:
    python ci_runner.py [--workers N] [--only SUBSTR] [--timeout S] [--dry-run] [--self-check]
    python ci_runner.py [--impact-git | --impact-of FILES] [--dry-run]
    python ci_runner.py --evidence PATH [--clean-env] [--only SUBSTR]
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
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

OPTIONAL_CI_CHECKS = {"verify_determinism.py"}  # Requires a local APK fixture.
CLEAN_ENV_MASKED_PACKAGES: tuple[str, ...] = ("magika", "androguard", "granian", "pysat")


def default_workers() -> int:
    return max(2, min(4, os.cpu_count() or 4))


def classify_result(returncode: int, stdout: str) -> str:
    """Require one unambiguous stdout result; log substrings are not evidence."""
    if returncode != 0:
        return "FAIL"
    markers = [line for line in map(str.strip, stdout.splitlines()) if line.startswith(("PASS=", "SKIP="))]
    if markers == ["SKIP=True"]:
        return "SKIP"
    # The local verify_postcondition check appends parenthesized details.
    if len(markers) == 1 and re.fullmatch(r"PASS=True(?:\s+\(.*\))?", markers[0]):
        return "PASS"
    return "FAIL"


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
            "status": "FAIL",
            "passed": False,
            "exit": None,
            "elapsed_s": 0.0,
            "tail": "Missing registered check script",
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
            status = classify_result(rc, stdout)
            combined = (stdout.strip() + ("\n" + stderr.strip() if stderr.strip() else "")).strip()
            tail = combined[-1200:] if combined else "(no output)"
            if status == "SKIP" and script in CI_CHECKS and script not in OPTIONAL_CI_CHECKS:
                status = "FAIL"
                tail += "\nRequired CI check cannot skip"
        except subprocess.TimeoutExpired as exc:
            rc = -1
            status = "FAIL"
            out_s = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            err_s = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
            tail = f"TIMEOUT after {timeout_s}s\n{(out_s + err_s)[-800:]}"

    elapsed_s = round(time.perf_counter() - t0, 2)
    return {
        "script": script,
        "status": status,
        "passed": status == "PASS",
        "exit": rc,
        "elapsed_s": elapsed_s,
        "tail": tail,
    }


def _result_counts(results: list[dict[str, Any]]) -> str:
    statuses = [r["status"] for r in results]
    return f"{statuses.count('PASS')}/{len(results)} passed, {statuses.count('SKIP')} skipped, {statuses.count('FAIL')} failed"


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

    lines = [
        f"## Tool-Graph CI Verification ({_result_counts(results)} in {total_elapsed_s:.1f}s, workers={workers})",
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


def evidence_commit(repo: Path = HERE) -> str:
    """Return clean HEAD or '' (including unpacked trees inside another checkout)."""
    if not (repo / ".git").exists():
        return ""

    def git(*args: str) -> bytes:
        return subprocess.check_output(
            ["git", "--no-optional-locks", *args], cwd=repo, stderr=subprocess.DEVNULL, timeout=10
        )

    try:
        head = git("rev-parse", "HEAD").strip()
        if re.fullmatch(rb"[0-9a-f]{40}(?:[0-9a-f]{24})?", head) and not git(
            "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=none"
        ):
            return head.decode("ascii")
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _write_evidence(target: Path, results: list[dict[str, Any]], masked: bool, commit: str) -> None:
    with (HERE / "pyproject.toml").open("rb") as source:
        version = tomllib.load(source)["project"]["version"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9][a-zA-Z0-9.!+_-]*", version):
        raise ValueError("Invalid project version")
    if any(not re.fullmatch(r"verify_[A-Za-z0-9_]+\.py", row["script"]) for row in results):
        raise ValueError("Expected check filenames only")
    payload = {
        "schema": "tg.ci.v1",
        "os": "windows" if sys.platform == "win32" else sys.platform.lower(),
        "mode": "masked" if masked else "normal",
        "version": version,
        "commit": commit if commit and commit == evidence_commit(HERE) else "",
        "python": platform.python_version(),
        "results": [{key: row[key] for key in ("script", "status", "exit", "elapsed_s")} for row in results],
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as td:
        tmp = Path(td) / "evidence.json"
        tmp.write_text(json.dumps(payload, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        os.replace(tmp, target)


def _self_check() -> dict[str, Any]:
    import io
    from contextlib import redirect_stderr
    from unittest.mock import patch

    missing = [s for s in CI_CHECKS if not (HERE / s).is_file()]
    with tempfile.TemporaryDirectory(prefix="tg_ci_self_") as td:
        tdir = Path(td)
        summary_file = tdir / "summary.md"
        ok_script = tdir / "verify_ok_fixture.py"
        ok_script.write_text("print('PASS=True')\n", encoding="utf-8")
        bad_script = tdir / "verify_bad_fixture.py"
        bad_script.write_text("print('NOT_PASS=True\\nPASS=Trueish\\nlog: PASS=True')\n", encoding="utf-8")
        skip_script = tdir / "verify_determinism.py"
        skip_script.write_text("print('SKIP=True')\n", encoding="utf-8")
        required = tdir / next(name for name in CI_CHECKS if name not in OPTIONAL_CI_CHECKS)
        required.write_text("print('SKIP=True')\n", encoding="utf-8")
        r_ok = run_one_check(ok_script.name, repo=tdir, timeout_s=30)
        r_bad = run_one_check(bad_script.name, repo=tdir, timeout_s=30)
        r_skip = run_one_check(skip_script.name, repo=tdir, timeout_s=30)
        r_required = run_one_check(required.name, repo=tdir, timeout_s=30)
        r_missing = run_one_check("verify_missing_fixture.py", repo=tdir, timeout_s=30)
        write_step_summary([r_ok, r_bad, r_skip, r_missing], total_elapsed_s=0.1, workers=2, summary_path=summary_file)
        summary_text = summary_file.read_text(encoding="utf-8")
        evidence = tdir / "reports" / "ci.json"
        head = "a" * 40
        no_checkout = evidence_commit(tdir) == ""
        outputs = [head.encode(), b"", head.encode(), b"?? new.py", OSError()]
        with patch.object(Path, "exists", return_value=True), patch.object(subprocess, "check_output", side_effect=outputs):
            git_states = [evidence_commit(tdir) for _ in range(3)]
        rows = [r_ok, r_bad, r_skip, r_missing]
        with patch(f"{__name__}.evidence_commit", return_value=head) as current:
            _write_evidence(evidence, rows, False, head)
            normal = json.loads(evidence.read_text(encoding="utf-8"))
            current.return_value = "b" * 40
            _write_evidence(evidence, rows, True, head)
            masked = json.loads(evidence.read_text(encoding="utf-8"))
        with patch.object(os, "replace", side_effect=OSError()):
            try:
                _write_evidence(evidence, rows, False, "")
            except OSError:
                pass
        preserved = json.loads(evidence.read_text(encoding="utf-8")) == masked and list(evidence.parent.iterdir()) == [evidence]
        rejected = True
        with redirect_stderr(io.StringIO()):
            for arg in ("--self-check", "--dry-run", "--impact-git", "--impact-of=x.py", "--evidence=other.json", "--only="):
                try:
                    _parse_args(["--evidence", str(evidence), arg])
                except SystemExit as exc:
                    rejected &= exc.code == 2
                else:
                    rejected = False
        with patch.object(subprocess, "check_output", return_value=b"") as git:
            empty = detect_git_changed_files(tdir)
            git.side_effect = lambda cmd, **kw: b"new file.py\0" if "--others" in cmd else b""
            untracked = detect_git_changed_files(tdir)
            git.side_effect = [b"known.py\0", subprocess.CalledProcessError(1, "git")]
            failed = detect_git_changed_files(tdir)
        targeted = resolve_impacted_ci_checks([required.name], repo=tdir)
        fallback = all(resolve_impacted_ci_checks([required.name, name], repo=tdir) == CI_CHECKS for name in (
            "pyproject.toml", "MANIFEST.in", "rules/config.toml", "unknown.py", bad_script.name,
        ))
    checks = {
        "evidence_git_states": no_checkout and git_states == [head, "", ""],
        "evidence_modes": (
            normal["mode"] == "normal" and normal["commit"] == head
            and masked["mode"] == "masked" and masked["commit"] == ""
        ),
        "evidence_fields": (
            set(normal) == {"schema", "os", "mode", "version", "commit", "python", "results"}
            and normal["schema"] == "tg.ci.v1" and normal["python"] == platform.python_version()
            and normal["results"] == [{k: v for k, v in row.items() if k not in ("tail", "passed")} for row in rows]
        ),
        "evidence_atomic": preserved,
        "evidence_conflicts_rejected": rejected,
        "ok_fixture_passed": r_ok["passed"] is True and r_ok["status"] == "PASS",
        "bad_fixture_rejected": r_bad["passed"] is False and r_bad["status"] == "FAIL" and r_bad["exit"] == 0,
        "skip_fixture_not_passed": r_skip["passed"] is False and r_skip["status"] == "SKIP",
        "required_skip_rejected": r_required["status"] == "FAIL" and r_required["exit"] == 0,
        "optional_registered": {skip_script.name} == OPTIONAL_CI_CHECKS and skip_script.name in CI_CHECKS,
        "local_skip_preserved": classify_result(0, "SKIP=True") == "SKIP",
        "empty_git_no_checks": empty == [] and resolve_impacted_ci_checks(empty) == [],
        "untracked_detected": untracked == ["new file.py"],
        "failed_git_full_suite": failed is None and resolve_impacted_ci_checks(failed) == CI_CHECKS,
        "targeted_selection": targeted == [required.name],
        "unknown_or_config_full_suite": fallback,
        "missing_fixture_failed": r_missing["passed"] is False and r_missing["status"] == "FAIL" and r_missing["exit"] is None,
        "nonzero_rejected": all(classify_result(1, marker) == "FAIL" for marker in ("PASS=True", "SKIP=True")),
        "ambiguous_rejected": all(classify_result(0, text) == "FAIL" for text in (
            "", "log: SKIP=True", "SKIP=Trueish", "PASS=True\nPASS=False", "PASS=True\nSKIP=True",
        )),
        "legacy_details_passed": classify_result(0, "PASS=True  (honest=True)") == "PASS",
        "summary_written": all(text in summary_text for text in (
            "1/4 passed, 1 skipped, 2 failed", "| `verify_ok_fixture.py` | PASS |",
            f"| `{skip_script.name}` | SKIP |", "| `verify_missing_fixture.py` | FAIL |",
        )),
    }
    return {
        "schema": SCHEMA_VERSION,
        "checks_registered": len(CI_CHECKS),
        "missing_checks": missing,
        **checks,
        "passed": not missing and all(checks.values()),
    }


def resolve_impacted_ci_checks(changed_files: list[str] | None, *, repo: Path = HERE) -> list[str]:
    """Narrow only if every changed path maps to a known module and at least one check."""
    if changed_files is None:
        return list(CI_CHECKS)
    if not changed_files:
        return []
    paths = [Path(raw) for raw in changed_files]
    if any(p.suffix != ".py" or p.name in {"setup.py", "ci_runner.py", "__init__.py"} for p in paths):
        return list(CI_CHECKS)

    from functools import cache

    import generate_arch_map as gam  # noqa: PLC0415

    inventory = gam.source_inventory(repo)
    if inventory.syntax_issues:
        return list(CI_CHECKS)
    for path in paths:
        canonical = inventory.modules.get(path.stem)
        if canonical is None or repo / path not in inventory.sources or repo / path not in {canonical, repo / path.name}:
            return list(CI_CHECKS)
    ci_set = set(CI_CHECKS)
    impacted: set[str] = set()

    @cache
    def callers(module: str) -> set[str]:
        report = gam.impact_analysis(module, repo, inventory=inventory)
        return set(report["ast_importers"]) | {
            Path(ref["file"]).name for ref in report["text_and_workflow_refs"] if ref["file"].endswith(".py")
        }

    # Check each path separately: a covered file must not mask an unknown one.
    for path in paths:
        direct = callers(path.stem)
        checks = ci_set & (direct | {path.name})
        for caller in direct:  # second hop: hub -> adapter -> verify_*
            if not caller.startswith("verify_"):
                checks.update(ci_set & callers(Path(caller).stem))
        if not checks:
            return list(CI_CHECKS)
        impacted.update(checks)

    return [s for s in CI_CHECKS if s in impacted]


def detect_git_changed_files(repo: Path = HERE) -> list[str] | None:
    """Return None if any comparison failed, never conflate failure and a clean tree."""
    changed: set[str] = set()
    diff = ["git", "diff", "--name-only", "--no-renames", "-z"]
    for cmd in (
        [*diff, "HEAD"],
        [*diff, "--cached"],
        [*diff, "origin/main...HEAD"],
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
    ):
        try:
            output = subprocess.check_output(cmd, cwd=repo, stderr=subprocess.DEVNULL, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        changed.update(filter(None, output.decode("utf-8", "surrogateescape").split("\0")))
    return sorted(changed)


def _parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run isolated tool-graph CI verification checks in parallel.")
    ap.add_argument("--workers", type=int, default=None, help="Parallel worker count (default: max(2, min(4, cpu_count))).")
    ap.add_argument("--only", action="append", metavar="SUBSTR", help="Run only checks whose filename contains this substring.")
    impact = ap.add_mutually_exclusive_group()
    impact.add_argument("--impact-of", help="Comma-separated changed files; unknown impact selects the full suite.")
    impact.add_argument("--impact-git", action="store_true", help="Include untracked files and changes against HEAD and origin/main; incomplete comparisons select the full suite.")
    ap.add_argument("--clean-env", action="store_true", help="Simulate clean GitHub CI runner (mask optional deps: magika, androguard, granian, pysat).")
    ap.add_argument("--timeout", type=int, default=600, help="Per-check timeout in seconds (default: 600).")
    ap.add_argument("--dry-run", action="store_true", help="List selected checks without executing them.")
    ap.add_argument("--self-check", action="store_true", help="Run fast offline self-check.")
    ap.add_argument("--evidence", action="append", metavar="PATH", help="Atomically write single-mode tg.ci.v1 JSON, including failures.")
    opts = ap.parse_args(argv)
    if opts.evidence:
        if len(opts.evidence) != 1 or not opts.evidence[0].strip():
            ap.error("provide exactly one non-empty --evidence PATH")
        if opts.only and (len(opts.only) != 1 or not opts.only[0].strip()):
            ap.error("--evidence accepts at most one non-empty --only SUBSTR")
        if opts.self_check or opts.dry_run or opts.impact_git or opts.impact_of is not None:
            ap.error("--evidence requires a single execution without --self-check, --dry-run or impact selection")
        opts.evidence = Path(opts.evidence[0])
    if opts.only:
        opts.only = opts.only[-1]
    return opts


def main(argv: list[str] | None = None) -> int:
    opts = _parse_args(sys.argv[1:] if argv is None else argv)
    if opts.self_check:
        report = _self_check()
        print(json.dumps(report, indent=2))
        print(f"PASS={report['passed']}")
        return 0 if report["passed"] else 1

    dual_mode = False
    selected = list(CI_CHECKS)
    if opts.impact_of is not None or opts.impact_git:
        changed = (
            [x.strip() for x in opts.impact_of.split(",") if x.strip()]
            if opts.impact_of is not None
            else detect_git_changed_files(HERE)
        )
        selected = resolve_impacted_ci_checks(changed, repo=HERE)
        dual_mode = True
        if changed is None:
            print("Git change detection incomplete; selecting all registered CI checks.", file=sys.stderr)
        elif selected == CI_CHECKS:
            print("Broad or unknown change impact; selecting all registered CI checks.", file=sys.stderr)
    elif opts.only:
        needle = opts.only.lower()
        selected = [s for s in CI_CHECKS if needle in s.lower()]
        if not selected:
            print(f"No CI checks match --only {opts.only!r}")
            return 1

    if opts.dry_run:
        print(json.dumps({"schema": SCHEMA_VERSION, "checks": selected, "count": len(selected), "dual_mode": dual_mode}, indent=2))
        return 0
    if not selected:
        print("No changed files (0 checks needed)")
        return 0

    workers = max(1, opts.workers) if opts.workers is not None else default_workers()
    base_env = os.environ.copy()
    modes = [False, True] if (dual_mode and not opts.clean_env) else [bool(opts.clean_env)]
    commit = evidence_commit(HERE) if opts.evidence else ""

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
        if opts.evidence:
            try:
                _write_evidence(opts.evidence, results, clean_flag, commit)
            except (OSError, KeyError, TypeError, ValueError) as exc:
                print(f"Cannot write CI evidence ({type(exc).__name__})", file=sys.stderr)
                return 1

        width = max(len(r["script"]) for r in results)
        failed: list[dict[str, Any]] = []
        for r in results:
            print(f"{r['script']:<{width}}  {r['status']:<4}  exit={r['exit']}  {r['elapsed_s']:5.2f}s", flush=True)
            if r["status"] == "FAIL":
                failed.append(r)

        if not dual_mode:
            write_step_summary(results, total_elapsed_s=total_elapsed_s, workers=workers)

        if failed or any(r["status"] == "SKIP" for r in results):
            for r in failed:
                print(f"\n=== FAIL [{mode_label}] {r['script']} (exit={r['exit']}) ===\n{r['tail']}", flush=True)
                one_ln = " | ".join(ln.strip() for ln in str(r["tail"]).splitlines()[-5:] if ln.strip())[:360]
                print(f"::error file={r['script']}::[{mode_label}] FAIL (exit={r['exit']}): {one_ln}", flush=True)
            print(f"\nCI checks: {_result_counts(results)} in {total_elapsed_s:.1f}s [{mode_label}]", flush=True)
            if failed:
                return 1
            continue

        print(
            f"\nALL {len(results)}/{len(results)} CI CHECKS PASSED in {total_elapsed_s:.1f}s (workers={workers}, mode={mode_label})",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
