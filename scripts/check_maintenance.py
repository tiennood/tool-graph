"""Offline regressions for cache invalidation, fixture status and pricing policy."""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import benchmark_gate
import ci_runner
from pricing_contract import unexpected_unpriceable
from scripts.check_wheel import ASSETS, clean_env
from scripts.quality_fixtures import TEXT, fixture_tree

# Suite import discovers local samples and may copy legacy temp directories.
with tempfile.TemporaryDirectory() as tmp, patch.object(tempfile, "tempdir", tmp), patch.dict(os.environ, REWB_SAMPLE_DIR=tmp):
    import run_suite


def check_cache(root: Path) -> None:
    # Use the real check name so wheel-specific inputs cannot drift silently.
    name = "verify_wheel_assets.py"
    (root / name).touch()

    def key() -> str:
        return run_suite.compute_check_hash(name, [], root=root)

    # Use the actual committed ledger read-only, never write synthetic measurements.
    shared = run_suite.compute_shared_inputs_hash(ROOT)
    without_ledger = tuple(p for p in run_suite._SHARED_CONFIG_FILES if p != "latency_ledger.jsonl")
    with patch.object(run_suite, "_SHARED_CONFIG_FILES", without_ledger):
        assert shared != run_suite.compute_shared_inputs_hash(ROOT), "Cache ignores bundled ledger"

    for member in (*ASSETS, "pyproject.toml", "integrations/fixture.conf", "plugins/extra.toml", "rules/yara/extra.yar"):
        if member == "latency_ledger.jsonl":
            continue
        asset = root / member
        asset.parent.mkdir(parents=True, exist_ok=True)
        if asset.exists():
            original = asset.read_bytes()
            before = key()
            asset.write_bytes(original + b"\n")
            assert key() != before, f"Cache ignores {member}"
            asset.write_bytes(original)
            continue
        absent = key()
        asset.write_bytes(b"v1")
        added = key()
        asset.write_bytes(b"v2")
        assert len({absent, added, key()}) == 3, f"Cache ignores {member}"
        asset.unlink()  # only the fixture created above in the temporary tree
        assert key() == absent, f"Non-reproducible cache key for {member}"

    deps = {p.relative_to(ROOT).as_posix() for p in run_suite.collect_local_deps(ROOT / "verify/verify_cache_ttl.py")}
    required = {"src/toolgraph_sec/core/cache.py", "src/toolgraph_sec/__init__.py",
                "src/toolgraph_sec/core/__init__.py"}
    assert required <= deps, f"Missing cache dependencies: {sorted(required - deps)}"
    assert "verify/verify_v80_architecture.py" not in deps, "Registry entries leaked into the cache key"

    for wave in (57, 58, 61, 67):
        (root / f"verify_wave{wave}.py").touch()
    for dependency, waves in (("verify_cache_ttl.py", (57, 58, 61)), ("suite_xdist_plugin.py", (61,)),
                              ("verify/verify_v80_architecture.py", (67,))):
        for wave in waves:
            name = f"verify_wave{wave}.py"
            before = key()
            dep_path = root / dependency
            dep_path.parent.mkdir(parents=True, exist_ok=True)
            dep_path.touch()
            assert key() != before, f"{name} ignores {dependency}"
            dep_path.unlink()


def check_sample_cache(root: Path) -> None:
    names = ("verify_p0_fixes.py", "verify_integration_r2_r5.py")
    for name in names:
        (root / name).touch()
    sample = root / "input.txt"
    explicit = "verify_fixture.py"
    suite = [(explicit, [sample.name]), *((name, []) for name in names)]

    def mock_run(cmd, **kwargs):
        if not sample.exists():
            return subprocess.CompletedProcess(cmd, 0, "SKIP=True")
        passed = sample.read_bytes() == TEXT
        return subprocess.CompletedProcess(cmd, int(not passed), f"PASS={passed}")

    def run(code: int, marker: str, count: int) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as log:
            assert run_suite.main([]) == code and log.getvalue().count(marker) == count, marker

    with (patch.object(run_suite, "HERE", root), patch.object(run_suite, "SUITE", suite),
          patch.dict(os.environ, REWB_SUITE_CACHE=str(root / "cache.json")),
          patch.object(subprocess, "run", side_effect=mock_run)):
        run(0, "PASS=True", 3)
        run(0, "[CACHED]", 1)
        assert set(run_suite.load_cache()["entries"]) == {explicit}
        before = sample.stat()
        sample.write_bytes(TEXT.replace(b"1", b"2"))
        os.utime(sample, ns=(before.st_atime_ns, before.st_mtime_ns))
        run(1, "0/3 passed, 0 skipped", 1)
        assert not run_suite.load_cache()["entries"], "Stale PASS after same-size edit"
        sample.write_bytes(TEXT)
        run(0, "PASS=True", 3)
        sample.unlink()
        run(0, "SKIP=True", 3)
        assert not run_suite.load_cache()["entries"], "Stale PASS after removal"


def check_fixtures(root: Path) -> None:
    assert (root / "input.txt").read_bytes() == TEXT, "Invalid PE case requires an existing text file"
    env = dict(clean_env(), REWB_STATE_DIR=str(root / "state"), REWB_SAMPLE_DIR=str(root))
    for script, invalid in (("verify/verify_determinism.py", "missing.apk"), ("verify/verify_multiseed.py", "input.txt")):
        for args, marker, code in (([], "SKIP=True", 0), ([invalid], "PASS=False", 1)):
            result = subprocess.run([sys.executable, "-B", str(ROOT / script), *args],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=30)
            assert result.returncode == code and result.stdout.strip().endswith(marker), (script, marker)
    registered = ci_runner.CI_CHECKS + ci_runner.LOCAL_HARDWARE_ONLY_CHECKS
    assert len(set(registered)) == len(registered), "Duplicate verification registration"
    selection = {n for n, _ in run_suite.SUITE + run_suite.FULL_SUITE}
    assert not (set(ci_runner.LOCAL_HARDWARE_ONLY_CHECKS) - selection), "Missing local check in suite"
    assert all((ROOT / n).is_file() for n in registered), "Missing registered verifier"


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Verification needs Python assertions enabled")
    with fixture_tree() as root:
        gate = benchmark_gate.run_regression_gate(repo_dir=str(root), check_ruff=False, check_cost=False,
            check_formal=False, check_hotpath=False, check_fusion_parity=False, check_schema_contract=False,
            check_arch_boundary=False)
        assert gate["all_gates_passed"] is False and gate["gates"] == {} and "source checkout" in gate["error"]
        check_cache(root)
        check_fixtures(root)
        check_sample_cache(root)
    assert unexpected_unpriceable(["absent", "binwalk_extract", "required"], ["binwalk_extract", "required"]) == ["required"]
    print("PASS=True")
