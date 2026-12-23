"""verify_wheel_assets.py -- a wheel/build install must ship the runtime assets.

Regression: the flat-layout wheel only had `data_files`, which installs into the
interpreter prefix (`sys.prefix/rules/...`) and never beside the flat modules.
`latency_ledger.jsonl`, `rewb_config.toml` and `rules/yara/baseline.yar` were
not shipped at all. After a wheel install every tool was unmeasured, the
planner refused every plan (`plan.infeasible`), and any `scan` returned
`inconclusive`.

Checked here:
  1. `setup.py build_py` copies every runtime asset beside the built modules.
  2. A child interpreter, importing from that built tree only, can price the
     graph from the bundled ledger (no environment ledger override).
  3. The shared installed smoke checks API/CLI/OpenAPI/MCP versions and bench-gate.
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

_tg_root = Path(__file__).resolve().parents[1]
if str(_tg_root) not in sys.path:
    sys.path.insert(0, str(_tg_root))

from scripts.check_wheel import ASSETS, clean_env

HERE = Path(__file__).resolve().parents[1]
PY = sys.executable


def main() -> int:
    checks: dict[str, object] = {}
    with tempfile.TemporaryDirectory(prefix="tg_assets_") as tmp:
        lib = Path(tmp) / "build_lib"
        env = clean_env()
        env["REWB_STATE_DIR"] = str(Path(tmp) / "state")
        try:
            # build_py alone has no version metadata. Keep egg-info inside the temporary tree.
            lib.mkdir()
            build = subprocess.run(
                [PY, "setup.py", "build_py", "--build-lib", str(lib), "egg_info", "--egg-base", str(lib)],
                cwd=HERE, capture_output=True, text=True, encoding="utf-8",
                errors="replace", env=env, timeout=180,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"setup.py build_py failed: {type(exc).__name__}", file=sys.stderr)
            print("PASS=False")
            return 1
        checks["build_py_exit_zero"] = build.returncode == 0
        if build.returncode or not (lib / "entrypoint.py").is_file():
            detail = build.stderr.strip() or build.stdout.strip() or "no build output"
            if not build.returncode:
                detail = "missing build_lib entrypoint"
            # Keep the exception message, not traceback paths or the full build log.
            message = re.sub(r"(?:[A-Za-z]:)?[/\\][^'\"]*", "<path>", detail.splitlines()[-1])
            print(f"setup.py build_py failed (exit {build.returncode}): {message[:500]}", file=sys.stderr)
            print("PASS=False")
            return 1
        checks["asset_presence"] = {
            rel: (lib / rel).is_file() for rel in ASSETS
        }
        checks["all_assets_present"] = all(checks["asset_presence"].values())

        try:
            smoke = subprocess.run(
                [PY, "-I", str(HERE / "scripts/check_wheel.py"), "--build-lib", str(lib)],
                cwd=tmp, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=180,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"build_lib smoke failed: {type(exc).__name__}", file=sys.stderr)
            print("PASS=False")
            return 1
        checks["runtime_smoke"] = smoke.returncode == 0
        if smoke.stdout:
            print(smoke.stdout.strip())
        if smoke.returncode:
            detail = smoke.stderr.strip() or "no smoke output"
            message = re.sub(r"(?:[A-Za-z]:)?[/\\][^'\"]*", "<path>", detail.splitlines()[-1])
            print(f"build_lib smoke failed (exit {smoke.returncode}): {message[:500]}", file=sys.stderr)

    print(json.dumps(checks, indent=2, ensure_ascii=False))
    passed = all(checks[k] for k in ("build_py_exit_zero", "all_assets_present", "runtime_smoke"))
    print(f"\nPASS={passed}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
