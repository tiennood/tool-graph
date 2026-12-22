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
  3. `entrypoint.py --version` and `--help` exit 0 with the expected text.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable

ASSETS = (
    "latency_ledger.jsonl",
    "rewb_config.toml",
    "tool_manifest.json",
    "rules/declarative_formats.toml",
    "rules/yara/baseline.yar",
    "plugins/magika_classify.toml",
    "integrations/squid-icap.conf",
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in (
        "REWB_LATENCY_LEDGER",
        "REWB_COST__LEDGER_PATH",
        "REWB_CONFIG",
        "REWB_PLUGINS",
        "PYTHONPATH",
    ):
        env.pop(key, None)
    return env


def main() -> None:
    checks: dict[str, object] = {}
    with tempfile.TemporaryDirectory(prefix="tg_assets_") as tmp:
        lib = Path(tmp) / "build_lib"
        build = subprocess.run(
            [PY, "setup.py", "build_py", "--build-lib", str(lib)],
            cwd=HERE, capture_output=True, text=True, encoding="utf-8",
            timeout=180,
        )
        checks["build_py_exit_zero"] = build.returncode == 0
        checks["asset_presence"] = {
            rel: (lib / rel).is_file() for rel in ASSETS
        }
        checks["all_assets_present"] = all(checks["asset_presence"].values())

        env = _clean_env()
        env["PYTHONPATH"] = str(lib)
        env["REWB_STATE_DIR"] = str(Path(tmp) / "state")
        pricing = subprocess.run(
            [
                PY, "-c",
                "import json, cost_model, planner_runtime; "
                "names = sorted(planner_runtime.REG.nodes); "
                "priced = [n for n in names if cost_model.is_priceable(n)]; "
                "print(json.dumps({'nodes': len(names), 'priced': len(priced)}))",
            ],
            cwd=lib, capture_output=True, text=True, encoding="utf-8",
            env=env, timeout=180,
        )
        pricing_json: dict[str, int] = {}
        try:
            pricing_json = json.loads(pricing.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            pass
        checks["pricing_exit_zero"] = pricing.returncode == 0
        checks["pricing"] = pricing_json
        checks["priced_tools_positive"] = pricing_json.get("priced", 0) > 0

        version = subprocess.run(
            [PY, str(lib / "entrypoint.py"), "--version"],
            cwd=lib, capture_output=True, text=True, encoding="utf-8",
            env=env, timeout=60,
        )
        checks["version_ok"] = (
            version.returncode == 0 and version.stdout.startswith("tool-graph")
        )
        help_run = subprocess.run(
            [PY, str(lib / "entrypoint.py"), "--help"],
            cwd=lib, capture_output=True, text=True, encoding="utf-8",
            env=env, timeout=60,
        )
        checks["help_ok"] = (
            help_run.returncode == 0
            and "usage: tool-graph <command>" in help_run.stdout
            and "auto-deep" in help_run.stdout
        )
        checks["stderr_clean"] = not version.stderr.strip() and not help_run.stderr.strip()

    gate_keys = (
        "build_py_exit_zero",
        "all_assets_present",
        "pricing_exit_zero",
        "priced_tools_positive",
        "version_ok",
        "help_ok",
        "stderr_clean",
    )
    print(json.dumps(checks, indent=2, ensure_ascii=False))
    print(f"\nPASS={all(checks[k] for k in gate_keys)}")


if __name__ == "__main__":
    main()
