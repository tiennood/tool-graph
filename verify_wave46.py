"""verify_wave46.py -- Wave 46 v3.4.0 (JADX->Opengrep APK SAST Bridge, 18-Tool MCP Server v3, Unified Shapley/Counterfactual Deep Explainer) lock.

Locks every Wave 46 v3.4.0 invariant (CI-safe without external binaries, zero PII, zero hardcoded local paths):
  1. `apk_jadx_sast_bridge.py --self-check` + CLI `entrypoint.py apk-sast --self-check`.
  2. `mcp_server_stdio.py --self-check` (`tools == 18`, `protocol == "2024-11-05"`).
  3. `deep_verdict_explainer.py --self-check` (`evasion_k == 3`, `shapley_sum_exact == "1/1"`)
     + CLI `entrypoint.py explain-deep --self-check`, plus `pyproject.toml >= 3.4.0`.

    python verify_wave46.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

PY = sys.executable


def _run_json_cmd(args: list[str], cli_env: dict[str, str]) -> tuple[bool, dict]:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        env=cli_env,
    )
    if proc.returncode != 0:
        return False, {}
    try:
        data = json.loads(proc.stdout.strip()) if proc.stdout.strip() else {}
    except json.JSONDecodeError:
        data = {}
    return True, data if isinstance(data, dict) else {}


def case_jadx_sast_bridge(cli_env: dict[str, str]) -> dict:
    mod_ok, mod_data = _run_json_cmd([PY, str(HERE / "apk_jadx_sast_bridge.py"), "--self-check"], cli_env)
    cli_ok, _ = _run_json_cmd([PY, str(HERE / "entrypoint.py"), "apk-sast", "--self-check"], cli_env)
    ok = mod_ok and cli_ok and mod_data.get("pii_clean") is True
    return {
        "mod_ok": mod_ok,
        "cli_ok": cli_ok,
        "pii_clean": mod_data.get("pii_clean") is True,
        "pass": ok,
    }


def case_mcp_v3(cli_env: dict[str, str]) -> dict:
    ok, data = _run_json_cmd([PY, str(HERE / "mcp_server_stdio.py"), "--self-check"], cli_env)
    tools = int(data.get("tools", 0))
    proto = str(data.get("protocol") or "")
    passed = ok and tools >= 18 and proto == "2024-11-05"
    return {
        "tools": tools,
        "protocol": proto,
        "pass": passed,
    }


def case_deep_explainer_and_version(cli_env: dict[str, str]) -> dict:
    mod_ok, mod_data = _run_json_cmd([PY, str(HERE / "deep_verdict_explainer.py"), "--self-check"], cli_env)
    cli_ok, _ = _run_json_cmd([PY, str(HERE / "entrypoint.py"), "explain-deep", "--self-check"], cli_env)

    explainer_ok = (
        mod_ok
        and cli_ok
        and mod_data.get("evasion_k") == 3
        and mod_data.get("shapley_sum_exact") == "1/1"
    )

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (3, 4, 0)

    return {
        "explainer_ok": explainer_ok,
        "ver_ok": ver_ok,
        "pass": explainer_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave46_"))
    try:
        tmp_ledger = tmp_dir / "latency_ledger.jsonl"
        live_ledger = HERE / "latency_ledger.jsonl"
        if live_ledger.is_file():
            shutil.copy2(live_ledger, tmp_ledger)
        tmp_state = tmp_dir / "rewb_state"
        tmp_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ)
        cli_env["REWB_LATENCY_LEDGER"] = str(tmp_ledger)
        cli_env["REWB_STATE_DIR"] = str(tmp_state)

        results = {
            "apk_jadx_sast_bridge": case_jadx_sast_bridge(cli_env),
            "mcp_server_v3": case_mcp_v3(cli_env),
            "deep_explainer_and_version": case_deep_explainer_and_version(cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
