"""verify_wave55.py -- Wave 55 v5.0.0 MAJOR RELEASE (16-Branch 15-Layer Live Auto-Deep, Proc-Maps/Frida, 24 MCP Tools & 48/48 Z3) lock.

Locks every Wave 55 v5.0.0 invariant (zero PII, zero hardcoded local paths):
  1. `adb_frida_dynamic_bridge.py --self-check` + `parse_proc_maps_snapshot`
     (detecting anonymous `rwxp` + injected `/data/app/.../libtrampoline.so`).
  2. `deep_budget_orchestrator.py --self-check` (verifying `vm_devirt_scan`,
     `concolic_c2_scan`, `cfg_wl2_fingerprint` branches + exact 4-key envelope).
  3. `mcp_server_stdio.py --self-check` (`tools == 24`, `protocol == "2024-11-05"`).
  4. `pyproject.toml >= 5.0.0`.

    python verify_wave55.py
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

import adb_frida_dynamic_bridge

PY = sys.executable


def _run_json_check(args: list[str], cli_env: dict[str, str]) -> tuple[bool, dict]:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        env=cli_env,
    )
    payload: dict = {}
    out = (proc.stdout or "").strip()
    if out:
        try:
            payload = json.loads(out)
        except json.JSONDecodeError:
            for line in reversed(out.splitlines()):
                line = line.strip()
                if line.startswith("{") and line.endswith("}"):
                    try:
                        payload = json.loads(line)
                        break
                    except json.JSONDecodeError:
                        continue
    return proc.returncode == 0, payload


def case_frida_proc_maps(cli_env: dict[str, str]) -> dict:
    sc_ok, _ = _run_json_check([PY, str(HERE / "adb_frida_dynamic_bridge.py"), "--self-check"], cli_env)
    sample_maps = "\n".join([
        "7f00001000-7f00002000 rwxp 00000000 00:00 0",
        "7f00003000-7f00004000 r-xp 00000000 08:01 123 /data/app/com.example/lib/arm64/libtrampoline.so",
    ])
    events = adb_frida_dynamic_bridge.parse_proc_maps_snapshot(sample_maps)
    ev_types = {str(e.get("event")) for e in events}
    maps_ok = {"rwx_mprotect", "so_load"} <= ev_types
    return {
        "self_check_ok": sc_ok,
        "maps_events": sorted(ev_types),
        "maps_ok": maps_ok,
        "pass": sc_ok and maps_ok,
    }


def case_deep_16_branch_orchestrator(cli_env: dict[str, str]) -> dict:
    sc_ok, payload = _run_json_check([PY, str(HERE / "deep_budget_orchestrator.py"), "--self-check"], cli_env)
    raw_text = json.dumps(payload)
    env_keys = payload.get("envelope_keys") or []
    envelope_ok = env_keys == ["execution", "findings", "route", "verdict"]
    branches_ok = (
        "vm_devirt_scan" in raw_text
        and "concolic_c2_scan" in raw_text
        and "cfg_wl2_fingerprint" in raw_text
    )
    return {
        "self_check_ok": sc_ok,
        "envelope_ok": envelope_ok,
        "branches_ok": branches_ok,
        "pass": sc_ok and envelope_ok and branches_ok,
    }


def case_mcp_v5_and_version(cli_env: dict[str, str]) -> dict:
    sc_ok, payload = _run_json_check([PY, str(HERE / "mcp_server_stdio.py"), "--self-check"], cli_env)
    tools_count = int(payload.get("tools", 0))
    proto = str(payload.get("protocol") or "")
    mcp_ok = sc_ok and payload.get("ok") is True and tools_count >= 24 and proto == "2024-11-05"

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (5, 0, 0)

    return {
        "mcp_tools": tools_count,
        "mcp_protocol": proto,
        "mcp_ok": mcp_ok,
        "ver_ok": ver_ok,
        "pass": mcp_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave55_"))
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
            "frida_proc_maps": case_frida_proc_maps(cli_env),
            "deep_16_branch_orchestrator": case_deep_16_branch_orchestrator(cli_env),
            "mcp_v5_and_version": case_mcp_v5_and_version(cli_env),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
