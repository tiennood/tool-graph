"""verify_wave51.py -- Wave 51 v4.1.0 (Adversarial Evasion Robustness Audit, Binary/APK Trojanization Diff, 20-Tool MCP Server v4 & 38/38 Z3 Proof) lock.

Locks every Wave 51 v4.1.0 invariant (zero PII, zero hardcoded local paths):
  1. `adversarial_evasion_audit.py --self-check` + CLI `entrypoint.py evasion-audit --self-check`.
  2. `binary_patch_diff_analyzer.py --self-check` + CLI `entrypoint.py diff-binary --self-check`.
  3. `mcp_server_stdio.py --self-check` (`tools >= 20`, `protocol == "2024-11-05"`).
  4. `convergent_apk_fusion.py` (`killchain.diff.trojanized_apk_mod` +
     `killchain.diff.backdoored_binary_patch`) + Z3 4.13.0 formal proof across `>= 38` rules
     (`all_theorems_proved=True`), plus `pyproject.toml >= 4.1.0`.

    python verify_wave51.py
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

import consumers  # noqa: F401
import convergence_formal_verifier
import convergent_apk_fusion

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


def case_wave51_modules(cli_env: dict[str, str]) -> dict:
    ev_mod, _ = _run_json_cmd([PY, str(HERE / "adversarial_evasion_audit.py"), "--self-check"], cli_env)
    ev_cli, _ = _run_json_cmd([PY, str(HERE / "entrypoint.py"), "evasion-audit", "--self-check"], cli_env)

    diff_mod, _ = _run_json_cmd([PY, str(HERE / "binary_patch_diff_analyzer.py"), "--self-check"], cli_env)
    diff_cli, _ = _run_json_cmd([PY, str(HERE / "entrypoint.py"), "diff-binary", "--self-check"], cli_env)

    mcp_rc, mcp_data = _run_json_cmd([PY, str(HERE / "mcp_server_stdio.py"), "--self-check"], cli_env)
    tools = int(mcp_data.get("tools", 0))
    mcp_ok = mcp_rc and tools >= 20 and mcp_data.get("protocol") == "2024-11-05"

    return {
        "evasion_ok": ev_mod and ev_cli,
        "diff_ok": diff_mod and diff_cli,
        "mcp_tools": tools,
        "mcp_ok": mcp_ok,
        "pass": ev_mod and ev_cli and diff_mod and diff_cli and mcp_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "diff.apk.injected_native_library", "severity": "high", "message": "added libhook.so"},
        {"rule": "diff.apk.dex_repackaged_delta", "severity": "medium", "message": "dex delta"},
        {"rule": "diff.binary.added_rwx_or_injection_api", "severity": "high", "message": "rwx added"},
        {"rule": "native.cfg.rwx_loader_chain", "severity": "high", "message": "rwx loader"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.diff.trojanized_apk_mod" in fired
        and "killchain.diff.backdoored_binary_patch" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 38

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (4, 1, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave51_"))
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
            "wave51_modules": case_wave51_modules(cli_env),
            "fusion_z3_and_version": case_fusion_z3_and_version(),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
