"""verify_wave45.py -- Wave 45 v3.3.0 (Opengrep v2.1.0 AST SAST, Gitleaks v8.30.1 Secret Scanner & 30/30 Z3 Proof) lock.

Locks every Wave 45 v3.3.0 invariant (CI-safe without binaries, zero PII, zero real-looking secrets):
  1. `opengrep_ast_scanner.py --self-check` + CLI `entrypoint.py sast-scan --self-check`.
  2. `gitleaks_secret_scanner.py --self-check` (confirming `redaction_verified=True`)
     + CLI `entrypoint.py secret-scan --self-check`.
  3. `convergent_apk_fusion.py` (`killchain.sast.rce_with_secret_exfil` +
     `killchain.apk.decompiled_rce_hook`) + Z3 4.13.0 formal proof across
     `>= 30` rules (`all_theorems_proved=True`), plus `pyproject.toml >= 3.3.0`.

    python verify_wave45.py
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


def case_sast_and_secrets(cli_env: dict[str, str]) -> dict:
    og_mod_ok, _ = _run_json_cmd([PY, str(HERE / "opengrep_ast_scanner.py"), "--self-check"], cli_env)
    og_cli_ok, _ = _run_json_cmd([PY, str(HERE / "entrypoint.py"), "sast-scan", "--self-check"], cli_env)

    gl_mod_ok, gl_data = _run_json_cmd([PY, str(HERE / "gitleaks_secret_scanner.py"), "--self-check"], cli_env)
    gl_cli_ok, _ = _run_json_cmd([PY, str(HERE / "entrypoint.py"), "secret-scan", "--self-check"], cli_env)
    redacted_ok = gl_data.get("redaction_verified") is True

    return {
        "opengrep_ok": og_mod_ok and og_cli_ok,
        "gitleaks_ok": gl_mod_ok and gl_cli_ok and redacted_ok,
        "redaction_verified": redacted_ok,
        "pass": og_mod_ok and og_cli_ok and gl_mod_ok and gl_cli_ok and redacted_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "sast.opengrep.command_injection", "severity": "high", "message": "shell=True"},
        {"rule": "secret.gitleaks.credential_leak", "severity": "high", "message": "redacted"},
        {"rule": "sast.opengrep.dynamic_class_loading", "severity": "medium", "message": "DexClassLoader"},
        {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "libtrampoline.so"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.sast.rce_with_secret_exfil" in fired
        and "killchain.apk.decompiled_rce_hook" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 30

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (3, 3, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave45_"))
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
            "sast_and_secrets": case_sast_and_secrets(cli_env),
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
