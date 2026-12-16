"""verify_wave52.py -- Wave 52 v4.2.0 (Unconditional 8-Layer APK Deep Core: ARM64 Disasm, JNI Bridge Tracer, Cert/C2 Extractor & 40/40 Z3 Proof) lock.

Locks every Wave 52 v4.2.0 invariant (zero PII, zero hardcoded local paths):
  1. `apk_arm64_so_disasm.py --self-check` + CLI `entrypoint.py apk-arm64 --self-check`.
  2. `apk_jni_bridge_tracer.py --self-check` + CLI `entrypoint.py apk-jni --self-check`.
  3. `apk_cert_c2_extractor.py --self-check` + CLI `entrypoint.py apk-cert-c2 --self-check`.
  4. `convergent_apk_fusion.py` (`killchain.apk.arm64_inline_hook_jni` +
     `killchain.apk.resigned_c2_dropper`) + Z3 4.13.0 formal proof across `>= 40` rules
     (`all_theorems_proved=True`), plus `pyproject.toml >= 4.2.0`.

    python verify_wave52.py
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


def _run_self_check(args: list[str], cli_env: dict[str, str]) -> bool:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        env=cli_env,
    )
    return proc.returncode == 0


def case_wave52_modules(cli_env: dict[str, str]) -> dict:
    arm64_ok = _run_self_check([PY, str(HERE / "apk_arm64_so_disasm.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "apk-arm64", "--self-check"], cli_env
    )
    jni_ok = _run_self_check([PY, str(HERE / "apk_jni_bridge_tracer.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "apk-jni", "--self-check"], cli_env
    )
    cert_c2_ok = _run_self_check([PY, str(HERE / "apk_cert_c2_extractor.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "apk-cert-c2", "--self-check"], cli_env
    )
    return {
        "arm64_ok": arm64_ok,
        "jni_ok": jni_ok,
        "cert_c2_ok": cert_c2_ok,
        "pass": arm64_ok and jni_ok and cert_c2_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "apk.arm64.inline_hook_trampoline", "severity": "high", "message": "ldr x16; br x16"},
        {"rule": "apk.jni.hooked_native_bridge", "severity": "high", "message": "JNI_OnLoad+dlopen"},
        {"rule": "apk.c2.hardcoded_endpoint_or_webhook", "severity": "high", "message": "webhook"},
        {"rule": "apk.cert.debug_or_resigned", "severity": "medium", "message": "Android Debug"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.apk.arm64_inline_hook_jni" in fired
        and "killchain.apk.resigned_c2_dropper" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 40

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (4, 2, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave52_"))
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
            "wave52_modules": case_wave52_modules(cli_env),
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
