"""verify_wave42.py -- Wave 42 MAJOR RELEASE v3.0.0 (Deep Multi-Branch Convergent Engine, APK Native .so/.dex Core & 24-Rule Z3 Proof) lock.

Locks every Wave 42 v3.0.0 invariant (zero PII, zero hardcoded local paths):
  1. `apk_native_so_analyzer.py` + CLI `apk-core`: safe in-memory DEX & ELF64 `.so`
     inspection (`rewb.apk_native_core.v1`) catching `apk.native.trampoline_or_hook`,
     `apk.native.rwx_segment`, `apk.dex.dynamic_code_loading`, and
     `apk.dex.hooking_framework` with basename-only zero-PII output.
  2. `convergent_apk_fusion.py` + `convergence_formal_verifier.py`: pure Boolean
     5-branch Android kill-chain corroboration (`rewb.convergent_apk.v1`) firing
     `killchain.apk.native_hook_injector` & `killchain.apk.rwx_native_payload`
     (0 on clean input), plus Z3 4.13.0 formal proof across `>= 24` rules
     (`all_theorems_proved=True`).
  3. `deep_budget_orchestrator.py` + CLI `entrypoint.py scan --deep --budget-s 10`:
     exact 4-key envelope `["execution", "findings", "route", "verdict"]`,
     `execution["deep_mode"] == True`, `verdict["decision"] == "block"` on
     hooked synthetic APK, and `pyproject.toml >= 3.0.0`.

    python verify_wave42.py
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import apk_native_so_analyzer
import consumers  # noqa: F401
import convergence_formal_verifier
import convergent_apk_fusion
import deep_budget_orchestrator

PY = sys.executable


def _make_minimal_rwx_elf64() -> bytes:
    """Build a valid minimal ELF64 little-endian shared object with an RWX PT_LOAD segment."""
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    # e_type=3 (ET_DYN), e_machine=183 (AArch64), e_version=1, e_entry=0, e_phoff=64,
    # e_shoff=0, e_flags=0, e_ehsize=64, e_phentsize=56, e_phnum=1, e_shentsize=0, e_shnum=0, e_shstrndx=0
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    # PT_LOAD (1), PF_R|PF_W|PF_X (7)
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, 0, 0, 128, 128, 0x1000)
    return ehdr + phdr + b"\x00" * 64


def _make_synthetic_hooked_apk(dest: Path) -> Path:
    dex_bytes = (
        b"dex\n035\x00"
        + b"\x00" * 104
        + b"Ldalvik/system/DexClassLoader;\x00System.loadLibrary\x00libtrampoline\x00frida\x00"
    )
    so_bytes = _make_minimal_rwx_elf64()
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 64)
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("lib/arm64-v8a/libtrampoline.so", so_bytes)
    return dest


def case_apk_native_so_analyzer(apk_path: Path, cli_env: dict[str, str]) -> dict:
    res = apk_native_so_analyzer.analyze_apk_deep_core(apk_path, run_yarax=False)
    rules = {f["rule"] for f in (res.get("findings") or [])}
    res_json = json.dumps(res)
    pii_clean = str(apk_path.parent) not in res_json and res.get("artifact_name") == apk_path.name

    inproc_ok = (
        res.get("schema") == apk_native_so_analyzer.SCHEMA_VERSION
        and res.get("dex_count") == 1
        and res.get("so_count") == 1
        and "apk.native.trampoline_or_hook" in rules
        and "apk.native.rwx_segment" in rules
        and "apk.dex.dynamic_code_loading" in rules
        and "apk.dex.hooking_framework" in rules
        and pii_clean
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "apk-core", str(apk_path), "--no-yarax", "--compact"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=cli_env,
    )
    cli_ok = False
    if proc.returncode in (0, 2) and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_rules = {f["rule"] for f in (payload.get("findings") or [])}
            cli_ok = (
                payload.get("schema") == apk_native_so_analyzer.SCHEMA_VERSION
                and "apk.native.trampoline_or_hook" in cli_rules
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_convergent_apk_and_z3() -> dict:
    # Clean input -> 0 killchain rules
    clean_res = convergent_apk_fusion.fuse_apk_branches([])
    # Corroborated native trampoline + RWX + DEX hook -> fires native_hook_injector + rwx_native_payload
    hooked_findings = [
        {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "libtrampoline.so"},
        {"rule": "apk.native.rwx_segment", "severity": "medium", "message": "RWX PT_LOAD"},
        {"rule": "apk.dex.hooking_framework", "severity": "medium", "message": "frida/trampoline"},
    ]
    hooked_res = convergent_apk_fusion.fuse_apk_branches(hooked_findings)
    fired = set(hooked_res.get("killchain_rules_fired") or [])

    fusion_ok = (
        hooked_res.get("schema") == convergent_apk_fusion.SCHEMA_VERSION
        and len(clean_res.get("killchain_rules_fired") or []) == 0
        and "killchain.apk.native_hook_injector" in fired
        and "killchain.apk.rwx_native_payload" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = (
        z3_res.get("all_theorems_proved") is True
        and rules_checked >= 24
    )

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "pass": fusion_ok and z3_ok,
    }


def case_deep_scan_and_version(apk_path: Path, cli_env: dict[str, str]) -> dict:
    env = deep_budget_orchestrator.run_deep_scan(apk_path, budget_s=10.0, workers=2)
    exec_obj = env.get("execution") or {}
    verdict_obj = env.get("verdict") or {}
    inproc_ok = (
        sorted(env.keys()) == ["execution", "findings", "route", "verdict"]
        and exec_obj.get("deep_mode") is True
        and verdict_obj.get("decision") == "block"
        and "killchain.apk.native_hook_injector" in (exec_obj.get("convergent_rules_fired") or [])
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "scan", str(apk_path), "--deep", "--budget-s", "10"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90, env=cli_env,
    )
    cli_ok = False
    if proc.returncode in (0, 2) and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                sorted(payload.keys()) == ["execution", "findings", "route", "verdict"]
                and (payload.get("execution") or {}).get("deep_mode") is True
                and (payload.get("verdict") or {}).get("decision") == "block"
            )
        except json.JSONDecodeError:
            cli_ok = False

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (3, 0, 0)

    return {
        "inproc_ok": inproc_ok,
        "cli_ok": cli_ok,
        "ver_ok": ver_ok,
        "pass": inproc_ok and cli_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave42_"))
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

        prev_ledger = os.environ.get("REWB_LATENCY_LEDGER")
        prev_state = os.environ.get("REWB_STATE_DIR")
        os.environ["REWB_LATENCY_LEDGER"] = str(tmp_ledger)
        os.environ["REWB_STATE_DIR"] = str(tmp_state)
        try:
            apk_path = _make_synthetic_hooked_apk(tmp_dir / "hooked_sample.apk")
            results = {
                "apk_native_so_analyzer": case_apk_native_so_analyzer(apk_path, cli_env),
                "convergent_apk_and_z3": case_convergent_apk_and_z3(),
                "deep_scan_and_version": case_deep_scan_and_version(apk_path, cli_env),
            }
        finally:
            if prev_ledger is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)
            else:
                os.environ["REWB_LATENCY_LEDGER"] = prev_ledger
            if prev_state is None:
                os.environ.pop("REWB_STATE_DIR", None)
            else:
                os.environ["REWB_STATE_DIR"] = prev_state

        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
