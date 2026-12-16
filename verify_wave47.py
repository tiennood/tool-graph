"""verify_wave47.py -- Wave 47 v3.5.0 (Native CFG Reachability, WASM Deep Bytecode, Signed Deep Verdict Pack & 32/32 Z3 Proof) lock.

Locks every Wave 47 v3.5.0 invariant (zero PII, zero hardcoded local paths):
  1. `elf_pe_callgraph_taint.py --self-check` + CLI `entrypoint.py cfg-scan --self-check`.
  2. `wasm_bytecode_deep_analyzer.py --self-check` + CLI `entrypoint.py wasm-scan --self-check`.
  3. `signed_deep_verdict_pack.py --self-check` + CLI `entrypoint.py deep-pack --self-check`.
  4. `convergent_apk_fusion.py` (`killchain.native.verified_cfg_injector` +
     `killchain.wasm.wasi_payload_dropper`) + Z3 4.13.0 formal proof across
     `>= 32` rules (`all_theorems_proved=True`), plus `pyproject.toml >= 3.5.0`.

    python verify_wave47.py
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


def case_wave47_modules(cli_env: dict[str, str]) -> dict:
    cfg_ok = _run_self_check([PY, str(HERE / "elf_pe_callgraph_taint.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "cfg-scan", "--self-check"], cli_env
    )
    wasm_ok = _run_self_check([PY, str(HERE / "wasm_bytecode_deep_analyzer.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "wasm-scan", "--self-check"], cli_env
    )
    pack_ok = _run_self_check([PY, str(HERE / "signed_deep_verdict_pack.py"), "--self-check"], cli_env) and _run_self_check(
        [PY, str(HERE / "entrypoint.py"), "deep-pack", "--self-check"], cli_env
    )
    return {
        "cfg_ok": cfg_ok,
        "wasm_ok": wasm_ok,
        "pack_ok": pack_ok,
        "pass": cfg_ok and wasm_ok and pack_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "native.cfg.rwx_loader_chain", "severity": "high", "message": "rwx loader"},
        {"rule": "native.cfg.anti_debug_trap", "severity": "medium", "message": "int3+rdtsc"},
        {"rule": "wasm.import.wasi_fs_or_net", "severity": "medium", "message": "wasi"},
        {"rule": "wasm.data.embedded_binary_payload", "severity": "high", "message": "elf payload"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.native.verified_cfg_injector" in fired
        and "killchain.wasm.wasi_payload_dropper" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 32

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (3, 5, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave47_"))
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
            "wave47_modules": case_wave47_modules(cli_env),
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
