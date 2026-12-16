"""verify_wave54.py -- Wave 54 v4.4.0 (80/80 Milestone: Complete 15-Layer Exhaustive Stack & 48/48 Z3 Proof) lock.

Locks every Wave 54 v4.4.0 invariant (zero PII, zero hardcoded local paths):
  1. All 6 Layer 10-15 modules (`--self-check`) and their `entrypoint.py` CLI subcommands:
     `unpack-ram`, `deobf-unicorn`, `kernel-pcap`, `vm-devirt`, `concolic-c2`, `cfg-fingerprint`.
  2. `convergent_apk_fusion.py` fires all 6 new Layer 10-15 cross-branch kill-chain rules:
     `killchain.unpack.inmemory_payload_exec`, `killchain.deobf.unicorn_hidden_c2`,
     `killchain.kernel.syscall_c2_exfil`, `killchain.vm.devirtualized_key_dropper`,
     `killchain.concolic.unlocked_c2_trigger`, `killchain.attribution.reused_malware_family`.
  3. Z3 formal proof across `>= 48` rules (`all_theorems_proved=True`).
  4. `pyproject.toml >= 4.4.0`.

    python verify_wave54.py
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

LAYER10_15_PAIRS: tuple[tuple[str, str], ...] = (
    ("runtime_memory_unpacker.py", "unpack-ram"),
    ("native_unicorn_z3_deobf.py", "deobf-unicorn"),
    ("kernel_pcap_trace_analyzer.py", "kernel-pcap"),
    ("vm_handler_devirt_analyzer.py", "vm-devirt"),
    ("concolic_c2_protocol_fuzzer.py", "concolic-c2"),
    ("cross_binary_cfg_fingerprint.py", "cfg-fingerprint"),
)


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


def case_layers_10_to_15(cli_env: dict[str, str]) -> dict:
    status: dict[str, bool] = {}
    for mod, subcmd in LAYER10_15_PAIRS:
        mod_ok = _run_self_check([PY, str(HERE / mod), "--self-check"], cli_env)
        cli_ok = _run_self_check([PY, str(HERE / "entrypoint.py"), subcmd, "--self-check"], cli_env)
        status[subcmd] = mod_ok and cli_ok
    return {
        "layers": status,
        "pass": all(status.values()),
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "runtime.unpack.inmemory_dex_carved", "severity": "high", "message": "carved dex"},
        {"rule": "runtime.frida.rwx_mprotect_or_unpack", "severity": "high", "message": "rwx unpack"},
        {"rule": "native.deobf.encrypted_string_recovered", "severity": "high", "message": "unicorn decrypt"},
        {"rule": "native.deobf.opaque_predicate_detected", "severity": "medium", "message": "opaque pred"},
        {"rule": "kernel.syscall.raw_exec_or_ptrace", "severity": "high", "message": "ptrace/memfd"},
        {"rule": "network.pcap.c2_sni_or_beacon", "severity": "high", "message": "c2 sni"},
        {"rule": "vm.devirt.dispatch_loop_detected", "severity": "high", "message": "vm dispatch"},
        {"rule": "vm.devirt.symbolic_key_recovered", "severity": "high", "message": "z3 vm key"},
        {"rule": "concolic.trigger.hidden_branch_unlocked", "severity": "high", "message": "concolic trigger"},
        {"rule": "concolic.c2.protocol_schema_inferred", "severity": "medium", "message": "mock c2 schema"},
        {"rule": "attribution.cfg.known_malware_function_reuse", "severity": "high", "message": "wl2 cfg match"},
        {"rule": "apk.cert.suspicious_self_signed_repackage", "severity": "high", "message": "vendor mismatch"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    expected_rules = {
        "killchain.unpack.inmemory_payload_exec",
        "killchain.deobf.unicorn_hidden_c2",
        "killchain.kernel.syscall_c2_exfil",
        "killchain.vm.devirtualized_key_dropper",
        "killchain.concolic.unlocked_c2_trigger",
        "killchain.attribution.reused_malware_family",
    }
    fusion_ok = expected_rules <= fired

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 48

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (4, 4, 0)

    return {
        "fusion_ok": fusion_ok,
        "missing_killchains": sorted(expected_rules - fired),
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave54_"))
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
            "layers_10_to_15": case_layers_10_to_15(cli_env),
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
