"""verify_wave44.py -- Wave 44 v3.2.0 (70/70 Milestone: OCI Container Layer Scanner, Ecosystem Package Deep Scanner, SEPT Workspace Scanner & 28/28 Z3 Proof) lock.

Locks every Wave 44 v3.2.0 invariant (zero PII, zero hardcoded local paths):
  1. `oci_container_layer_scanner.py` + CLI `oci-scan`: Docker save & OCI Image
     Layout in-memory scan (`rewb.oci_container_scan.v1`), whiteout handling,
     root/secret/SUID/tmp-ELF detection, and zero-PII `--self-check`.
  2. `package_ecosystem_deep_scanner.py` + CLI `pkg-scan`: `.whl`/CRX3/
     `.nupkg`/`.jar` bounded ZIP inspection (`rewb.package_ecosystem.v1`) and
     `--self-check`.
  3. `workspace_sept_deep_scanner.py` + CLI `scan-dir`: exact Smith's Rule SEPT
     directory walk (`rewb.workspace_scan.v1`), `.git` skipping, relative-path
     SARIF 2.1.0 output, and `--self-check`.
  4. `convergent_apk_fusion.py` + `convergence_formal_verifier.py`: Wave 44
     supply-chain/OCI kill-chains (`killchain.oci.privileged_secret_layer`,
     `killchain.pkg.supply_chain_backdoor`) + Z3 4.13.0 formal proof across
     `>= 28` rules (`all_theorems_proved=True`), plus `pyproject.toml >= 3.2.0`.

    python verify_wave44.py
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


def _run_self_check_cmd(args: list[str], cli_env: dict[str, str]) -> bool:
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


def case_wave44_scanners(cli_env: dict[str, str]) -> dict:
    oci_mod = _run_self_check_cmd([PY, str(HERE / "oci_container_layer_scanner.py"), "--self-check"], cli_env)
    oci_cli = _run_self_check_cmd([PY, str(HERE / "entrypoint.py"), "oci-scan", "--self-check"], cli_env)

    pkg_mod = _run_self_check_cmd([PY, str(HERE / "package_ecosystem_deep_scanner.py"), "--self-check"], cli_env)
    pkg_cli = _run_self_check_cmd([PY, str(HERE / "entrypoint.py"), "pkg-scan", "--self-check"], cli_env)

    ws_mod = _run_self_check_cmd([PY, str(HERE / "workspace_sept_deep_scanner.py"), "--self-check"], cli_env)
    ws_cli = _run_self_check_cmd([PY, str(HERE / "entrypoint.py"), "scan-dir", "--self-check"], cli_env)

    return {
        "oci_ok": oci_mod and oci_cli,
        "pkg_ok": pkg_mod and pkg_cli,
        "ws_ok": ws_mod and ws_cli,
        "pass": oci_mod and oci_cli and pkg_mod and pkg_cli and ws_mod and ws_cli,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "oci.config.root_user", "severity": "medium", "message": "root"},
        {"rule": "oci.layer.suid_binary", "severity": "high", "message": "suid"},
        {"rule": "pkg.whl.pth_code_exec", "severity": "high", "message": "pth"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.oci.privileged_secret_layer" in fired
        and "killchain.pkg.supply_chain_backdoor" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 28

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (3, 2, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave44_"))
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
            "wave44_scanners": case_wave44_scanners(cli_env),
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
