"""verify_wave49.py -- Wave 49 v3.7.0 (75/75 Milestone: Campaign Correlator Graph, PDF/OOXML Stage-2 Extractor, 25-Route SDK v2 & 36/36 Z3 Proof) lock.

Locks every Wave 49 v3.7.0 invariant (zero PII, zero hardcoded local paths):
  1. `campaign_correlator_graph.py --self-check` + CLI `entrypoint.py campaign-correlate --self-check`.
  2. `document_payload_deep_extractor.py --self-check` + CLI `entrypoint.py doc-deep --self-check`.
  3. `sdk_client_generator.py --self-check` (`route_count >= 25`, `py_ast_ok == True`, `ts_balanced == True`).
  4. `convergent_apk_fusion.py` (`killchain.doc.macro_stage2_dropper` +
     `killchain.doc.pdf_active_exploit_dropper`) + Z3 4.13.0 formal proof across `>= 36` rules
     (`all_theorems_proved=True`), plus `pyproject.toml >= 3.7.0`.

    python verify_wave49.py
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


def case_wave49_modules(cli_env: dict[str, str]) -> dict:
    camp_mod, _ = _run_json_cmd([PY, str(HERE / "campaign_correlator_graph.py"), "--self-check"], cli_env)
    camp_cli, _ = _run_json_cmd([PY, str(HERE / "entrypoint.py"), "campaign-correlate", "--self-check"], cli_env)

    doc_mod, _ = _run_json_cmd([PY, str(HERE / "document_payload_deep_extractor.py"), "--self-check"], cli_env)
    doc_cli, _ = _run_json_cmd([PY, str(HERE / "entrypoint.py"), "doc-deep", "--self-check"], cli_env)

    sdk_ok_rc, sdk_data = _run_json_cmd([PY, str(HERE / "sdk_client_generator.py"), "--self-check"], cli_env)
    sdk_ok = (
        sdk_ok_rc
        and int(sdk_data.get("route_count", 0)) >= 25
        and sdk_data.get("py_ast_ok") is True
        and sdk_data.get("ts_balanced") is True
    )

    return {
        "campaign_ok": camp_mod and camp_cli,
        "doc_ok": doc_mod and doc_cli,
        "sdk_route_count": int(sdk_data.get("route_count", 0)),
        "sdk_ok": sdk_ok,
        "pass": camp_mod and camp_cli and doc_mod and doc_cli and sdk_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "doc.ooxml.vba_macro_with_shell", "severity": "high", "message": "vba shell"},
        {"rule": "doc.pdf.js_or_launch_action", "severity": "medium", "message": "pdf js"},
        {"rule": "doc.pdf.embedded_executable", "severity": "high", "message": "embedded elf"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.doc.macro_stage2_dropper" in fired
        and "killchain.doc.pdf_active_exploit_dropper" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 36

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (3, 7, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave49_"))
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
            "wave49_modules": case_wave49_modules(cli_env),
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
