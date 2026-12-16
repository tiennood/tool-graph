"""verify_wave56.py -- Wave 56 v5.1.0 (50/50 Z3 Milestone, Explorer v6 10 Tabs & 28 OpenAPI Routes) lock.

Locks every Wave 56 v5.1.0 invariant (zero PII, zero hardcoded local paths):
  1. `convergent_apk_fusion.py` (`killchain.apk.full_stack_runtime_compromise` +
     `killchain.native.vmp_concolic_backdoor`) + Z3 formal proof across `>= 50` rules
     (`all_theorems_proved=True`).
  2. `live_explorer_ui.py --self-check` (`UI_VERSION >= "v6"`, `len(TAB_IDS) >= 10`,
     zero `innerHTML`/`outerHTML`/`document.write`).
  3. `openapi_spec.build_openapi_spec()` (`len(paths) >= 28`) + ephemeral `WarmDaemonServer`
     (`127.0.0.1`) HTTP `401` unauth / `200` auth round-trip on `POST /pcv-prove`,
     `POST /pcv-verify`, and `POST /evasion-audit`.
  4. `pyproject.toml >= 5.1.0`.

    python verify_wave56.py
"""

import http.client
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

import async_daemon_client
import consumers  # noqa: F401
import convergence_formal_verifier
import convergent_apk_fusion
import live_explorer_ui
import openapi_spec
import warm_daemon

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


def case_explorer_v6(cli_env: dict[str, str]) -> dict:
    ui_sc = _run_self_check([PY, str(HERE / "live_explorer_ui.py"), "--self-check"], cli_env)
    html_v6 = live_explorer_ui.render_explorer_html()
    ui_ok = (
        ui_sc
        and live_explorer_ui.UI_VERSION >= "v6"
        and len(live_explorer_ui.TAB_IDS) >= 10
        and "innerHTML" not in html_v6
        and "outerHTML" not in html_v6
        and "document.write" not in html_v6
        and "/pcv-prove" in html_v6
        and "/evasion-audit" in html_v6
    )
    return {
        "ui_version": live_explorer_ui.UI_VERSION,
        "tabs": len(live_explorer_ui.TAB_IDS),
        "ui_ok": ui_ok,
        "pass": ui_ok,
    }


def case_openapi_and_daemon(tmp_dir: Path, iso_ledger: Path) -> dict:
    spec = openapi_spec.build_openapi_spec()
    paths = spec.get("paths") or {}
    openapi_ok = (
        spec.get("openapi") == "3.1.0"
        and len(paths) >= 28
        and {"/pcv-prove", "/pcv-verify", "/evasion-audit"} <= set(paths)
    )

    d_state = tmp_dir / "w56_daemon_state"
    d_state.mkdir(parents=True, exist_ok=True)
    prev_state = os.environ.get("REWB_STATE_DIR")
    prev_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    os.environ["REWB_STATE_DIR"] = str(d_state)
    os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
    client = None
    unauth_401_ok = False
    auth_200_ok = False
    try:
        warm_daemon.daemon_start(state_dir_path=d_state, port=0, wait_s=30.0)
        meta = json.loads((d_state / "daemon.json").read_text(encoding="utf-8"))
        host = meta["host"]
        port = int(meta["port"])

        conn = http.client.HTTPConnection(host, port, timeout=15)
        try:
            conn.request("POST", "/pcv-prove", body=b"{}", headers={"Content-Type": "application/json"})
            r1 = conn.getresponse()
            r1.read()
            conn.request("POST", "/pcv-verify", body=b"{}", headers={"Content-Type": "application/json"})
            r2 = conn.getresponse()
            r2.read()
            conn.request("POST", "/evasion-audit", body=b"{}", headers={"Content-Type": "application/json"})
            r3 = conn.getresponse()
            r3.read()
            unauth_401_ok = r1.status == 401 and r2.status == 401 and r3.status == 401
        finally:
            conn.close()

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        sample_report = {
            "artifact": "sample.apk",
            "verdict": {"decision": "block"},
            "findings": [
                {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "hook"},
                {"rule": "apk.apkid.packer_or_protector", "severity": "high", "message": "packer"},
            ],
        }
        pcv = client.request("/pcv-prove", sample_report, method="POST")
        ver = client.request("/pcv-verify", pcv, method="POST")
        ev = client.request("/evasion-audit", sample_report, method="POST")

        auth_200_ok = (
            pcv.get("schema") == "rewb.proof_carrying_verdict.v1"
            and ver.get("valid") is True
            and (
                ev.get("schema") == "rewb.adversarial_evasion.v1"
                or ev.get("schema_version") == "rewb.adversarial_evasion.v1"
            )
        )
    finally:
        if client is not None:
            client.close()
        try:
            warm_daemon.daemon_stop(state_dir_path=d_state)
        except Exception:
            pass
        if prev_state is None:
            os.environ.pop("REWB_STATE_DIR", None)
        else:
            os.environ["REWB_STATE_DIR"] = prev_state
        if prev_ledger is None:
            os.environ.pop("REWB_LATENCY_LEDGER", None)
        else:
            os.environ["REWB_LATENCY_LEDGER"] = prev_ledger

    return {
        "routes": len(paths),
        "openapi_ok": openapi_ok,
        "unauth_401_ok": unauth_401_ok,
        "auth_200_ok": auth_200_ok,
        "pass": openapi_ok and unauth_401_ok and auth_200_ok,
    }


def case_fusion_z3_and_version() -> dict:
    findings = [
        {"rule": "apk.jni.hooked_native_bridge", "severity": "high", "message": "jni hook"},
        {"rule": "runtime.unpack.inmemory_dex_carved", "severity": "high", "message": "carved dex"},
        {"rule": "vm.devirt.dispatch_loop_detected", "severity": "high", "message": "vmp dispatch"},
        {"rule": "concolic.trigger.hidden_branch_unlocked", "severity": "high", "message": "concolic trigger"},
    ]
    fused = convergent_apk_fusion.fuse_apk_branches(findings)
    fired = set(fused.get("killchain_rules_fired") or [])
    fusion_ok = (
        "killchain.apk.full_stack_runtime_compromise" in fired
        and "killchain.native.vmp_concolic_backdoor" in fired
    )

    z3_res = convergence_formal_verifier.verify_all_theorems(include_live_lattice=False)
    rules_checked = int(((z3_res.get("theorems") or {}).get("soundness") or {}).get("rules_checked", 0))
    z3_ok = z3_res.get("all_theorems_proved") is True and rules_checked >= 50

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (5, 1, 0)

    return {
        "fusion_ok": fusion_ok,
        "z3_rules_checked": rules_checked,
        "z3_ok": z3_ok,
        "ver_ok": ver_ok,
        "pass": fusion_ok and z3_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave56_"))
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
            "explorer_v6": case_explorer_v6(cli_env),
            "openapi_and_daemon": case_openapi_and_daemon(tmp_dir, tmp_ledger),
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
