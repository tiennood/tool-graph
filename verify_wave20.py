"""verify_wave20.py -- Wave 20 (Zero-Weight Policy-as-Code, OWASP CycloneDX 1.5 SBOM/VEX, Live Explorer UI v2) lock.

Locks every Wave 20 invariant (zero PII, zero hardcoded local paths):
  1. Breakthrough J (`policy_engine.py` + CLI `policy-check`): fail-closed
     tampered signature check (cannot be bypassed by `allowlist_signers`),
     verified signer allowlist downgrade, `inconclusive` preservation, and
     CLI `entrypoint.py policy-check <file> --policy <policy.toml>`.
  2. Breakthrough L (`cyclonedx_exporter.py` + CLI `--format cyclonedx`):
     CycloneDX 1.5 SBOM + VEX schema, deterministic UUIDv5 `serialNumber`,
     basename-only PII-free `metadata.component`, and CLI `--format cyclonedx`.
  3. Live Explorer UI v2 (`live_explorer_ui.py` + `warm_daemon.py`):
     zero-CDN pure-DOM `/formal` + `/index/stats` + `/index/query` tabs,
     strict HTTP `401` without Bearer token on all 3 new routes, and
     authenticated `200` responses against an isolated temp `warm_daemon`.

    python verify_wave20.py
"""

import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import async_daemon_client
import consumers  # noqa: F401
import cyclonedx_exporter
import live_explorer_ui
import policy_engine
import warm_daemon

PY = sys.executable
TMP = Path(tempfile.gettempdir())
SAMPLE_FILE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe") if p.is_file()),
    None,
)


def case_policy_engine_and_cli(tmp_dir: Path, sample_file: Path, cli_env: dict[str, str]) -> dict:
    # 1. Tampered digest cannot be bypassed by allowlist_signers
    tampered_scan = {
        "verdict": {"decision": "block", "reasons": ["pe.x509.tampered_digest"]},
        "findings": [
            {"rule": "pe.x509.verified", "severity": "info", "message": "ok", "evidence": {"signer": "Trusted Corp"}},
            {"rule": "pe.x509.tampered_digest", "severity": "high", "message": "tampered", "evidence": {}},
        ],
        "route": {"domain": "pe"},
        "execution": {"predicted_p90_s": 0.01},
    }
    pol = {"allowlist_signers": ["Trusted Corp"]}
    r_tamper = policy_engine.evaluate_policy(tampered_scan, pol)
    tamper_fail_closed = (
        r_tamper.get("schema_version") == "rewb.policy_eval.v1"
        and r_tamper.get("policy_decision") == "block"
    )

    # 2. Verified allowlisted signer with 0 hard blocks downgrades warn -> allow
    verified_scan = {
        "verdict": {"decision": "warn", "reasons": ["pe.dynamic_load"]},
        "findings": [
            {"rule": "pe.x509.verified", "severity": "info", "message": "ok", "evidence": {"signer": "Trusted Corp"}},
            {"rule": "pe.dynamic_load", "severity": "medium", "message": "LoadLibraryA", "evidence": {}},
        ],
        "route": {"domain": "pe"},
        "execution": {"predicted_p90_s": 0.01},
    }
    r_allow = policy_engine.evaluate_policy(verified_scan, pol)
    allowlist_ok = r_allow.get("policy_decision") == "allow" and r_allow.get("overridden") is True

    # 3. inconclusive is preserved (never silently turned into allow)
    inc_scan = {
        "verdict": {"decision": "inconclusive", "reasons": ["budget_exceeded"]},
        "findings": [],
        "route": {"domain": "pe"},
        "execution": {"predicted_p90_s": 0.01},
    }
    r_inc = policy_engine.evaluate_policy(inc_scan, pol)
    inc_ok = r_inc.get("policy_decision") == "inconclusive"

    # 4. CLI `entrypoint.py policy-check <file> --policy <policy.toml>`
    pol_path = tmp_dir / "policy.toml"
    pol_path.write_text(
        '[policy]\nblock_mitre_techniques = ["T1055"]\nmax_predicted_p90_s = 10.0\n',
        encoding="utf-8",
    )
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "policy-check", str(sample_file), "--policy", str(pol_path)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    cli_ok = (
        cli_payload.get("schema_version") == "rewb.policy_eval.v1"
        and cli_payload.get("policy_decision") in ("allow", "warn", "block", "inconclusive")
        and proc.returncode in (0, 1, 2, 3)
    )

    ok = tamper_fail_closed and allowlist_ok and inc_ok and cli_ok
    return {
        "tamper_fail_closed": tamper_fail_closed,
        "allowlist_ok": allowlist_ok,
        "inc_ok": inc_ok,
        "cli_ok": cli_ok,
        "pass": ok,
    }


def case_cyclonedx_exporter_and_cli(sample_file: Path, cli_env: dict[str, str]) -> dict:
    mock_scan = {
        "verdict": {"decision": "warn", "reasons": ["pe.dynamic_load"]},
        "findings": [
            {"rule": "pe.dynamic_load", "severity": "medium", "message": "manual DLL load", "evidence": {"apis": ["LoadLibraryA"]}},
            {"rule": "rust.cargo.metadata", "severity": "info", "message": "crates", "evidence": {"crates": ["serde_json-1.0.128"]}},
        ],
        "route": {"domain": "pe"},
        "execution": {"plan_status": "ok", "steps": ["mmap_pe_imports"]},
    }
    bom1 = cyclonedx_exporter.export_cyclonedx(mock_scan, target_path=sample_file)
    bom2 = cyclonedx_exporter.export_cyclonedx(mock_scan, target_path=sample_file)
    comp = (bom1.get("metadata") or {}).get("component") or {}
    inproc_ok = (
        bom1.get("bomFormat") == "CycloneDX"
        and bom1.get("specVersion") == "1.5"
        and bom1.get("serialNumber") == bom2.get("serialNumber")
        and comp.get("name") == sample_file.name
        and str(sample_file.parent) not in json.dumps(bom1)
        and len(bom1.get("vulnerabilities") or []) >= 1
    )

    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "scan", str(sample_file), "--ask", "file này có an toàn không", "--format", "cyclonedx"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    cli_bom = json.loads(proc.stdout) if proc.returncode == 0 and proc.stdout.strip() else {}
    cli_ok = (
        proc.returncode == 0
        and cli_bom.get("bomFormat") == "CycloneDX"
        and cli_bom.get("specVersion") == "1.5"
    )
    return {"inproc_ok": inproc_ok, "cli_ok": cli_ok, "pass": inproc_ok and cli_ok}


def case_explorer_v2_and_daemon_routes(tmp_dir: Path, iso_ledger: Path) -> dict:
    html_v2 = live_explorer_ui.render_explorer_html()
    ui_v2_ok = (
        "/formal" in html_v2
        and "/index/stats" in html_v2
        and "/index/query" in html_v2
        and "innerHTML" not in html_v2
        and "https://" not in html_v2
    )

    d_state = tmp_dir / "w20_daemon_state"
    d_state.mkdir(parents=True, exist_ok=True)
    prev_state = os.environ.get("REWB_STATE_DIR")
    prev_ledger = os.environ.get("REWB_LATENCY_LEDGER")
    os.environ["REWB_STATE_DIR"] = str(d_state)
    os.environ["REWB_LATENCY_LEDGER"] = str(iso_ledger)
    client = None
    try:
        warm_daemon.daemon_start(state_dir_path=d_state, port=0, wait_s=30.0)
        meta = json.loads((d_state / "daemon.json").read_text(encoding="utf-8"))
        host = meta["host"]
        port = int(meta["port"])

        conn = http.client.HTTPConnection(host, port, timeout=15)
        try:
            conn.request("GET", "/formal")
            r1 = conn.getresponse()
            r1.read()
            conn.request("GET", "/index/stats")
            r2 = conn.getresponse()
            r2.read()
            conn.request("POST", "/index/query", body=b'{"tokens":["rule:x"]}', headers={"Content-Type": "application/json"})
            r3 = conn.getresponse()
            r3.read()
            unauth_401_ok = r1.status == 401 and r2.status == 401 and r3.status == 401
        finally:
            conn.close()

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        formal = client.request("/formal", method="GET")
        istats = client.request("/index/stats", method="GET")
        iqry = client.request("/index/query", {"tokens": ["rule:pe.antidebug"], "top_k": 5}, method="POST")
        auth_ok = (
            formal.get("all_theorems_proved") is True
            and isinstance(istats, dict)
            and "count" in iqry
            and isinstance(iqry.get("matches"), list)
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

    ok = ui_v2_ok and unauth_401_ok and auth_ok
    return {
        "ui_v2_ok": ui_v2_ok,
        "unauth_401_ok": unauth_401_ok,
        "auth_ok": auth_ok,
        "pass": ok,
    }


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave20_") as td:
        tmp_dir = Path(td)
        sample_file = SAMPLE_FILE
        if sample_file is None:
            sample_file = tmp_dir / "sample.py"
            sample_file.write_text("x = 1 + 2\n", encoding="utf-8")

        iso_ledger = tmp_dir / "ledger.jsonl"
        shutil.copyfile(HERE / "latency_ledger.jsonl", iso_ledger)
        iso_state = tmp_dir / "state"
        iso_state.mkdir(parents=True, exist_ok=True)
        cli_env = dict(os.environ, REWB_LATENCY_LEDGER=str(iso_ledger), REWB_STATE_DIR=str(iso_state))

        results = {
            "policy_engine_and_cli": case_policy_engine_and_cli(tmp_dir, sample_file, cli_env),
            "cyclonedx_exporter_and_cli": case_cyclonedx_exporter_and_cli(sample_file, cli_env),
            "explorer_v2_and_daemon_routes": case_explorer_v2_and_daemon_routes(tmp_dir, iso_ledger),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
