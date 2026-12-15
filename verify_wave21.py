"""verify_wave21.py -- Wave 21 (Ed25519 Signed Evidence Bundles, Prometheus 0.0.4 Live Metrics, CHANGELOG) lock.

Locks every Wave 21 invariant (zero PII, zero hardcoded local paths):
  1. Breakthrough M (`ed25519_signer.py` + CLI `keygen`/`sign-bundle`/`verify-signed-bundle`):
     Ed25519 keygen, canonical JSON signing, offline signature + Merkle bundle
     verification, tamper & wrong-key rejection, and full CLI round-trip.
  2. Breakthrough N (`metrics_exporter.py` + `warm_daemon.py` `GET /metrics`):
     Prometheus 0.0.4 text exposition and `rewb.metrics.v1` JSON metrics,
     strict HTTP `401` without Bearer token, and authenticated `200` on both
     `/metrics` and `/metrics?format=json` against an isolated temp daemon.
  3. `CHANGELOG.md` Keep-a-Changelog coverage for `v0.15.0` through `v0.19.0`.

    python verify_wave21.py
"""

import copy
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
import ed25519_signer
import entrypoint
import evidence_bundle
import metrics_exporter
import planner_runtime as P
import warm_daemon

PY = sys.executable
TMP = Path(tempfile.gettempdir())
SAMPLE_FILE = next(
    (p for p in (TMP / "rg_samples" / "orig.exe", HERE / "_twins" / "twin_a.exe") if p.is_file()),
    None,
)


def case_ed25519_signer_and_cli(tmp_dir: Path, sample_file: Path, cli_env: dict[str, str]) -> dict:
    # 1. In-process Ed25519 sign + verify + tamper + wrong-key checks
    orig_log = P.LOG
    P.LOG = tmp_dir / "w21_runlog.jsonl"
    try:
        scan = entrypoint.analyze(sample_file, ask="file này có an toàn không", solver="hypergraph")
    finally:
        P.LOG = orig_log

    bundle = evidence_bundle.export_evidence_bundle(scan, sample_file, ledger_path=HERE / "latency_ledger.jsonl")
    kp1 = ed25519_signer.generate_keypair()
    kp2 = ed25519_signer.generate_keypair()
    signed = ed25519_signer.sign_payload(bundle, kp1["private_key_pem"])
    ver_ok = ed25519_signer.verify_attestation(signed, kp1["public_key_pem"], target_path=sample_file)

    tampered = copy.deepcopy(signed)
    tampered["payload"]["sections"]["verdict"]["decision"] = "block"
    ver_tamper = ed25519_signer.verify_attestation(tampered, kp1["public_key_pem"], target_path=sample_file)
    ver_wrong_key = ed25519_signer.verify_attestation(signed, kp2["public_key_pem"], target_path=sample_file)

    inproc_ok = (
        signed.get("schema_version") == "rewb.attestation.v1"
        and signed.get("algorithm") == "Ed25519"
        and ver_ok.get("valid") is True
        and (ver_ok.get("checks") or {}).get("ed25519_signature") is True
        and (ver_ok.get("checks") or {}).get("bundle_merkle") is True
        and ver_tamper.get("valid") is False
        and ver_wrong_key.get("valid") is False
    )

    # 2. CLI keygen -> bundle -> sign-bundle -> verify-signed-bundle (valid + tampered)
    key_dir = tmp_dir / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    p_kg = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "keygen", "--out-dir", str(key_dir), "--prefix", "w21"],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    kg_info = json.loads(p_kg.stdout) if p_kg.returncode == 0 and p_kg.stdout.strip() else {}
    priv_path = Path(kg_info.get("private_key_path", ""))
    pub_path = Path(kg_info.get("public_key_path", ""))

    bundle_path = tmp_dir / "w21.bundle.json"
    signed_path = tmp_dir / "w21.signed.json"
    p_bndl = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "bundle", str(sample_file), "--out", str(bundle_path)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    p_sign = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "sign-bundle", str(bundle_path), "--key", str(priv_path), "--out", str(signed_path)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )
    p_ver = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "verify-signed-bundle", str(signed_path), "--pub", str(pub_path), "--target", str(sample_file)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )

    tampered_path = tmp_dir / "w21.tampered.json"
    t_obj = json.loads(signed_path.read_text(encoding="utf-8"))
    t_obj["payload"]["sections"]["verdict"]["decision"] = "block"
    tampered_path.write_text(json.dumps(t_obj), encoding="utf-8")
    p_ver_bad = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "verify-signed-bundle", str(tampered_path), "--pub", str(pub_path)],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE, env=cli_env, timeout=120,
    )

    cli_ok = (
        p_kg.returncode == 0
        and priv_path.is_file()
        and pub_path.is_file()
        and p_bndl.returncode == 0
        and p_sign.returncode == 0
        and p_ver.returncode == 0
        and json.loads(p_ver.stdout).get("valid") is True
        and p_ver_bad.returncode == 1
        and json.loads(p_ver_bad.stdout).get("valid") is False
    )
    return {"inproc_ok": inproc_ok, "cli_ok": cli_ok, "pass": inproc_ok and cli_ok}


def case_metrics_exporter_and_daemon(tmp_dir: Path, iso_ledger: Path, sample_file: Path) -> dict:
    # 1. In-process MetricsRegistry Prometheus 0.0.4 + JSON
    reg = metrics_exporter.MetricsRegistry()
    reg.record_scan("allow", 0.002)
    reg.record_http("/scan", 200)
    prom_txt = metrics_exporter.render_prometheus(reg)
    json_rep = metrics_exporter.render_metrics_json(reg)
    inproc_ok = (
        "# HELP" in prom_txt
        and "# TYPE" in prom_txt
        and 'scans_total{decision="allow"} 1' in prom_txt
        and json_rep.get("schema_version") == "rewb.metrics.v1"
    )

    # 2. Isolated warm_daemon `GET /metrics` (401 unauth + 200 Prometheus + 200 JSON)
    d_state = tmp_dir / "w21_daemon_state"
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
        token = meta["token"]

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        client.scan(str(sample_file), ask="file này có an toàn không")

        conn = http.client.HTTPConnection(host, port, timeout=15)
        try:
            conn.request("GET", "/metrics")
            r_unauth = conn.getresponse()
            r_unauth.read()
            unauth_401_ok = r_unauth.status == 401

            conn.request("GET", "/metrics", headers={"Authorization": f"Bearer {token}"})
            r_prom = conn.getresponse()
            prom_body = r_prom.read().decode("utf-8", "replace")
            prom_200_ok = (
                r_prom.status == 200
                and "version=0.0.4" in (r_prom.getheader("Content-Type") or "")
                and "scans_total" in prom_body
                and "http_requests_total" in prom_body
            )

            conn.request("GET", "/metrics?format=json", headers={"Authorization": f"Bearer {token}"})
            r_json = conn.getresponse()
            json_body = json.loads(r_json.read().decode("utf-8", "replace"))
            json_200_ok = r_json.status == 200 and json_body.get("schema_version") == "rewb.metrics.v1"
        finally:
            conn.close()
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

    ok = inproc_ok and unauth_401_ok and prom_200_ok and json_200_ok
    return {
        "inproc_ok": inproc_ok,
        "unauth_401_ok": unauth_401_ok,
        "prom_200_ok": prom_200_ok,
        "json_200_ok": json_200_ok,
        "pass": ok,
    }


def case_changelog_present() -> dict:
    cl = HERE / "CHANGELOG.md"
    txt = cl.read_text(encoding="utf-8") if cl.is_file() else ""
    ok = cl.is_file() and all(ver in txt for ver in ("0.15.0", "0.16.0", "0.17.0", "0.18.0", "0.19.0"))
    return {"exists": cl.is_file(), "pass": ok}


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="verify_wave21_") as td:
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
            "ed25519_signer_and_cli": case_ed25519_signer_and_cli(tmp_dir, sample_file, cli_env),
            "metrics_exporter_and_daemon": case_metrics_exporter_and_daemon(tmp_dir, iso_ledger, sample_file),
            "changelog_present": case_changelog_present(),
        }
    overall = all(bool(v.get("pass")) for v in results.values())
    print(json.dumps(results, indent=2, default=str))
    print(f"PASS={overall}")
    return 0 if overall else 1


if __name__ == "__main__":
    raise SystemExit(main())
