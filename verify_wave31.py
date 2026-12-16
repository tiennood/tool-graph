"""verify_wave31.py -- Wave 31 v1.9.0 (Exact Banzhaf Power Index, SPDX 3.0.1 JSON-LD SBOM, 22-Route Daemon/OpenAPI Sync) lock.

Locks every Wave 31 v1.9.0 invariant (zero PII, zero hardcoded local paths):
  1. `banzhaf_power_index.py` + CLI `banzhaf-verdict`: exact rational Penrose-Banzhaf
     index + veto/dummy player detection (`rewb.banzhaf_verdict.v1`), exact parity
     (`max_abs_diff == 0.0`) against 2^n brute-force enumeration.
  2. `spdx3_sbom_exporter.py` + CLI `spdx-export`: deterministic Linux Foundation
     SPDX 3.0.1 JSON-LD (`https://spdx.org/rdf/3.0.1/spdx-context.jsonld`) single &
     batch export with `software_File`, `security_Vulnerability`, VEX assessment
     relationships, and basename-only zero-PII output.
  3. 22-route `openapi_spec.py` + live ephemeral `warm_daemon.py` (`POST /k8s/admission`,
     `POST /shapley`, `GET /coverage/navigator`, `GET /dag` unauth `401` + auth `200`),
     plus `pyproject.toml >= 1.9.0`.

    python verify_wave31.py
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
import banzhaf_power_index
import consumers  # noqa: F401
import openapi_spec
import spdx3_sbom_exporter
import warm_daemon

PY = sys.executable


def _sample_envelope() -> dict:
    return {
        "path": "C:\\Users\\analyst\\secret\\dropper.exe",
        "artifact": {"domain": "pe", "sha256": "b" * 64},
        "route": {"domain": "pe", "goals": []},
        "verdict": {
            "decision": "block",
            "reasons": ["pe.injection.triplet"],
            "severity_counts": {"high": 1, "medium": 1, "low": 0, "info": 0},
            "budget_ok": True,
            "total_p90_s": 0.01,
        },
        "findings": [
            {
                "rule": "pe.injection.triplet",
                "severity": "high",
                "message": "process injection triplet detected (T1055)",
                "evidence": {"mitre": ["T1055"]},
            },
            {
                "rule": "ioc.c2_url",
                "severity": "medium",
                "message": "external C2 URL (T1071)",
                "evidence": {"mitre": ["T1071"]},
            },
        ],
        "execution": {
            "plan_status": "ok",
            "elapsed_s": 0.005,
            "steps": ["mmap_pe_imports", "detect_pe_injection_apis", "evaluate_verdict"],
        },
    }


def case_banzhaf_power_index(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = _sample_envelope()
    res = banzhaf_power_index.compute_verdict_banzhaf(env)
    attrs = res.get("attributions") or []
    by_rule = {row["rule"]: row for row in attrs}

    brute = banzhaf_power_index.exact_banzhaf_bruteforce(
        env["findings"],
        target_decision="block",
        plan_status="ok",
    )
    ordered = [
        next(r["banzhaf_value"] for r in attrs if r["index"] == i)
        for i in range(len(env["findings"]))
    ]
    max_diff = max(abs(a - b) for a, b in zip(ordered, brute, strict=True))

    inproc_ok = (
        res.get("schema_version") == banzhaf_power_index.SCHEMA_VERSION
        and by_rule["pe.injection.triplet"]["is_veto_player"] is True
        and by_rule["pe.injection.triplet"]["banzhaf_exact"] == "1/1"
        and by_rule["ioc.c2_url"]["is_dummy_player"] is True
        and (res.get("game") or {}).get("veto_players") == ["pe.injection.triplet"]
        and max_diff == 0.0
    )

    env_path = tmp_dir / "env_banzhaf.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "banzhaf-verdict", str(env_path)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and proc.stdout.strip():
        try:
            payload = json.loads(proc.stdout)
            cli_ok = (
                payload.get("schema_version") == banzhaf_power_index.SCHEMA_VERSION
                and (payload.get("game") or {}).get("veto_count") == 1
            )
        except json.JSONDecodeError:
            cli_ok = False

    return {
        "inproc_ok": inproc_ok,
        "max_diff_vs_bruteforce": max_diff,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_spdx3_sbom_exporter(tmp_dir: Path, cli_env: dict[str, str]) -> dict:
    env = _sample_envelope()
    doc1 = spdx3_sbom_exporter.export_spdx3_document(env, created="2026-12-16T00:00:00Z")
    doc2 = spdx3_sbom_exporter.export_spdx3_document(env, created="2026-12-16T00:00:00Z")
    graph = doc1.get("@graph") or []
    types = {node.get("type") for node in graph if isinstance(node, dict)}
    doc_json = json.dumps(doc1)
    pii_clean = "C:\\Users\\" not in doc_json

    batch = spdx3_sbom_exporter.export_spdx3_batch([env, env], created="2026-12-16T00:00:00Z")
    batch_ids = [n.get("spdxId") for n in (batch.get("@graph") or []) if isinstance(n, dict) and n.get("spdxId")]
    batch_dedup_ok = len(batch_ids) == len(set(batch_ids))

    inproc_ok = (
        doc1.get("@context") == spdx3_sbom_exporter.SPDX_CONTEXT
        and doc1 == doc2
        and {"CreationInfo", "SpdxDocument", "software_File", "security_Vulnerability", "security_VexAffectedVulnAssessmentRelationship"} <= types
        and pii_clean
        and batch_dedup_ok
    )

    env_path = tmp_dir / "env_spdx.json"
    env_path.write_text(json.dumps(env), encoding="utf-8")
    out_spdx = tmp_dir / "sbom.spdx.json"
    proc = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "spdx-export", str(env_path), "--out", str(out_spdx)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=cli_env,
    )
    cli_ok = False
    if proc.returncode == 0 and out_spdx.is_file():
        loaded = json.loads(out_spdx.read_text(encoding="utf-8"))
        cli_ok = loaded.get("@context") == spdx3_sbom_exporter.SPDX_CONTEXT and isinstance(loaded.get("@graph"), list)

    return {
        "inproc_ok": inproc_ok,
        "pii_clean": pii_clean,
        "cli_ok": cli_ok,
        "pass": inproc_ok and cli_ok,
    }


def case_openapi_daemon_and_version(tmp_dir: Path, iso_ledger: Path) -> dict:
    spec = openapi_spec.build_openapi_spec()
    paths = spec.get("paths") or {}
    openapi_ok = (
        spec.get("openapi") == "3.1.0"
        and len(paths) >= 22
        and {"/k8s/admission", "/shapley", "/coverage/navigator", "/dag"} <= set(paths)
    )

    d_state = tmp_dir / "w31_daemon_state"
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
            conn.request("POST", "/k8s/admission", body=b"{}", headers={"Content-Type": "application/json"})
            r1 = conn.getresponse()
            r1.read()
            conn.request("POST", "/shapley", body=b"{}", headers={"Content-Type": "application/json"})
            r2 = conn.getresponse()
            r2.read()
            conn.request("GET", "/coverage/navigator")
            r3 = conn.getresponse()
            r3.read()
            conn.request("GET", "/dag?format=json&domain=pe")
            r4 = conn.getresponse()
            r4.read()
            unauth_401_ok = r1.status == 401 and r2.status == 401 and r3.status == 401 and r4.status == 401
        finally:
            conn.close()

        client = async_daemon_client.WarmDaemonClient(state_dir=d_state)
        env = _sample_envelope()
        review = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "uid-w31-verify",
                "object": {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": "p1",
                        "annotations": {"tool-graph.dev/verdict-decision": "allow"},
                    },
                    "spec": {"containers": [{"name": "c", "image": "alpine:3"}]},
                },
            },
        }
        k8s_resp = client.request("/k8s/admission", review, method="POST")
        shapley_resp = client.request("/shapley", {"envelope": env}, method="POST")
        nav_resp = client.request("/coverage/navigator", method="GET")
        dag_resp = client.request("/dag?format=json&domain=pe", method="GET")

        auth_200_ok = (
            (k8s_resp.get("response") or {}).get("uid") == "uid-w31-verify"
            and (k8s_resp.get("response") or {}).get("allowed") is True
            and shapley_resp.get("schema_version") == "rewb.shapley_verdict.v1"
            and (shapley_resp.get("game") or {}).get("axioms_verified") is True
            and "techniques" in nav_resp
            and "tools" in dag_resp
            and "edges" in dag_resp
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

    ver_ok = False
    pyproj = HERE / "pyproject.toml"
    if pyproj.is_file():
        meta = tomllib.loads(pyproj.read_text(encoding="utf-8"))
        ver_str = str((meta.get("project") or {}).get("version") or "0.0.0")
        parts = tuple(int(p) for p in ver_str.split(".")[:3])
        ver_ok = parts >= (1, 9, 0)

    return {
        "routes": len(paths),
        "openapi_ok": openapi_ok,
        "unauth_401_ok": unauth_401_ok,
        "auth_200_ok": auth_200_ok,
        "ver_ok": ver_ok,
        "pass": openapi_ok and unauth_401_ok and auth_200_ok and ver_ok,
    }


def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="verify_wave31_"))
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
            "banzhaf_power_index": case_banzhaf_power_index(tmp_dir, cli_env),
            "spdx3_sbom_exporter": case_spdx3_sbom_exporter(tmp_dir, cli_env),
            "openapi_daemon_sync": case_openapi_daemon_and_version(tmp_dir, tmp_ledger),
        }
        overall = all(bool(v.get("pass")) for v in results.values())
        print(json.dumps(results, indent=2))
        print(f"PASS={overall}")
        return 0 if overall else 1
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
