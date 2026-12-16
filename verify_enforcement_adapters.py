"""verify_enforcement_adapters.py -- End-to-end loopback verification of Capture/Enforce adapters.

Verifies all 3 thin enforcement adapters over real local sockets (no mocks):
  1. Real loopback HTTP `warm_daemon`:
       - `POST /v1/k8s/validate` (benign Deployment -> allowed=True; privileged Pod -> allowed=False, 403)
       - `POST /v1/proxy/scan` (clean SVG -> 200; SVG XSS -> 403 + X-ToolGraph-Verdict: block)
       - `POST /v1/capture/triage` (PE-sieve dump dir with duplicate SHA-256 -> deduplicated block)
  2. Real loopback TCP RFC 3507 `ICAP/1.0` server:
       - `OPTIONS` -> `ICAP/1.0 200 OK`
       - `RESPMOD` clean PDF -> `ICAP/1.0 204 No Modifications Needed`
       - `RESPMOD` PDF `/OpenAction` + `/JavaScript` -> `ICAP/1.0 200 OK` + `HTTP/1.1 403 Forbidden`
  3. Policy switches (`fail_closed=False` vs `True`, `block_on_warn=False` vs `True`) + 0 host PII leaks.
"""
from __future__ import annotations

import base64
import json
import socket
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import Any

import enforcement_adapters as ea
import sarif_stix_exporter as sse
import warm_daemon


def _post_json(url: str, payload: dict[str, Any], token: str) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        assert resp.status == 200
        return json.loads(resp.read().decode("utf-8"))


def _send_icap(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=10.0) as sock:
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            part = sock.recv(65536)
            if not part:
                break
            chunks.append(part)
        return b"".join(chunks)


def _build_icap_respmod(filename: str, body: bytes) -> bytes:
    http_hdr = (
        f"HTTP/1.1 200 OK\r\n"
        f"Content-Type: application/octet-stream\r\n"
        f'Content-Disposition: attachment; filename="{filename}"\r\n\r\n'
    ).encode("ascii")
    chunk = f"{len(body):x}\r\n".encode("ascii") + body + b"\r\n0\r\n\r\n"
    return (
        b"RESPMOD icap://127.0.0.1/respmod ICAP/1.0\r\n"
        b"Host: 127.0.0.1\r\n"
        + f"Encapsulated: res-hdr=0, res-body={len(http_hdr)}\r\n".encode("ascii")
        + b"\r\n"
        + http_hdr
        + chunk
    )


def _assert_no_pii(obj: Any) -> None:
    txt = json.dumps(obj)
    for bad in ("C:\\Users\\", "/home/", "/Users/"):
        assert bad not in txt, f"PII leak {bad!r} in output: {txt[:300]}"


def main() -> int:
    # 0. Self-check
    sc = ea._self_check()
    assert sc["pass"] is True

    # 1. Start real loopback warm_daemon HTTP server (ephemeral port)
    httpd = warm_daemon.WarmDaemonServer(0)
    http_port = int(httpd.server_address[1])
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    http_thread.start()

    # 2. Start real loopback TCP ICAP/1.0 server (ephemeral port)
    icap_srv, _, icap_port = ea.start_icap_background("127.0.0.1", 0)

    try:
        base = f"http://127.0.0.1:{http_port}"

        # --- K8s ValidatingAdmissionWebhook over real HTTP ---
        benign_k8s = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "k8s-uid-clean",
                "kind": {"kind": "Deployment"},
                "object": {
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": "frontend"},
                    "spec": {
                        "template": {
                            "spec": {
                                "containers": [
                                    {
                                        "name": "nginx",
                                        "image": "nginx:1.27.0",
                                        "securityContext": {
                                            "runAsNonRoot": True,
                                            "readOnlyRootFilesystem": True,
                                        },
                                    }
                                ]
                            }
                        }
                    },
                },
            },
        }
        priv_k8s = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": "k8s-uid-priv",
                "kind": {"kind": "Pod"},
                "object": {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "escape-pod"},
                    "spec": {
                        "hostPID": True,
                        "containers": [
                            {
                                "name": "sh",
                                "image": "alpine:latest",
                                "securityContext": {"privileged": True},
                            }
                        ],
                    },
                },
            },
        }
        r_k8s_ok = _post_json(f"{base}/v1/k8s/validate", benign_k8s, httpd.auth_token)
        r_k8s_bad = _post_json(f"{base}/v1/k8s/validate", priv_k8s, httpd.auth_token)
        assert r_k8s_ok["response"]["uid"] == "k8s-uid-clean"
        assert r_k8s_ok["response"]["allowed"] is True, r_k8s_ok
        assert r_k8s_bad["response"]["uid"] == "k8s-uid-priv"
        assert r_k8s_bad["response"]["allowed"] is False, r_k8s_bad
        assert r_k8s_bad["response"]["status"]["code"] == 403
        _assert_no_pii(r_k8s_ok)
        _assert_no_pii(r_k8s_bad)

        # --- Proxy inline scan over real HTTP ---
        clean_svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><circle cx="8" cy="8" r="6"/></svg>'
        xss_svg = b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>eval("x")</script></svg>'
        r_p_ok = _post_json(
            f"{base}/v1/proxy/scan",
            {"filename": "icon.svg", "content_b64": base64.b64encode(clean_svg).decode("ascii")},
            httpd.auth_token,
        )
        r_p_bad = _post_json(
            f"{base}/v1/proxy/scan",
            {"filename": "evil.svg", "content_b64": base64.b64encode(xss_svg).decode("ascii")},
            httpd.auth_token,
        )
        assert r_p_ok["allowed"] is True and r_p_ok["http_status"] == 200
        assert r_p_bad["allowed"] is False and r_p_bad["http_status"] == 403
        assert r_p_bad["headers"]["X-ToolGraph-Verdict"] == "block"
        _assert_no_pii(r_p_bad)

        # --- Real TCP ICAP/1.0 OPTIONS + RESPMOD ---
        opt_resp = _send_icap(icap_port, b"OPTIONS icap://127.0.0.1/respmod ICAP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
        assert b"ICAP/1.0 200 OK" in opt_resp and b"Allow: 204" in opt_resp

        clean_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
        js_pdf = (
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>\nendobj\n%%EOF\n"
        )
        icap_ok = _send_icap(icap_port, _build_icap_respmod("clean.pdf", clean_pdf))
        icap_bad = _send_icap(icap_port, _build_icap_respmod("exploit.pdf", js_pdf))
        assert b"ICAP/1.0 204 No Modifications Needed" in icap_ok, icap_ok[:200]
        assert b"ICAP/1.0 200 OK" in icap_bad and b"HTTP/1.1 403 Forbidden" in icap_bad, icap_bad[:250]
        assert b"X-ToolGraph-Verdict: block" in icap_bad

        # --- PE-sieve / HollowsHunter Capture-Dir Post-Hook over real HTTP ---
        with tempfile.TemporaryDirectory(prefix="tg_pesieve_") as tmp:
            cap_dir = Path(tmp)
            (cap_dir / "dump_report.json").write_text('{"pid": 4242, "implanted_pe": 1}', encoding="utf-8")
            (cap_dir / "00007ff60000.pdf").write_bytes(js_pdf)
            (cap_dir / "00007ff60000_dup.pdf").write_bytes(js_pdf)  # exact duplicate SHA-256
            (cap_dir / "clean_icon.svg").write_bytes(clean_svg)
            r_cap = _post_json(f"{base}/v1/capture/triage", {"capture_dir": str(cap_dir)}, httpd.auth_token)
            assert r_cap["capture_meta"]["source_format"] == "pe_sieve_or_hollows_hunter"
            assert r_cap["capture_meta"]["report_summary"].get("pid") == 4242
            assert r_cap["capture_meta"]["report_summary"].get("implanted_pe") == 1
            assert r_cap["capture_meta"]["unique_sha256"] == 2
            assert r_cap["verdict"]["decision"] == "block"
            sarif = sse.to_sarif(r_cap)
            assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) >= 1
            _assert_no_pii(r_cap)
            _assert_no_pii(sarif)

            # --- T1 Pre-Exec / EDR Event Consumer (Falco, Tetragon, Wazuh) over real HTTP ---
            bad_file = cap_dir / "00007ff60000.pdf"
            clean_file = cap_dir / "clean_icon.svg"

            falco_ev = {
                "rule": "Suspicious Process Exec",
                "output_fields": {"proc.exepath": str(bad_file), "proc.pid": 7711, "proc.pname": "cmd.exe"},
            }
            r_falco = _post_json(f"{base}/v1/edr/event", falco_ev, httpd.auth_token)
            assert r_falco["edr_meta"]["source_engine"] == "falco"
            assert r_falco["edr_meta"]["pid"] == 7711
            assert r_falco["edr_meta"]["allowed"] is False
            assert r_falco["edr_meta"]["recommended_action"] == "kill_and_quarantine"
            _assert_no_pii(r_falco)

            tetra_ev = {
                "process_exec": {
                    "process": {"binary": str(clean_file), "pid": 8822},
                    "parent": {"binary": "/usr/bin/bash"},
                }
            }
            r_tetra = _post_json(f"{base}/v1/edr/event", tetra_ev, httpd.auth_token)
            assert r_tetra["edr_meta"]["source_engine"] == "tetragon"
            assert r_tetra["edr_meta"]["allowed"] is True
            assert r_tetra["edr_meta"]["recommended_action"] == "allow"
            _assert_no_pii(r_tetra)

            wazuh_ev = {
                "rule": {"id": "100101", "description": "Sysmon Process Create"},
                "data": {"win": {"eventdata": {"image": str(bad_file), "processId": "9933"}}},
            }
            r_wazuh = _post_json(f"{base}/v1/edr/event", wazuh_ev, httpd.auth_token)
            assert r_wazuh["edr_meta"]["source_engine"] == "wazuh"
            assert r_wazuh["edr_meta"]["allowed"] is False
            _assert_no_pii(r_wazuh)

            # --- T3 CAPE Sandbox capture-dir report.json summary ---
            cape_dir = cap_dir / "cape_run"
            (cape_dir / "dropped").mkdir(parents=True)
            (cape_dir / "report.json").write_text(
                json.dumps({"info": {"score": 8.4}, "signatures": [{"name": "allocates_rwx"}]}),
                encoding="utf-8",
            )
            (cape_dir / "dropped" / "stage2.svg").write_bytes(xss_svg)
            r_cape = _post_json(f"{base}/v1/capture/triage", {"capture_dir": str(cape_dir)}, httpd.auth_token)
            assert r_cape["capture_meta"]["source_format"] == "cape_or_cuckoo_sandbox"
            assert r_cape["capture_meta"]["report_summary"].get("sandbox_score") == 8.4
            assert r_cape["verdict"]["decision"] == "block"
            _assert_no_pii(r_cape)

        # --- Fail-open vs Fail-closed policy check ---
        assert ea._enforce_policy("warn", fail_closed=False, block_on_warn=False) is True
        assert ea._enforce_policy("warn", fail_closed=False, block_on_warn=True) is False
        assert ea._enforce_policy("allow", fail_closed=False, errored=True) is True
        assert ea._enforce_policy("allow", fail_closed=True, errored=True) is False
        assert ea._enforce_policy("block", fail_closed=False, block_on_warn=False) is False

        print(
            json.dumps({
                "PASS": True,
                "k8s_http_loopback": {"clean_allowed": True, "privileged_denied_403": True},
                "proxy_http_loopback": {"clean_200": True, "xss_403": True},
                "icap_tcp_loopback": {"options_200": True, "clean_pdf_204": True, "js_pdf_403": True},
                "capture_dir_posthook": {"source": "pe_sieve_or_hollows_hunter", "dedup_sha256": 2, "verdict": "block"},
                "pii_leaks": 0,
            }, indent=2)
        )
        print("PASS=True")
        return 0
    finally:
        httpd.shutdown()
        httpd.server_close()
        icap_srv.shutdown()
        icap_srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
