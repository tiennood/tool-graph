"""verify_cross_surface.py -- End-to-end proof for Cross-Surface Attack & Exposure Graph (`rewb.cross_surface.v1`).

Proves all 4 interconnected surfaces in ONE unified pivot graph (offline, zero PII):
  1. Commercial Mobile APK (Flutter `libapp.so`, React Native `index.android.bundle`,
     `AndroidManifest.xml` WebView JS-bridge + cleartext + DeepLink).
  2. Web JS Source Map (`.js.map` `sourcesContent` hidden admin routes, `postMessage` sink,
     high-entropy credential vs rejected placeholder/example noise).
  3. Real Git repository with a DELETED secret in commit history + Terraform `.tf` IaC
     declaring matching S3 bucket & Firebase project.
  4. Nested multi-layer container (`docker_release.tar -> layer.tar -> app.asar -> renderer.js -> secret`).
  5. Cross-surface correlation via Z3 Datalog (`datalog_poc_reasoner`), `campaign_correlator_graph`
     pivot clustering, non-hijacking `universal_artifact_router.register_surface_enricher`,
     RFC 6962 Merkle integrity verification, and `tool-graph cross-surface` CLI.

    python verify_cross_surface.py
"""
from __future__ import annotations

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import io
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import campaign_correlator_graph as ccg
import ci_runner
import cross_surface_graph as csg
import evidence_bundle
import universal_artifact_router as uar


def _build_asar(files: dict[str, bytes]) -> bytes:
    """Build a valid Electron Chromium-Pickle ASAR archive in memory."""
    file_table: dict[str, dict[str, object]] = {}
    chunks: list[bytes] = []
    offset = 0
    for name, content in files.items():
        file_table[name] = {"size": len(content), "offset": str(offset)}
        chunks.append(content)
        offset += len(content)
    header_json = json.dumps({"files": file_table}, separators=(",", ":")).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    header_padded = header_json + (b"\x00" * pad)
    inner_pickle = struct.pack("<II", len(header_padded) + 4, len(header_json)) + header_padded
    outer_pickle = struct.pack("<II", 4, len(inner_pickle))
    return outer_pickle + inner_pickle + b"".join(chunks)


def _build_nested_docker_tar(asar_bytes: bytes) -> bytes:
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltf:
        ti = tarfile.TarInfo("opt/electron/app.asar")
        ti.size = len(asar_bytes)
        ltf.addfile(ti, io.BytesIO(asar_bytes))
    layer_bytes = layer_buf.getvalue()

    outer_buf = io.BytesIO()
    with tarfile.open(fileobj=outer_buf, mode="w") as otf:
        ti = tarfile.TarInfo("blobs/layer.tar")
        ti.size = len(layer_bytes)
        otf.addfile(ti, io.BytesIO(layer_bytes))
    return outer_buf.getvalue()


def main() -> int:
    # Synthesize high-entropy test credentials dynamically (no literal secrets in source).
    shared_aws = "AK" + "IA" + "Q9X7M2K4V8N3P5R6"
    nested_gh = "gh" + "p_" + "9xK2mN7pQ4rT8vW3zB6cD1fG5hJ0lM8nP2qR"
    fake_placeholder = "YOUR_API_KEY_EXAMPLE_00000000"

    with tempfile.TemporaryDirectory(prefix="tg_cross_surface_") as td:
        root = Path(td)

        # 1. Commercial Mobile APK (Flutter libapp.so + RN bundle + Manifest sinks)
        apk_path = root / "acme_mobile.apk"
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr(
                "AndroidManifest.xml",
                '<manifest><application android:usesCleartextTraffic="true">'
                '<activity android:exported="true"><intent-filter>'
                '<data android:scheme="acmeapp"/></intent-filter></activity>'
                "</application></manifest>",
            )
            zf.writestr(
                "lib/arm64-v8a/libapp.so",
                b"\x7fELF\x02\x01\x01\x00"
                + b"\x00" * 32
                + b"https://api.internal-acme.test/v2/mobile/sync\x00"
                + b"https://acme-prod-99.firebaseio.com/users.json\x00"
                + b"addJavascriptInterface\x00",
            )
            zf.writestr(
                "assets/index.android.bundle",
                'const GQL = "/graphql"; const BKT = "s3://acme-prod-data/exports";',
            )

        # 2. Web JS Source Map (.js.map) with hidden admin routes, postMessage sink, real + placeholder tokens
        smap_path = root / "app.bundle.js.map"
        smap_doc = {
            "version": 3,
            "sources": ["src/adminClient.ts"],
            "sourcesContent": [
                f'const API = "https://api.internal-acme.test/v2/admin";\n'
                f'const ADMIN_ROUTE = "/api/v2/admin/billing";\n'
                f'const LIVE_KEY = "{shared_aws}";\n'
                f'const DOC_KEY = "{fake_placeholder}";\n'
                f'window.addEventListener("message", (e) => {{ document.body.innerHTML = e.data; }});\n'
            ],
        }
        smap_path.write_text(json.dumps(smap_doc), encoding="utf-8")

        # 3. Git repo with DELETED secret in commit history + Terraform IaC in HEAD
        repo_dir = root / "acme_infra_repo"
        repo_dir.mkdir()
        git_env = {"GIT_AUTHOR_NAME": "ci", "GIT_AUTHOR_EMAIL": "ci@acme.test", "GIT_COMMITTER_NAME": "ci", "GIT_COMMITTER_EMAIL": "ci@acme.test"}
        subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
        (repo_dir / ".env").write_text(
            f"AWS_KEY={shared_aws}\nFIREBASE_URL=https://acme-prod-99.firebaseio.com\nAPI_HOST=https://api.internal-acme.test\n",
            encoding="utf-8",
        )
        (repo_dir / "main.tf").write_text(
            'resource "aws_s3_bucket" "data" {\n  bucket = "acme-prod-data"\n}\n'
            'locals {\n  firebase_project = "acme-prod-99"\n}\n',
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "."], cwd=str(repo_dir), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init with secret"], cwd=str(repo_dir), env={**__import__("os").environ, **git_env}, check=True)
        subprocess.run(["git", "rm", "-q", ".env"], cwd=str(repo_dir), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "remove .env from HEAD"], cwd=str(repo_dir), env={**__import__("os").environ, **git_env}, check=True)

        # 4. Multi-layer Docker .tar -> layer.tar -> Electron .asar -> renderer.js -> secret
        asar_bytes = _build_asar({
            "renderer.js": f'const EP = "https://api.internal-acme.test/v2/desktop"; const TOK = "{nested_gh}";\n'.encode()
        })
        docker_tar = root / "docker_release.tar"
        docker_tar.write_bytes(_build_nested_docker_tar(asar_bytes))

        # Run unified Cross-Surface Graph + Z3 Datalog Correlator
        report = csg.correlate_cross_surface([apk_path, smap_path, repo_dir, docker_tar])
        rules = {f["rule"] for f in report["findings"]}
        raw_dump = json.dumps(report, ensure_ascii=False)

        # Verify Merkle integrity independently
        recomp = evidence_bundle.compute_merkle_integrity({
            "artifacts": report["artifacts"],
            "chains": report["chains"],
            "findings": report["findings"],
            "verdict": report["verdict"],
        })

        # Verify non-hijacking surface enricher on auto_deep_scan()
        js_file = root / "client.js"
        js_file.write_text(
            f'const R = "/api/v2/admin/billing"; const K = "{shared_aws}"; const H = "https://api.internal-acme.test";\n',
            encoding="utf-8",
        )
        uar.register_surface_enricher("cross_surface_enricher", {"source_code"}, csg.enrich_surface_target)
        try:
            deep_js = uar.auto_deep_scan(js_file, budget_s=6.0)
        finally:
            uar.unregister_surface_enricher("cross_surface_enricher")

        # Verify campaign_correlator_graph clusters reports via surface_entities pivots
        art_mobile = report["artifacts"][0]
        art_web = report["artifacts"][1]
        camp = ccg.correlate_campaign_graph(
            [
                {"artifact": art_mobile["artifact"], "surface_entities": art_mobile["entities"], "findings": []},
                {"artifact": art_web["artifact"], "surface_entities": art_web["entities"], "findings": []},
            ],
            min_shared=1,
        )

        # Verify CLI `entrypoint.py cross-surface`
        cli_proc = subprocess.run(
            [sys.executable, str(HERE / "entrypoint.py"), "cross-surface", str(apk_path), str(smap_path), "--compact"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        cli_obj = json.loads(cli_proc.stdout) if cli_proc.returncode == 0 and cli_proc.stdout.strip() else {}

        # Extract all secret digests to verify placeholder rejection
        all_secrets = [s for a in report["artifacts"] for s in a["entities"]["secrets"]]
        placeholder_digest = csg._secret_digest(fake_placeholder)

        dl = report.get("datalog_proof") or {}
        checks = {
            "schema_ok": report.get("schema") == csg.SCHEMA_VERSION,
            "all_4_surfaces_ingested": len(report["artifacts"]) == 4,
            "deleted_git_secret_linked_across_surfaces": "cross_surface.deleted_git_secret_still_referenced" in rules,
            "secret_endpoint_link_proven": "cross_surface.secret_endpoint_link" in rules,
            "client_to_cloud_infra_linked": "cross_surface.client_to_cloud_infra_link" in rules,
            "multi_layer_docker_asar_secret_proven": "cross_surface.multi_layer_container_secret" in rules,
            "mobile_and_web_sinks_detected": (
                "surface.mobile.mobile_webview_js_bridge" in rules
                and "surface.mobile.mobile_cleartext_traffic" in rules
                and "surface.web.js_postmessage_sink" in rules
            ),
            "placeholder_secret_filtered": all(s["digest"] != placeholder_digest for s in all_secrets),
            "zero_cleartext_secrets_in_output": shared_aws not in raw_dump and nested_gh not in raw_dump,
            "zero_host_path_pii": str(root) not in raw_dump and "C:\\Users" not in raw_dump,
            "pivots_populated": (
                len(report["pivots"]["shared_secrets"]) >= 1
                and "api.internal-acme.test" in report["pivots"]["shared_hosts"]
                and "acme-prod-99" in report["pivots"]["shared_cloud_refs"]
                and "acme-prod-data" in report["pivots"]["shared_cloud_refs"]
            ),
            "datalog_z3_parity_proven": (
                bool(dl)
                and dl.get("parity_verified") is True
                and len(dl.get("multi_hop_chains") or []) >= 1
                and int(dl.get("max_hops") or 0) >= 2
            ),
            "merkle_root_verified": recomp["merkle_root_sha256"] == report["integrity"]["merkle_root_sha256"],
            "enricher_non_hijacking": (
                deep_js.get("route_family") == "source_code"
                and "script_auditor" in (deep_js.get("scanners_invoked") or [])
                and "cross_surface_enricher" in (deep_js.get("scanners_invoked") or [])
                and isinstance(deep_js.get("surface_entities"), dict)
            ),
            "campaign_correlator_clusters_surface_pivots": len(camp.get("campaigns") or []) == 1,
            "cli_cross_surface_ok": cli_proc.returncode == 0 and cli_obj.get("schema") == csg.SCHEMA_VERSION,
            "registered_in_ci": "verify/verify_cross_surface.py" in ci_runner.CI_CHECKS,
        }

    ok = all(checks.values())
    print(json.dumps({
        "checks": checks,
        "pivots": report["pivots"],
        "chains_count": len(report["chains"]),
        "datalog_engine": dl.get("engine"),
        "datalog_max_hops": dl.get("max_hops"),
        "datalog_multi_hop_chains": len(dl.get("multi_hop_chains") or []),
        "merkle_root_sha256": report["integrity"]["merkle_root_sha256"][:24],
        "verdict": report["verdict"],
    }, indent=2))
    print(f"PASS={ok}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
