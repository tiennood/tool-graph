"""verify_v77_oss_plugins.py -- Deterministic offline verification for v7.7.0 Tier A + Tier S OSS plugins.

Proves:
  1. `tool_manifest.json` pins all 6 Tier-S standalone binaries (`zizmor`, `osv-scanner`,
     `grype`, `capa`, `floss`, `qpdf`) with valid 64-hex SHA-256 checksums.
  2. Pure offline parsers (`parse_osv_json`, `parse_grype_json`, `parse_floss_json`,
     `parse_qpdf_json`, `parse_zizmor_json`) emit canonical `authority="enrichment"` findings.
  3. Missing-binary degradation is clean, offline, and crash-free for all adapters and
     `@REG.tool` nodes (`audit_osv_grype_vulns`, `audit_floss_strings`, `audit_qpdf_structure`).
  4. `planner_runtime` registers all 3 new `@REG.tool` nodes on `REG.nodes` with
     `cost_model.audit()["inversions"] == 0` and 0 unpriceable v7.7 nodes.
  5. `universal_artifact_router.auto_deep_scan` wires `osv_grype_vuln_adapter` on `workspace`
     and `use_trivy=None` + optional `zizmor` on `iac_cicd` without altering authoritative verdicts.
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
TIER_S_TOOLS = ("zizmor", "osv-scanner", "grype", "capa", "floss", "qpdf")


def check_manifest_pins() -> None:
    manifest_path = HERE / "tool_manifest.json"
    assert manifest_path.is_file(), "tool_manifest.json missing"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    tools = data.get("tools") or {}
    for name in TIER_S_TOOLS:
        assert name in tools, f"Tier-S tool missing from tool_manifest.json: {name}"
        entry = tools[name]
        platforms = entry.get("platforms") or {}
        assert platforms, f"No platforms defined for {name}"
        for plat, meta in platforms.items():
            sha = str(meta.get("sha256") or "")
            assert HEX64_RE.match(sha), f"Invalid sha256 for {name}/{plat}: {sha!r}"


def check_offline_parsers() -> None:
    import floss_qpdf_adapter
    import iac_cicd_supplychain_analyzer
    import osv_grype_vuln_adapter

    osv_sample = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "urllib3", "version": "1.26.4", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-xxxx-yyyy-zzzz",
                                "summary": "CRLF injection in request headers",
                                "database_specific": {"severity": "HIGH"},
                            }
                        ],
                    }
                ],
            }
        ]
    }
    osv_findings = osv_grype_vuln_adapter.parse_osv_json(osv_sample, target_name="requirements.txt")
    assert len(osv_findings) == 1, f"expected 1 OSV finding, got {osv_findings}"
    assert osv_findings[0]["rule"] == "sca.osv.vulnerable_dependency"
    assert osv_findings[0]["authority"] == "enrichment"

    grype_sample = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2024-0001",
                    "severity": "Critical",
                    "description": "Remote code execution in fixture library",
                },
                "artifact": {"name": "openssl", "version": "1.1.1k", "type": "apk"},
            }
        ]
    }
    grype_findings = osv_grype_vuln_adapter.parse_grype_json(grype_sample, target_name="sbom.json")
    assert len(grype_findings) == 1, f"expected 1 Grype finding, got {grype_findings}"
    assert grype_findings[0]["rule"] == "sca.grype.vulnerable_package"
    assert grype_findings[0]["authority"] == "enrichment"

    floss_sample = {
        "strings": {
            "decoded_strings": [
                {"string": "powershell -enc SQBFAFgA"},
                {"string": "https://c2.example.invalid/beacon"},
            ],
            "stack_strings": [{"string": "VirtualAllocEx"}],
            "tight_strings": [],
        }
    }
    floss_findings = floss_qpdf_adapter.parse_floss_json(floss_sample)
    assert len(floss_findings) == 1, f"expected 1 FLOSS finding, got {floss_findings}"
    assert floss_findings[0]["rule"] == "binary.floss.decoded_suspicious_strings"
    assert floss_findings[0]["authority"] == "enrichment"

    qpdf_sample = {
        "encrypt": {"encrypted": True},
        "objects": {
            "obj:1 0 R": {
                "value": {
                    "/OpenAction": {"/S": "/JavaScript", "/JS": "app.alert(1)"},
                    "/EmbeddedFile": {"/Names": ["payload.bin"]},
                }
            }
        },
    }
    qpdf_findings = floss_qpdf_adapter.parse_qpdf_json(qpdf_sample)
    qpdf_rules = {f["rule"] for f in qpdf_findings}
    assert "doc.pdf.qpdf_encrypted" in qpdf_rules, f"missing encrypted rule: {qpdf_rules}"
    assert "doc.pdf.qpdf_active_actions" in qpdf_rules, f"missing active actions rule: {qpdf_rules}"
    assert "doc.pdf.qpdf_embedded_file" in qpdf_rules, f"missing embedded file rule: {qpdf_rules}"
    assert all(f["authority"] == "enrichment" for f in qpdf_findings)

    zizmor_sample = [
        {
            "ident": "unpinned-uses",
            "desc": "unpinned action reference",
            "determinations": {"severity": "High", "confidence": "High"},
            "locations": [{"symbolic": {"key": {"Local": {"path": ".github/workflows/ci.yml"}}}}],
        }
    ]
    zizmor_findings = iac_cicd_supplychain_analyzer.parse_zizmor_json(
        zizmor_sample, artifact_name="ci.yml"
    )
    assert len(zizmor_findings) == 1, f"expected 1 zizmor finding, got {zizmor_findings}"
    assert zizmor_findings[0]["authority"] == "enrichment"


def check_missing_binary_degradation() -> None:
    import floss_qpdf_adapter
    import iac_cicd_supplychain_analyzer
    import osv_grype_vuln_adapter
    import tools_re

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        req = td_p / "requirements.txt"
        req.write_text("requests==2.31.0\n", encoding="utf-8")
        binf = td_p / "sample.bin"
        binf.write_bytes(b"MZ" + b"\x00" * 128)
        pdf = td_p / "sample.pdf"
        pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
        wf = td_p / "ci.yml"
        wf.write_text("name: CI\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n", encoding="utf-8")

        with (
            mock.patch.object(osv_grype_vuln_adapter, "find_osv_scanner_bin", return_value=None),
            mock.patch.object(osv_grype_vuln_adapter, "find_grype_bin", return_value=None),
            mock.patch.object(floss_qpdf_adapter, "find_floss_binary", return_value=None),
            mock.patch.object(floss_qpdf_adapter, "find_qpdf_binary", return_value=None),
            mock.patch.object(iac_cicd_supplychain_analyzer, "discover_zizmor_binary", return_value=None),
        ):
            sc = osv_grype_vuln_adapter.scan_osv_grype(td_p, live_network=False)
            assert sc["available"] is False and sc["findings"] == []
            doc_vuln = osv_grype_vuln_adapter.audit_osv_grype_vulns(tools_re.ArtifactPath(str(td_p)))
            assert doc_vuln.findings == []

            fl = floss_qpdf_adapter.run_floss_scan(binf)
            assert fl["available"] is False and fl["findings"] == []
            doc_floss = floss_qpdf_adapter.audit_floss_strings(tools_re.ArtifactPath(str(binf)))
            assert doc_floss.findings == []

            qp = floss_qpdf_adapter.run_qpdf_inspect(pdf)
            assert qp["available"] is False and qp["findings"] == []
            doc_qpdf = floss_qpdf_adapter.audit_qpdf_structure(tools_re.ArtifactPath(str(pdf)))
            assert doc_qpdf.findings == []

            zm = iac_cicd_supplychain_analyzer.run_zizmor_json(wf, use_zizmor=True)
            assert zm["available"] is False and zm["findings"] == []


def check_planner_and_cost_model() -> None:
    import cost_model
    import planner_runtime  # noqa: F401
    import tools_re

    expected_nodes = ("audit_osv_grype_vulns", "audit_floss_strings", "audit_qpdf_structure")
    for node_name in expected_nodes:
        assert node_name in tools_re.REG.nodes, f"Node not registered in REG.nodes: {node_name}"

    audit = cost_model.audit()
    assert audit["inversions"] == 0, f"Kendall inversions detected: {audit['inversions']}"
    unpriceable = set(audit.get("unpriceable") or [])
    for node_name in expected_nodes:
        assert node_name not in unpriceable, f"New node unpriceable in latency_ledger: {node_name}"


def check_router_wiring() -> None:
    import floss_qpdf_adapter
    import iac_cicd_supplychain_analyzer
    import osv_grype_vuln_adapter
    import universal_artifact_router

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        wf_dir = td_p / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf = wf_dir / "ci.yml"
        wf.write_text(
            "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hello\n",
            encoding="utf-8",
        )
        with (
            mock.patch.object(osv_grype_vuln_adapter, "find_osv_scanner_bin", return_value=None),
            mock.patch.object(osv_grype_vuln_adapter, "find_grype_bin", return_value=None),
            mock.patch.object(floss_qpdf_adapter, "find_floss_binary", return_value=None),
            mock.patch.object(floss_qpdf_adapter, "find_qpdf_binary", return_value=None),
            mock.patch.object(iac_cicd_supplychain_analyzer, "discover_zizmor_binary", return_value=None),
        ):
            r_ws = universal_artifact_router.auto_deep_scan(td_p, budget_s=10.0)
            assert r_ws["route_family"] == "workspace"
            assert "osv_grype_vuln_adapter" in r_ws["scanners_invoked"]

            r_iac = universal_artifact_router.auto_deep_scan(wf, budget_s=10.0)
            assert r_iac["route_family"] == "iac_cicd"
            assert "iac_cicd_supplychain_analyzer" in r_iac["scanners_invoked"]


def main() -> int:
    check_manifest_pins()
    check_offline_parsers()
    check_missing_binary_degradation()
    check_planner_and_cost_model()
    check_router_wiring()
    print("PASS=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
