"""verify_routing_pivots.py -- End-to-end verification of global routing & multi-branch pivots.

Verifies the 3 global routing boundaries:
  1. Masquerade pivot: `.jpg` extension hiding an ISO 32000-1 comment-prefixed `%PDF-1.4`
     with `/OpenAction` + `/JavaScript` -> routed to `document` and verdicted `block`.
  2. Container -> Vertical Re-Entry pivot: `.zip` archive containing a K8s privileged Pod
     (`deploy/pwn_pod.yaml`) and a Solidity reentrancy contract (`contracts/dao.sol`) ->
     `auto_deep_scan` unpacks and re-enters vertical analyzers, returning `block` with both
     `iac.container.privileged_or_host_escape` and `evm.sol.reentrancy_external_call_before_state`
     (while a clean `.zip` with benign YAML + Solidity returns `allow`, 0 FP).
  3. Polyglot secondary fan-out pivot: valid `%PDF-1.4` document with an EOF-appended ZIP
     archive containing a ZipSlip traversal member (`../../evil.sh`) -> `auto_deep_scan`
     fans out to secondary container inspection and returns `block` with both
     `content.polyglot.appended_archive` and `container.archive.path_traversal` (0 PII leaks).
"""
from __future__ import annotations

import io
import json
import tempfile
import zipfile
from pathlib import Path
from typing import Any

import universal_artifact_router as uar


def _rules(res: dict[str, Any]) -> set[str]:
    f = res.get("findings")
    items = f.get("items", []) if isinstance(f, dict) else (f or [])
    return {str(x.get("rule")) for x in items if isinstance(x, dict)}


def _assert_no_pii(obj: Any) -> None:
    txt = json.dumps(obj)
    for bad in ("C:\\Users\\", "/home/", "/Users/"):
        assert bad not in txt, f"PII leak {bad!r} in output: {txt[:280]}"


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="tg_pivots_") as td:
        tdir = Path(td)

        # 1. Comment-prefixed PDF masquerading as .jpg
        masq_jpg = tdir / "vacation_photo.jpg"
        masq_jpg.write_bytes(
            b"% comment before header\r\n%PDF-1.4\n1 0 obj << /OpenAction << /S /JavaScript /JS (eval(1)) >> >> endobj\n%%EOF\n"
        )
        r_masq = uar.auto_deep_scan(str(masq_jpg), budget_s=10.0)
        assert r_masq["route_family"] == "document", r_masq["route_family"]
        assert r_masq["verdict"]["decision"] == "block", r_masq["verdict"]
        assert "doc.pdf.js_or_launch_action" in _rules(r_masq)
        _assert_no_pii(r_masq)

        # 2. Container -> Vertical Re-Entry (.zip -> K8s YAML + Solidity .sol)
        vuln_zip = tdir / "release_bundle.zip"
        with zipfile.ZipFile(vuln_zip, "w") as zf:
            zf.writestr(
                "deploy/pwn_pod.yaml",
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostPID: true\n"
                "  containers:\n  - name: c\n    image: alpine:3.20\n    securityContext:\n      privileged: true\n",
            )
            zf.writestr(
                "contracts/dao.sol",
                "pragma solidity ^0.4.2;\ncontract D {\n  mapping(address=>uint) c;\n"
                "  function w(uint a) {\n    msg.sender.call.value(a)();\n    c[msg.sender] -= a;\n  }\n}\n",
            )
        r_vzip = uar.auto_deep_scan(str(vuln_zip), budget_s=15.0)
        vzip_rules = _rules(r_vzip)
        assert r_vzip["verdict"]["decision"] == "block", (r_vzip["verdict"], vzip_rules)
        assert "iac.container.privileged_or_host_escape" in vzip_rules, vzip_rules
        assert "evm.sol.reentrancy_external_call_before_state" in vzip_rules, vzip_rules
        _assert_no_pii(r_vzip)

        clean_zip = tdir / "clean_bundle.zip"
        with zipfile.ZipFile(clean_zip, "w") as zf:
            zf.writestr("README.md", "# Clean Release\n")
            zf.writestr(
                "contracts/safe.sol",
                "pragma solidity ^0.8.20;\ncontract Safe {\n  uint256 public x;\n  function setX(uint256 v) external { x = v; }\n}\n",
            )
        r_czip = uar.auto_deep_scan(str(clean_zip), budget_s=10.0)
        assert r_czip["verdict"]["decision"] == "allow", (r_czip["verdict"], _rules(r_czip))

        # 3. Polyglot PDF + EOF-appended ZipSlip archive
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("../../evil.sh", "#!/bin/sh\nid\n")
        poly_pdf = tdir / "report_polyglot.pdf"
        poly_pdf.write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n" + zbuf.getvalue())

        r_poly = uar.auto_deep_scan(str(poly_pdf), budget_s=15.0)
        poly_rules = _rules(r_poly)
        assert r_poly["verdict"]["decision"] == "block", (r_poly["verdict"], poly_rules)
        assert "content.polyglot.appended_archive" in poly_rules, poly_rules
        assert "container.archive.path_traversal" in poly_rules, poly_rules
        _assert_no_pii(r_poly)

        clean_pdf = tdir / "plain.pdf"
        clean_pdf.write_bytes(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n")
        r_cpdf = uar.auto_deep_scan(str(clean_pdf), budget_s=10.0)
        assert r_cpdf["verdict"]["decision"] == "allow", (r_cpdf["verdict"], _rules(r_cpdf))

        print(
            json.dumps(
                {
                    "masquerade_jpg_pdf": {"decision": r_masq["verdict"]["decision"], "route": r_masq["route_family"]},
                    "container_vertical_reentry": {
                        "vuln_decision": r_vzip["verdict"]["decision"],
                        "clean_decision": r_czip["verdict"]["decision"],
                        "rules": sorted(vzip_rules),
                    },
                    "polyglot_pdf_zip": {
                        "poly_decision": r_poly["verdict"]["decision"],
                        "clean_decision": r_cpdf["verdict"]["decision"],
                        "rules": sorted(poly_rules),
                    },
                    "pii_leaks": 0,
                },
                indent=2,
            )
        )
        print("PASS=True")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
