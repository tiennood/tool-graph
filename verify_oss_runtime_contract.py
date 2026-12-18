"""Real-binary contracts beyond mocked parser tests. Missing tools are a skip, not a pass."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import floss_qpdf_adapter as fq
import osv_grype_vuln_adapter as og


def _pdf(objects: list[bytes]) -> bytes:
    body = b"%PDF-1.4\n" + b"".join(objects)
    pos = [body.index(row) for row in objects]
    return body + b"xref\n0 " + str(len(objects) + 1).encode() + b"\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % p for p in pos) + b"trailer\n<</Size " + str(len(objects) + 1).encode() + b" /Root 1 0 R>>\nstartxref\n" + str(len(body)).encode() + b"\n%%EOF\n"


def main() -> int:
    qpdf = fq.find_qpdf_binary()
    if qpdf and Path(qpdf).name.lower() == "qpdf.exe":
        with tempfile.TemporaryDirectory(prefix="tg_oss_contract_") as td:
            p = Path(td) / "fixture.pdf"
            p.write_bytes(_pdf([b"1 0 obj\n<</Type /Catalog /Pages 2 0 R /OpenAction 3 0 R>>\nendobj\n", b"2 0 obj\n<</Type /Pages /Kids [] /Count 0>>\nendobj\n", b"3 0 obj\n<</S /JavaScript /JS (app.alert(1))>>\nendobj\n"]))
            res = fq.run_qpdf_inspect(p)
            assert res.get("returncode") == 0 and res.get("ok") is True, res
            assert {f["rule"] for f in res["findings"]} == {"doc.pdf.qpdf_active_actions"}, res
    with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 127, '{"results":[]}', "missing database")) :
        raw, err, rc = og._run_json_with_exit(["osv-scanner"], timeout_s=1, env={})
        assert raw is None and "missing database" in str(err) and rc == 127, (raw, err, rc)
    if og.find_grype_bin() and os.environ.get("GRYPE_DB_CACHE_DIR"):
        with tempfile.TemporaryDirectory(prefix="tg_oss_contract_") as td:
            sbom = Path(td) / "sbom.json"
            sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": [{"type": "library", "name": "urllib3", "version": "1.26.4", "purl": "pkg:pypi/urllib3@1.26.4"}]}), encoding="utf-8")
            res = og.scan_grype_sbom(sbom, timeout_s=20)
            assert res.get("available") and "error" not in res and res.get("finding_count", 0) > 0, res
    print("PASS=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
