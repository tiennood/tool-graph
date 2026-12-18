"""Regression: optional finding fields must not break exchange exports."""
from __future__ import annotations

import cyclonedx_exporter
import exchange_format_matrix as exchange
import models


def main() -> int:
    invalid = models.normalize_finding({"message": "missing rule and severity"}, "external", strict_internal=False).model_dump()
    good = {"rule": "go.stale", "severity": "high", "message": "synthetic test finding", "evidence": {"deps": ["example.test/pkg@v1.0.0"]}}
    envelope = {"verdict": {"decision": "warn", "reasons": []}, "route": {"domain": "artifact"}, "findings": [invalid, good]}
    bom = cyclonedx_exporter.export_cyclonedx(envelope, target_path="test.txt")
    assert any(comp.get("name") == "example.test/pkg" for comp in bom["components"]), bom
    assert len(bom["vulnerabilities"]) == 1, bom
    a = exchange.export_all_standards(envelope, timestamp="2026-01-01T00:00:00Z")
    b = exchange.export_all_standards(envelope, timestamp="2026-01-01T00:00:00Z")
    assert a == b and a["pii_clean"] and len(a["formats"]) == 6, a
    print("PASS=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
