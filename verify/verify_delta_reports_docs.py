"""verify_delta_reports_docs.py -- Offline contract checks for the Delta 2.750 report docs.

No network, no secrets. Asserts the tracked Delta report + gate disasm notes exist,
contain the key verified facts and status, and do not leak host paths or secrets.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    report = ROOT / "docs" / "reports" / "DELTA_2_750_EXECUTOR_E2E_REPORT.md"
    notes = ROOT / "docs" / "reports" / "DELTA_2_750_GATE_LUA_DISASM_NOTES.md"
    for p in (report, notes):
        assert p.is_file(), f"missing {p.relative_to(ROOT)}"
    rtext = report.read_text(encoding="utf-8")
    ntext = notes.read_text(encoding="utf-8")
    for needle in (
        "PARTIAL / BLOCKED",
        "proofofwork",
        "pow-puzzle",
        "redemptionToken",
        "placeId=1818",
        "onGameLoaded",
        "getgenv",
        "GrantAccess",
        "LoadAutoRuns",
        "RedeemKey",
        "dispatch.AutoExecute",
        "SwiftSolar9g5y",
        "/v2/logout",
    ):
        assert needle in rtext, f"report missing {needle!r}"
    for needle in ("LoadAutoRuns", "GrantAccess", "is_unlocked", "validator", "platoboost"):
        assert needle in ntext, f"notes missing {needle!r}"
    for text in (rtext, ntext):
        assert not re.search(r"[A-Za-z]:\\\\Users\\\\", text), "host path leak"
        assert "ROBLOSECURITY=CAE" not in text and "ROBLOSECURITY=_|" not in text
        assert "Beginning of Patched" not in text
    print("PASS=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
