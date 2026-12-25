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
    deep = ROOT / "docs" / "reports" / "DELTA_2_750_STANDALONE_ENGINE_AND_ROUNDS_NOTES.md"
    getkey = ROOT / "docs" / "DELTA_GETKEY_API_WORKFLOW.md"
    for p in (report, notes, deep, getkey):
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
    dtext = deep.read_text(encoding="utf-8")
    for needle in (
        "inert2",
        "FalsoJNI",
        "delta-exec",
        "luau-lifter",
        "0x123fe88",
        "0x733cae01b0",
        "0x734d8dd600",
        "0x735af1f1e0",
        "RedeemKey",
        "SESSION_20261224_25_COMPLETE_LOG.md",
        "END_TO_END.md",
        "ACCOUNTS_AND_BOLA.md",
        "SURVEY.md",
        "DEEP_DIVE.md",
        "5f0aa8d9cb8c2818e8e625d0d81e2b307ce21d2394d4f51349e2a7d9d9a41752",
        "libroblox-rsa-pubkey",
        "SignatureGuard",
        "IntegrityCheckedProcessor",
        "across-all-5",
    ):
        assert needle in dtext, f"deep notes missing {needle!r}"
    gtext = getkey.read_text(encoding="utf-8")
    for needle in (
        "delta-getkey-api.py",
        "/public/start",
        "service = 6",
        "Delta Android Keysystem",
        "/api/session/step",
        "links.lootlabs.gg",
        "/public/flag/6?name=keyless",
        "/public/redeem/6",
        "/public/expires",
        "KEY_NOT_FOUND",
        "nerventualken.com/captcha",
        "0x4AAAAAAEO6tvECK-X4VCvq",
        "brunhild.challenges.cloudflare.com",
        "patchright",
        "CloudflareWARP",
        "GOAL_R51_LOOTLABS_AUTOCLICK.md",
        "GOAL_R52_API_ONLY_RECON.md",
        "GOAL_R53_STEP_FORGE.md",
        "GOAL_R58_INFRAME_VERIFY.md",
        "fe80::/64",
    ):
        assert needle in gtext, f"getkey doc missing {needle!r}"
    for text in (rtext, ntext, dtext, gtext):
        assert not re.search(r"[A-Za-z]:\\\\Users\\\\", text), "host path leak"
        assert "ROBLOSECURITY=CAE" not in text and "ROBLOSECURITY=_|" not in text
        assert "Beginning of Patched" not in text
    print("PASS=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
