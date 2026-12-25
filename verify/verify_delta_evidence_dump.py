"""verify_delta_evidence_dump.py -- Offline contract checks for the sanitized Delta evidence dump.

No network, no secrets. Asserts the copied text evidence exists, password/cookie appear only as
samples, and no real secret patterns were committed.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DST = ROOT / "docs" / "reports" / "delta-2.750.2046"


def main() -> int:
    assert DST.is_dir(), "missing evidence dir"
    readme = DST / "README.md"
    assert readme.is_file()
    assert "redacted-password-sample" in readme.read_text(encoding="utf-8")
    files = [p for p in DST.rglob("*") if p.is_file()]
    assert len(files) >= 200, f"expected >=200 files, got {len(files)}"
    notes = list((DST / "so" / "delta-engine-dump" / "init-progress").glob("GOAL_R*.md"))
    assert len(notes) >= 40, f"expected >=40 GOAL_R notes, got {len(notes)}"
    for name in ("END_TO_END.md", "ACCOUNTS_AND_BOLA.md", "so/SURVEY.md", "so/DEEP_DIVE.md", "MANIFEST_EXCLUDED_BINARIES.md"):
        assert (DST / name).is_file(), name
    r25 = (DST / "so" / "delta-engine-dump" / "init-progress" / "GOAL_R25_SWIFT_LOGIN_POW.md").read_text(encoding="utf-8")
    assert "<redacted-password-sample>" in r25
    bad = re.compile(
        r"ROBLOSECURITY=[A-Za-z0-9_|%\-\.]{40,}|eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"
    )
    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        assert not bad.search(text), f"secret pattern in {p.relative_to(DST)}"
        if p.name != "README.md":
            assert "NOzEaads" not in text, f"password leaked in {p.relative_to(DST)}"
    print("PASS=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
