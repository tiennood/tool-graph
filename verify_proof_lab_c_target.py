"""verify_proof_lab_c_target.py -- CI #76 Track 1 real compiled C target & neutral memory-write oracle check.

Verifies `proof_lab_c_target.py` deterministically (pure stdlib, offline, zero PII):
  - Pure oracle contracts on every OS: crash without sentinel proof is NEVER
    promoted to confirmed write; unavailable compiler returns `not_applicable`
    honestly without simulating a C run; nonce-derived sentinel is 20 bytes.
  - When native Linux `gcc` or WSL2 Ubuntu `gcc` is present: compiles both
    `target-vuln` and `target-fixed` into real ELF binaries, runs them under
    hard resource limits (`prlimit`, `timeout --kill-after=1s`, `unshare -rn`
    when supported), verifies 16-byte OOB write on `target-vuln`, `in_bounds_write`
    with 0 OOB bytes on valid input, `unchanged` on `target-fixed` (`rc=11`) and
    precondition-locked (`rc=10`), independent clean-room replay with fresh nonce,
    and `inconclusive` on insufficient budget.

    python verify_proof_lab_c_target.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import proof_lab_c_target as plc


def main() -> int:
    require_live = "--require-live-backend" in sys.argv[1:]
    res = plc.self_check(require_live_backend=require_live)
    print(json.dumps(res, indent=2))
    print(f"PASS={res['pass']}")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
