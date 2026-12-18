"""verify_proof_lab_upstream_cjson.py -- CI #79 real upstream C parser PoC check (DaveGamble/cJSON#800).

Offline-first CI check:
  - Always runs deterministic ASan oracle & missing-backend contract tests (zero network I/O).
  - When out-of-Git upstream cache (`/tmp/tg_upstream_cache/cJSON`) + Linux namespace backend
    are present (or `--allow-fetch` / `--require-live-backend` passed explicitly), compiles
    unmodified upstream `cJSON.c` at `826cd6f8` (vuln) vs `3ef4e4e7` (fixed) with ASan and
    verifies heap-buffer-overflow on vuln, clean exit on fixed & precondition-locked, and
    clean-room replay inside `unshare -r -n -p -f -m --mount-proc --kill-child=SIGKILL`.

    python verify_proof_lab_upstream_cjson.py
    python verify_proof_lab_upstream_cjson.py --allow-fetch --require-live-backend
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import proof_lab_upstream_cjson as pluc


def main() -> int:
    require_live = "--require-live-backend" in sys.argv[1:]
    allow_fetch = "--allow-fetch" in sys.argv[1:]
    res = pluc.self_check(require_live_backend=require_live, allow_fetch=allow_fetch)
    print(json.dumps(res, indent=2))
    print(f"PASS={res['pass']}")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
