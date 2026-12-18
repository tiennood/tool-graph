"""verify_proof_lab_cjson_candidate_loop.py -- CI #80 pre-T3 candidate-selection -> upstream cJSON#800 ASan oracle loop.

Offline-first CI check:
  - Always runs deterministic selector & missing-backend contract tests (zero network I/O).
  - When out-of-Git upstream cache + Linux namespace backend are present (or `--require-live-backend`),
    verifies both full-budget (`1 confirmed`, `3 refuted`, `4 not_tried`) and tight-budget
    (`1 evaluated`, `3 inconclusive`) runs against pinned `DaveGamble/cJSON` (`98f9eb0412...` vs `3ef4e4e7...`).

    python verify_proof_lab_cjson_candidate_loop.py
    python verify_proof_lab_cjson_candidate_loop.py --require-live-backend
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import proof_lab_cjson_candidate_loop as plcl


def main() -> int:
    require_live = "--require-live-backend" in sys.argv[1:]
    allow_fetch = "--allow-fetch" in sys.argv[1:]
    res = plcl.self_check(require_live_backend=require_live, allow_fetch=allow_fetch)
    print(json.dumps(res, indent=2))
    print(f"PASS={res['pass']}")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
