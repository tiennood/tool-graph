"""verify_proof_lab_t3_benchmark.py -- CI #81 T3 blind A/B benchmark contract & holdout baseline check.

Offline-first CI check:
  - Always verifies anti-leakage blinding (labels/IDs stripped, opaque randomized public_ids),
    strict LLM JSON schema parsing, honest Mode B `not_tried` when no LLM is configured, and zero PII.
  - When out-of-Git upstream cache + Linux namespace backend are present (or `--require-live-backend`),
    verifies Step 1 ground truth on all 16 holdout items (4 confirmed, 12 refuted, 0 mismatches)
    and Step 2 multi-seed blind Mode A baseline across seeds (101, 202, 303).

    python verify_proof_lab_t3_benchmark.py
    python verify_proof_lab_t3_benchmark.py --require-live-backend
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import proof_lab_t3_benchmark as plt3


def main() -> int:
    require_live = "--require-live-backend" in sys.argv[1:]
    allow_fetch = "--allow-fetch" in sys.argv[1:]
    res = plt3.self_check(require_live_backend=require_live, allow_fetch=allow_fetch)
    print(json.dumps(res, indent=2))
    print(f"PASS={res['pass']}")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
