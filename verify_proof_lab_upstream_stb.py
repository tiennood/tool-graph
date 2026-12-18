"""verify_proof_lab_upstream_stb.py -- CI #82 2nd upstream C bug (nothings/stb#1178 stb_image.h) check.

Offline-first CI check:
  - Always verifies strict ASan oracle contracts (accepts resolved stb_image.h:<line> heap-buffer-overflow,
    rejects unresolved symbol warnings mentioning stb_image.h, honest not_tried when backend missing, zero PII).
  - When out-of-Git upstream stb cache + Linux namespace backend are present (or `--require-live-backend`),
    verifies live 4-way differential proof (vuln rc=77 heap-buffer-overflow, fixed rc=0, locked rc=0,
    benign JPEG rc=0) and clean-room replay with matching source hashes.

    python verify_proof_lab_upstream_stb.py
    python verify_proof_lab_upstream_stb.py --require-live-backend
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import proof_lab_upstream_stb as plstb


def main() -> int:
    require_live = "--require-live-backend" in sys.argv[1:]
    allow_fetch = "--allow-fetch" in sys.argv[1:]
    res = plstb.self_check(require_live_backend=require_live, allow_fetch=allow_fetch)
    print(json.dumps(res, indent=2))
    print(f"PASS={res['pass']}")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
