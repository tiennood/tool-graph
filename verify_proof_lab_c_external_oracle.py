"""verify_proof_lab_c_external_oracle.py -- CI #77 real compiled C extractor with external filesystem oracle & process-group kill proof.

Verifies `proof_lab_c_external_oracle.py` deterministically (pure stdlib, offline, zero PII):
  - Contract checks on all hosts (`not_tried` + `missing_c_backend` when compiler absent).
  - Live compiled C proof (native Linux or WSL2 Ubuntu, or enforced via `--require-live-backend`):
    - Compiles `extract-vuln` and `extract-fixed` with `-O2 -Wall -Wextra -fstack-protector-strong`.
    - External Python supervisor owns `protected/sentinel.dat` outside `--outdir`, reads
      pre/post SHA-256 directly on disk, and NEVER uses target stdout.
    - Proves benign in-bounds extract, naive `../` prefix rejection (`rc=11`), nested traversal
      external file mutation, fixed build rejection (`rc=11`), precondition-locked rejection
      (`rc=10`), independent clean-room replay with fresh nonce, and `os.setsid()` +
      `os.killpg(pgid, SIGKILL)` reaping of detached grandchild processes.

    python verify_proof_lab_c_external_oracle.py
    python verify_proof_lab_c_external_oracle.py --require-live-backend
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import proof_lab_c_external_oracle as plce


def main() -> int:
    require_live = "--require-live-backend" in sys.argv[1:]
    res = plce.self_check(require_live_backend=require_live)
    print(json.dumps(res, indent=2))
    print(f"PASS={res['pass']}")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
