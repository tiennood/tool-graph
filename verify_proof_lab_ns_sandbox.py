"""verify_proof_lab_ns_sandbox.py -- CI #78 kernel-enforced Linux namespace sandbox & negative escape check.

Verifies `proof_lab_ns_sandbox.py` (pure stdlib, offline, zero PII):
  - Contract check on all hosts (`not_tried` + `missing_ns_sandbox_backend` when unavailable).
  - On Linux / WSL2 Ubuntu (or `--require-live-backend`), proves 4 real kernel boundaries:
    1. Network namespace (`unshare -r -n`): only `lo` DOWN, zero external interfaces.
    2. PID namespace (`-p -f --mount-proc --kill-child=SIGKILL`): detached `setsid()`
       grandchild reaped by kernel on timeout (marker never created).
    3. PID namespace parent-exit reap: grandchild holding stdout pipe open is reaped
       immediately when parent exits (marker never created).
    4. Mount namespace (`-m` + `mount --bind` + `remount,ro,bind`): kernel `EROFS`
       blocks both direct overwrite and `rm -f` unlink of sentinel even at same UID.

    python verify_proof_lab_ns_sandbox.py
    python verify_proof_lab_ns_sandbox.py --require-live-backend
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import proof_lab_ns_sandbox as plns


def main() -> int:
    require_live = "--require-live-backend" in sys.argv[1:]
    res = plns.self_check(require_live_backend=require_live)
    print(json.dumps(res, indent=2))
    print(f"PASS={res['pass']}")
    return 0 if res["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
