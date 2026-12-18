"""verify_proof_lab_node_chain.py -- CI #83 Node.js HTTP chain & two-process boundary proof check.

Offline-first CI check:
  - Always verifies offline 3-step chain oracle contracts and honest `not_tried` when Node.js is absent.
  - When local `node` is available (or `--require-live-backend`), executes:
      1. `proof_lab_node_chain`: 7-case zero-knowledge 3-step causal ablation (`S1 -> S2 -> S3`)
         with zero raw key leakage.
      2. `proof_lab_node_boundary`: 9-case two-process independent-verifier boundary check
         (`case1_vuln_full`, `case2_without_step1`, `case3_locked_step1`, `case4_fixed_step1`,
         `case5_repeat_b2`, `case6_dynamic_variant`, `case7_clean_room_replay`,
         `ctrl_unapproved_target`, `ctrl_bad_context`).

    python verify_proof_lab_node_chain.py
    python verify_proof_lab_node_chain.py --require-live-backend
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import proof_lab_node_boundary as plnb
import proof_lab_node_chain as plnc


def main() -> int:
    require_live = "--require-live-backend" in sys.argv[1:]
    chain_res = plnc.self_check(require_live_backend=require_live)
    boundary_res = plnb.self_check(require_live_backend=require_live)
    passed = bool(chain_res["pass"] and boundary_res["pass"])
    out = {
        "chain_3step_zk": chain_res,
        "two_process_boundary": boundary_res,
        "pass": passed,
    }
    print(json.dumps(out, indent=2))
    print(f"PASS={passed}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
