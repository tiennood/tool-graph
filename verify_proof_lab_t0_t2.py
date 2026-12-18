"""CI #75: End-to-end offline verification for Proof-of-Verification Lab (T0 -> T2).

Verifies:
  - T0 single-run neutral oracle + controls (confirmed / refuted / error / inconclusive)
  - T1 detection-to-oracle bridge (vulnerable / patched / benign / precondition_locked)
    and strict separation of static `discovered` findings from `verified_effect`
  - T2 3-step state-transition chain (S0->S1->S2->S3), precondition-lock negative
    control failing Step 2, clean-room replay, budget-exhaustion inconclusive, and
    no auto-retry after side effect
  - Redaction (zero host paths, zero raw tokens/secrets in emitted reports)
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

import proof_lab_chain as plch
import proof_lab_core as plc


def run_verification() -> dict[str, Any]:
    t0_start = time.perf_counter()

    # --- T0: Single-run neutral oracle & controls ---
    t0_vuln_patched = plc.run_t0_single_check(variant="vulnerable", control_variant="patched")
    t0_vuln_locked = plc.run_t0_single_check(variant="vulnerable", control_variant="precondition_locked")
    t0_patched = plc.run_t0_single_check(variant="patched")
    t0_error = plc.run_t0_single_check(variant="vulnerable", inject_fault="harness_error")
    t0_budget_zero = plc.run_t0_single_check(
        variant="vulnerable",
        budget=plc.LabBudget(max_attempts=1, max_wall_s=5.0, max_output_bytes=4096),
        simulate_retries=1,
    )

    # --- T1: Detection-to-oracle bridge ---
    t1_vuln = plc.run_t1_detection_to_oracle(variant="vulnerable", control_variant="patched")
    t1_patched = plc.run_t1_detection_to_oracle(variant="patched")
    t1_benign = plc.run_t1_detection_to_oracle(variant="benign")
    t1_prelocked = plc.run_t1_detection_to_oracle(variant="precondition_locked")

    # Verify static findings stay classified as `discovered` (investigative_hint), never `exploited`
    t1_discovered_items = list(t1_vuln["discovered"]) + list(t1_patched["discovered"]) + list(t1_prelocked["discovered"])
    t1_static_not_exploited = (
        len(t1_discovered_items) >= 3
        and all(
            d.get("classification") == "investigative_hint"
            and d.get("status") != "exploited"
            and "exploited" not in json.dumps(d).lower()
            for d in t1_discovered_items
        )
    )

    # --- T2: 3-step chain + negative control + clean-room replay + budget exhaustion ---
    t2_report = plch.run_t2_chain_verification()
    t2_ctrl = t2_report["t2_controls"]
    t2_pos = t2_ctrl["positive"]
    t2_lock = t2_ctrl["precondition_lock_control"]
    t2_replay = t2_ctrl["clean_room_replay"]
    t2_budget = t2_ctrl["budget_exhaustion_control"]
    t2_lock_step2 = next((s for s in t2_lock["steps"] if s["step_id"] == "mutate_policy_route"), None)

    t2_no_retry = plch.run_chain_once(
        budget=plc.LabBudget(max_attempts=5, max_wall_s=10.0),
        inject_fault="post_side_effect_error_step2",
    )
    t2_no_retry_step2 = next((s for s in t2_no_retry["steps"] if s["step_id"] == "mutate_policy_route"), None)

    # Unified scenario report
    unified_all = plch.run_scenario("all")

    # --- Redaction check (host paths & raw tokens/secrets) ---
    redacted_probe = plc.redact_value(
        {
            "api_key": "synthetic_ci75_raw_key_xyz",
            "token": "Bearer synthetic_ci75_bearer_token_999",
            "host_path": str(Path(__file__).resolve()),
            "home_path": f"{os.path.expanduser('~')}/private/token.txt",
        }
    )

    all_payloads = [
        t0_vuln_patched,
        t0_vuln_locked,
        t0_patched,
        t0_error,
        t0_budget_zero,
        t1_vuln,
        t1_patched,
        t1_benign,
        t1_prelocked,
        t2_report,
        t2_no_retry,
        unified_all,
        redacted_probe,
    ]
    serialized = json.dumps(all_payloads, sort_keys=True)
    home = os.path.expanduser("~")
    tmp = tempfile.gettempdir()
    repo_dir = str(Path(__file__).resolve().parent)

    redaction_clean = (
        home not in serialized
        and home.replace("\\", "/") not in serialized
        and tmp not in serialized
        and tmp.replace("\\", "/") not in serialized
        and repo_dir not in serialized
        and repo_dir.replace("\\", "/") not in serialized
        and "H1:" not in serialized
        and "H2:" not in serialized
        and "synthetic_ci75_raw_key_xyz" not in serialized
        and "synthetic_ci75_bearer_token_999" not in serialized
        and "redacted:hmac-sha256:" in serialized
    )

    checks: dict[str, bool] = {
        # T0 checks
        "t0_vuln_patched_confirmed": (
            t0_vuln_patched["verdict"] == "confirmed"
            and t0_vuln_patched["oracle_observation"]["triggered"] is True
            and t0_vuln_patched["oracle_observation"]["oracle_isolated"] is True
            and t0_vuln_patched["control_observation"]["triggered"] is False
            and len(t0_vuln_patched["verified_effect"]) == 1
        ),
        "t0_vuln_locked_confirmed": (
            t0_vuln_locked["verdict"] == "confirmed"
            and t0_vuln_locked["control_observation"]["triggered"] is False
        ),
        "t0_patched_refuted": (
            t0_patched["verdict"] == "refuted"
            and t0_patched["verified_effect"] == []
        ),
        "t0_harness_exception_error": t0_error["verdict"] == "error",
        "t0_budget_zero_inconclusive": (
            t0_budget_zero["verdict"] == "inconclusive"
            and t0_budget_zero["budget"]["usage"]["exhausted"] is True
        ),
        # T1 checks
        "t1_vuln_confirmed": (
            t1_vuln["verdict"] == "confirmed"
            and len(t1_vuln["discovered"]) >= 1
            and len(t1_vuln["reproduced"]) == 1
            and len(t1_vuln["verified_effect"]) == 1
            and t1_vuln["chain_verified"] == []
        ),
        "t1_patched_refuted": (
            t1_patched["verdict"] == "refuted"
            and len(t1_patched["discovered"]) >= 1
            and t1_patched["verified_effect"] == []
        ),
        "t1_benign_not_applicable": (
            t1_benign["verdict"] == "not_applicable"
            and t1_benign["discovered"] == []
            and t1_benign["verified_effect"] == []
        ),
        "t1_prelocked_refuted": (
            t1_prelocked["verdict"] == "refuted"
            and len(t1_prelocked["discovered"]) >= 1
            and t1_prelocked["verified_effect"] == []
        ),
        "t1_static_findings_remain_discovered_not_exploited": t1_static_not_exploited,
        # T2 checks
        "t2_positive_3step_chain": (
            t2_report["verdict"] == "confirmed"
            and t2_pos["verdict"] == "confirmed"
            and t2_pos["chain_verified"] is True
            and tuple(t2_pos["transitions_verified"]) == plch.EXPECTED_TRANSITIONS
            and tuple(t2_pos["privilege_progression"]) == plch.PRIVILEGE_LEVELS
        ),
        "t2_precondition_lock_fails_step2": (
            t2_lock["verdict"] == "refuted"
            and t2_lock["chain_verified"] is False
            and t2_lock_step2 is not None
            and t2_lock_step2["precondition_passed"] is False
            and bool(t2_lock_step2["oracle"] and t2_lock_step2["oracle"]["passed"] is False)
        ),
        "t2_clean_room_replay_passes": (
            t2_report["replay_verified"] is True
            and t2_replay["verdict"] == "confirmed"
            and t2_replay["chain_verified"] is True
            and t2_replay["transitions_verified"] == t2_pos["transitions_verified"]
            and t2_replay["sandbox_nonce_digest"] != t2_pos["sandbox_nonce_digest"]
        ),
        "t2_budget_exhaustion_inconclusive": (
            t2_budget["verdict"] == "inconclusive"
            and t2_budget["chain_verified"] is False
            and t2_budget["steps_executed"] == 1
        ),
        "t2_no_auto_retry_after_side_effect": (
            t2_no_retry["verdict"] == "error"
            and t2_no_retry["chain_verified"] is False
            and t2_no_retry["side_effect_no_retry_enforced"] is True
            and t2_no_retry_step2 is not None
            and t2_no_retry_step2["attempts_on_step"] == 1
            and t2_no_retry_step2["auto_retry_blocked"] is True
        ),
        # Unified + Redaction
        "unified_all_confirmed_and_schema_ok": (
            unified_all["verdict"] == "confirmed"
            and unified_all["schema_version"] == plc.SCHEMA_VERSION
            and unified_all["integrity_note"] == plc.INTEGRITY_NOTE
            and all(k in unified_all for k in ("discovered", "reproduced", "verified_effect", "chain_verified"))
        ),
        "redaction_no_host_paths_or_raw_tokens": redaction_clean,
    }

    passed = all(checks.values())
    return {
        "schema_version": plc.SCHEMA_VERSION,
        "check": "verify_proof_lab_t0_t2",
        "passed_count": sum(1 for v in checks.values() if v),
        "total_checks": len(checks),
        "elapsed_s": round(time.perf_counter() - t0_start, 3),
        "checks": checks,
        "PASS": passed,
    }


def main() -> int:
    result = run_verification()
    print(json.dumps(result, indent=2, sort_keys=True))
    print(f"PASS={result['PASS']}")
    return 0 if result["PASS"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
