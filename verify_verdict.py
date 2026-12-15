"""verify_verdict.py -- policy engine + latency budget gate + rpg truncation check.

Three questions:
  1. does max_p90_budget refuse a 57s plan BEFORE spending the time?
  2. does an unfinished plan ever produce "allow"?  (it must not)
  3. does RPG_CANDIDATES=4 change the chosen multi-goal plan vs 32?

    python verify_verdict.py <clean.exe> <sample.apk>
"""
import json
import sys
from pathlib import Path

import consumers  # noqa: F401 -- registers the vertical nodes
import planner_runtime as P
import tools_re
from models import Finding, FindingsDoc
from typed_graph import PortSpec
from verdict import decide


def _findings(*rules: tuple[str, str]) -> FindingsDoc:
    return FindingsDoc(findings=[Finding(rule=rule, severity=sev) for rule, sev in rules])


def case_budget(apk: Path) -> dict:
    """The gate must refuse BEFORE spending the time. Approving is a precondition
    for the heavy tier.

    The budget is 1us -- below the smallest measurable step -- instead of a
    hand-picked 0.005s. That value only worked while a flat 0.01s constant was
    charged for a cache hit; the hit is now charged its measured probe latency
    (~0.1-1ms), so a warm plan legitimately costs less than 0.005s and refusing
    it would have been the bug.
    """
    goal = PortSpec(tools_re.ArtifactPath, "zip")
    refused = P.run("budget-refused", apk, "apk", goal, max_p90_budget=1e-6, approve=True)
    dry = P.run("budget-dry", apk, "apk", goal, dry_run=True)
    cold_cost_s = sum(tools_re.TOOL_P90.get(tool, 0.0) for tool in (dry["plan"] or []))
    verdict = decide(None, refused["plan_status"], refused["predicted_p90_s"], 1e-6)
    return {
        "plan": refused["plan"],
        "plan_status": refused["plan_status"],
        "predicted_p90_s": refused["predicted_p90_s"],
        "steps_executed": refused["steps"],
        "cold_cost_s": round(cold_cost_s, 3),
        "verdict": verdict.model_dump(),
        "pass": refused["plan_status"] == "budget_refused"
        and refused["steps"] == []
        # The plan must be expensive enough cold for the gate to matter at all.
        and cold_cost_s > 0.1
        and verdict.decision == "inconclusive"
        and "plan.budget_refused" in verdict.reasons,
    }


def case_empty_must_not_allow() -> dict:
    v_empty_fail = decide(FindingsDoc(findings=[]), "unsatisfiable")
    v_empty_ok = decide(FindingsDoc(findings=[]), "ok")
    return {
        "failed_run": v_empty_fail.model_dump(),
        "clean_run": v_empty_ok.model_dump(),
        "pass": v_empty_fail.decision == "inconclusive" and v_empty_ok.decision == "allow",
    }


def case_compound() -> dict:
    both = _findings(("apk.cleartext_traffic", "medium"), ("apk.exported.unprotected", "medium"))
    single = _findings(("apk.cleartext_traffic", "medium"))
    high = _findings(("apk.debuggable", "high"))
    return {
        "compound": decide(both, "ok").model_dump(),
        "single_medium": decide(single, "ok").model_dump(),
        "single_high": decide(high, "ok").model_dump(),
        "pass": decide(both, "ok").decision == "block"
        and decide(single, "ok").decision == "allow"
        and decide(high, "ok").decision == "block",
    }


def case_rpg_truncation(clean: Path) -> dict:
    """Five different documents at once -- a 5-step plan, so max_depth must allow it."""
    goals = (
        PortSpec(tools_re.InfoDoc, "family:executable"),
        PortSpec(tools_re.SectionsDoc, "pe:sections"),
        PortSpec(tools_re.ImportsDoc, "pe:imports"),
        PortSpec(tools_re.FindingsDoc, "artifact"),
        PortSpec(tools_re.HashDoc, "any"),
    )
    original = P.RPG_CANDIDATES
    results = {}
    try:
        for limit in (4, 32):
            P.RPG_CANDIDATES = limit
            run = P.run(
                f"multi5-{limit}", clean, "pe", goals, dry_run=True, max_depth=6
            )
            results[limit] = {"plan": run["plan"], "cost": run["cost"]}
    finally:
        P.RPG_CANDIDATES = original
    real = P.run("multi5-exec", clean, "pe", goals, max_depth=6)
    same_plan = results[4]["plan"] == results[32]["plan"]
    same_cost = results[4]["cost"] == results[32]["cost"]
    return {
        "limit4": results[4],
        "limit32": results[32],
        "same_plan": same_plan,
        "same_cost": same_cost,
        "executed": {"plan": real["plan"], "goal_hit": real["goal_hit"], "status": real["plan_status"]},
        "pass": same_plan and same_cost and real["goal_hit"],
    }


def main() -> None:
    clean = Path(sys.argv[1] if len(sys.argv) > 1 else "_orig.exe")
    apk = Path(sys.argv[2] if len(sys.argv) > 2 else "_sample.apk")
    report = {
        "budget": case_budget(apk),
        "empty_vs_failed": case_empty_must_not_allow(),
        "compound": case_compound(),
        "rpg_truncation": case_rpg_truncation(clean),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nPASS={all(section['pass'] for section in report.values())}")


if __name__ == "__main__":
    main()
