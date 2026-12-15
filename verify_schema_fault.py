"""verify_schema_fault.py -- end-to-end: bad schema -> contract violation -> repair.

Injects a tool that exits cleanly but returns the wrong document shape. The
planner must ban it on the spot and fall back to the sibling producer, with no
hand-written checks anywhere: the Pydantic contract is the only thing detecting
the fault.

Note on the pairing: the injected tool has to WIN the first plan, or the test
passes while testing nothing. The old version hardcoded that by lowering
pefile_imports to 0.5 -- a number calibrated against one price table. When
prices are derived from measured p90, rz_bin_imports dropped to 0.216 and the
injection never ran. Undercutting every rival is table-independent.

    python verify_schema_fault.py <clean.exe>
"""
import json
import sys
from pathlib import Path

import planner_runtime as P
import tools_re
from typed_graph import REG, PortSpec

GOAL = PortSpec(tools_re.ImportsDoc, "pe:imports")


def main() -> None:
    sample = Path(sys.argv[1] if len(sys.argv) > 1 else "_orig.exe")
    node = REG.nodes["pefile_imports"]
    original = node.fn

    def broken(_path: str) -> dict:
        return {"garbage": 1}  # exit 0, wrong shape, no exception raised

    node.fn = broken
    saved_cost = tools_re.TOOL_COST["pefile_imports"]
    rivals = [cost for name, cost in tools_re.TOOL_COST.items() if name != "pefile_imports"]
    tools_re.TOOL_COST["pefile_imports"] = min(rivals) / 2  # win the first plan
    try:
        result = P.run("schema-fault", sample, "pe", GOAL)
    finally:
        node.fn = original
        tools_re.TOOL_COST["pefile_imports"] = saved_cost

    tools_run = [step["tool"] for step in result["steps"]]
    report = {
        "goal": str(GOAL),
        "plan": result["plan"],
        "plan_status": result["plan_status"],
        "steps": result["steps"],
        "bans": result["bans"],
        "goal_hit": result["goal_hit"],
        "first_choice_was_injected": "pefile_imports" in tools_run,
        "banned_as_contract": any(
            b.startswith("pefile_imports: contract") for b in result["bans"]
        ),
        "fell_back_to_sibling": any(
            t in tools_run for t in ("mmap_pe_imports", "lief_pe_imports", "rz_bin_imports")
        ),
        "repaired": result["plan_status"] == "ok_after_repair",
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    ok = (
        report["first_choice_was_injected"]
        and report["banned_as_contract"]
        and report["fell_back_to_sibling"]
        and report["repaired"]
        and report["goal_hit"]
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
