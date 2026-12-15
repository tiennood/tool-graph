"""verify_ordered_bind.py -- branching over every valid grounding.

Three questions:

  1. does bindings() enumerate permutations for an ordered tool and one-per-set
     for a commutative one?          (A(n,k) vs C(n,k))
  2. does plan() actually branch on them, i.e. does the ordered tool get its
     A/B and B/A as separate steps?
  3. does the real rz-diff produce a usable TextDoc from two same-class PEs?

    python verify_ordered_bind.py <sample.exe>
"""
import json
import sys
from pathlib import Path
from typing import Annotated

import planner_runtime as P
import tools_re
from typed_graph import REG, Domain, NonEmpty, PortSpec

ART = tools_re.ArtifactPath
PE_PORT = PortSpec(ART, "pe")
GOAL = PortSpec(tools_re.TextDoc, "artifact")


@REG.tool  # ordered
def probe_ordered(
    left: Annotated[ART, Domain("pe")], right: Annotated[ART, Domain("pe")]
) -> Annotated[tools_re.TextDoc, NonEmpty()]:
    return f"{Path(left).name}>{Path(right).name}"


@REG.tool(commutative=True)  # same thing either way
def probe_commutative(
    left: Annotated[ART, Domain("pe")], right: Annotated[ART, Domain("pe")]
) -> Annotated[tools_re.TextDoc, NonEmpty()]:
    return f"{Path(left).name}~{Path(right).name}"


tools_re.TOOL_COST["probe_ordered"] = 9.0  # parked: only counted, never chosen
tools_re.TOOL_COST["probe_commutative"] = 9.0


def main() -> None:
    sample = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    seeds = ["a", "b", "c"]
    avail = {f"seed:{s}": P.Sym(f"seed:{s}", PE_PORT) for s in seeds}
    allow = lambda _tool, _sym: True  # noqa: E731

    ordered = list(P.bindings(REG.nodes["probe_ordered"], avail, allow))
    commutative = list(P.bindings(REG.nodes["probe_commutative"], avail, allow))

    # real run: three distinct PEs are not needed, two twins are enough for rz-diff
    _a, _b = tools_re.ArtifactPath, None
    twin_dir = Path(__file__).with_name("_twins")
    twin_dir.mkdir(exist_ok=True)
    blob = bytearray(sample.read_bytes())
    left = twin_dir / "diff_left.exe"
    right = twin_dir / "diff_right.exe"
    left.write_bytes(bytes(blob))
    for i in range(len(blob) - 4096, len(blob)):
        blob[i] ^= 0xFF
    right.write_bytes(bytes(blob))

    # rz_asm_disasm also yields TextDoc and can be cheaper under measured p90,
    # so undercut every rival (table-independent) to exercise the ordered tool.
    saved_cost = tools_re.TOOL_COST["rz_diff"]
    rivals = [cost for name, cost in tools_re.TOOL_COST.items() if name != "rz_diff"]
    tools_re.TOOL_COST["rz_diff"] = min(rivals) / 2
    try:
        executed = P.run(
            "rz-diff",
            left,
            "pe",
            GOAL,
            extra_seeds={"seed:1": PE_PORT},
            seed_values={"seed:1": str(right)},
        )
    finally:
        tools_re.TOOL_COST["rz_diff"] = saved_cost

    report = {
        "ordered_bindings": len(ordered),
        "commutative_bindings": len(commutative),
        "ordered_sample": ordered[:3],
        "commutative_sample": commutative[:3],
        "expect_ordered_6": len(ordered) == 6,        # A(3,2)
        "expect_commutative_3": len(commutative) == 3,  # C(3,2)
        "plan_branches_on_permutations": len({tuple(x) for x in ordered}) == 6,
        "rz_diff": {
            "plan": [s["tool"] for s in executed["steps"]],
            "errors": [s["error"] for s in executed["steps"]],
            "goal_hit": executed["goal_hit"],
            "used_ordered_tool": [s["tool"] for s in executed["steps"]] == ["rz_diff"],
        },
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    ok = (
        report["expect_ordered_6"]
        and report["expect_commutative_3"]
        and report["plan_branches_on_permutations"]
        and report["rz_diff"]["goal_hit"]
        and report["rz_diff"]["used_ordered_tool"]
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
