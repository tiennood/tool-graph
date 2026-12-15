"""verify_multiseed.py -- two artifacts, same feature, different content.

The claim under test: "frozenset of features merges two same-class files, so
_bind can pick the wrong one." That claim is only half true here, and the test
separates the two halves:

  A. the state key does NOT merge them -- it is "slot=feature", not "feature",
     so a slot name keeps them apart even when the feature string is identical.
  B. _bind picks by dict insertion order, so WHICH file a port binds to is
     arbitrary when both fit -- that is the real defect.
  C. the seed API cannot express two same-type seeds at all: main() keys seeds
     by port text, so the second one overwrites the first.

    python verify_multiseed.py <sample.exe>
"""
import sys
from pathlib import Path
from typing import Annotated

import planner_runtime as P
import tools_re
from typed_graph import REG, Domain, NonEmpty, PortSpec

ART = tools_re.ArtifactPath
PE_PORT = PortSpec(ART, "pe")


@REG.tool
def wer_pair(
    left: Annotated[ART, Domain("pe")],
    right: Annotated[ART, Domain("pe")],
) -> Annotated[tools_re.TextDoc, NonEmpty()]:
    """Two same-type inputs: the minimal shape that forces _bind to choose."""
    return f"{Path(left).name}+{Path(right).name}"


tools_re.TOOL_COST["wer_pair"] = 0.1  # cheapest, so the plan must pick it


def _twins(sample: Path) -> tuple[Path, Path]:
    """Same size, same entropy bucket, different bytes."""
    out = Path(P.__file__).with_name("_twins")
    out.mkdir(exist_ok=True)
    blob = bytearray(sample.read_bytes())
    a = out / "twin_a.exe"
    b = out / "twin_b.exe"
    a.write_bytes(bytes(blob))
    for i in range(len(blob) - 64, len(blob)):
        blob[i] ^= 0xFF
    b.write_bytes(bytes(blob))
    return a, b


def main() -> None:
    sample = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    a, b = _twins(sample)
    P.STATE_MODE = "feature"

    feats = {p.name: P._value_key(str(p), "pe") for p in (a, b)}
    same_feature = len(set(feats.values())) == 1

    rt = P.Runtime({"seed:a": str(a), "seed:b": str(b)}, {"seed:a": PE_PORT, "seed:b": PE_PORT})
    state = rt.state_key()

    avail_ab = {"seed:a": P.Sym("seed:a", PE_PORT), "seed:b": P.Sym("seed:b", PE_PORT)}
    avail_ba = {"seed:b": P.Sym("seed:b", PE_PORT), "seed:a": P.Sym("seed:a", PE_PORT)}
    node = REG.nodes["wer_pair"]
    bind_ab = P._bind(node, avail_ab, lambda _tool, _sym: True)
    bind_ba = P._bind(node, avail_ba, lambda _tool, _sym: True)

    plan = P.plan(
        PortSpec(tools_re.TextDoc, "artifact"),
        avail_ab,
        lambda _tool, _sym: True,
    )

    collisions = {f"seed:{PE_PORT}": str(a)}
    collisions[f"seed:{PE_PORT}"] = str(b)  # exactly what main() does

    executed = P.run(
        "twins",
        a,
        "pe",
        PortSpec(tools_re.TextDoc, "artifact"),
        extra_seeds={"seed:1": PE_PORT},
        seed_values={"seed:1": str(b)},
    )

    report = {
        "same_size": a.stat().st_size == b.stat().st_size,
        "features": feats,
        "same_feature_string": same_feature,
        "state_elements": len(state),
        "state": sorted(state),
        "A_state_keeps_them_apart": len(state) == 2 and same_feature,
        "bind_order_ab": bind_ab,
        "bind_order_ba": bind_ba,
        "B_bind_follows_insertion_order": bind_ab == ("seed:a", "seed:b") and bind_ba == ("seed:b", "seed:a"),
        "plan": plan,
        "C_same_type_seed_slots_after_two_inserts": len(collisions),
        "D_two_seed_chain": {
            "plan": [s["tool"] for s in executed["steps"]],
            "errors": [s["error"] for s in executed["steps"]],
            "goal_hit": executed["goal_hit"],
        },
    }
    print(__import__("json").dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
