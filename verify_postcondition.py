"""verify_postcondition.py -- fault injection for derived post_assert.

Three cases over the same packed PE:

  1. honest     real upx              -> post_assert accepts, chain completes
  2. broken     upx leaves garbage    -> post_assert must FAIL and trigger repair
  3. imposter   upx "succeeds" with a copy of the packed input -> accepted
                                        (a valid PE is a valid PE; no false positive)

Case 2 is the one that matters: before this change a half-written file from a
mutating tool flowed straight into rz_bin_info.

    python verify_postcondition.py <packed.exe>
"""
import json
import sys
from pathlib import Path

import planner_runtime as P
import tools_re
from typed_graph import REG, PortSpec

# InfoDoc, not JsonDoc: with gnu_strings registered, a StringsDoc is also a
# JsonDoc@family:executable, so the planner satisfied the goal with strings and
# never exercised upx at all. A goal must be specific enough to require the tool
# under test.
GOAL = PortSpec(tools_re.InfoDoc, "family:executable")


def _out_path(src: str) -> Path:
    path = Path(src)
    return path.with_name(f"{path.stem}_unpacked{path.suffix}")


def _inject(payload: bytes | None, copy_input: bool = False):
    node = REG.nodes["upx_unpack"]
    original = node.fn

    def fake(src: str) -> str:
        out = _out_path(src)
        if out.exists():
            out.unlink()
        out.write_bytes(Path(src).read_bytes() if copy_input else (payload or b""))
        if payload is None and not copy_input:
            raise RuntimeError("upx crashed after creating a partial file")
        return str(out)

    node.fn = fake
    return node, original


def case(label: str, packed: Path) -> dict:
    result = P.run(label, packed, "pe", GOAL, extra_seeds={})
    return {
        "case": label,
        "plan": [s["tool"] for s in result["steps"]],
        "errors": [s["error"] for s in result["steps"]],
        "guards": [{"tool": g["tool"], "verdict": g["verdict"], "how": g["how"]} for g in result["guards"]],
        "bans": result["bans"],
        "goal_hit": result["goal_hit"],
    }


def main() -> None:
    packed = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    if not packed.exists():
        raise SystemExit(f"missing fixture: {packed}")
    node = REG.nodes["upx_unpack"]
    original = node.fn
    rows = []

    # 1. honest tool
    rows.append({"expected": "chain completes", **case("honest", packed)})

    # 2. broken tool: partial/garbage file, no exception from the tool itself
    node.fn = None
    _inject(payload=b"this is not a PE, just debris\x00" * 4)
    rows.append({"expected": "post_assert fails, repair bans upx", **case("broken", packed)})

    # 3. imposter: tool succeeds and the file IS a valid PE -> must not be flagged
    _inject(payload=None, copy_input=True)
    rows.append({"expected": "accepted, no false positive", **case("imposter", packed)})

    REG.nodes["upx_unpack"].fn = original
    print(json.dumps(rows, indent=2, ensure_ascii=False))

    broken = rows[1]
    honest = rows[0]
    ok = (
        honest["goal_hit"]
        and any(b.startswith("upx_unpack: effect") for b in broken["bans"])
        and not broken["goal_hit"]
        and all(g["verdict"] == "accept" for g in rows[2]["guards"] if g.get("side") != "post")
    )
    print(f"\nPASS={ok}  (honest={honest['goal_hit']}, broken_banned={bool(broken['bans'])}, "
          f"imposter_plan={rows[2]['plan']})")


if __name__ == "__main__":
    main()
