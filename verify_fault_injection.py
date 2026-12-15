"""verify_fault_injection.py -- two fault classes, injected into whatever the
planner actually picks first.

Both cases start with a dry run, read `plan[0]`, and THEN replace that tool's
implementation. No hardcoded tool name, no cost fiddling: if the cost table
changes, the test follows the planner instead of silently testing a tool that
never runs (that already happened twice -- rz_diff and pefile_imports).

  contract  tool exits 0 but returns the wrong document shape   -> Pydantic
  effect    tool exits 0 but leaves a broken artifact on disk   -> post-condition

Both must ban the tool with the matching label, repair, and end ok_after_repair.

    python verify_fault_injection.py <clean.exe> <packed.exe>
"""
import json
import sys
import tempfile
from pathlib import Path
from typing import Annotated

import planner_runtime as P
import tools_re
from typed_graph import REG, Domain, PortSpec

CONTRACT_GOAL = PortSpec(tools_re.ImportsDoc, "pe:imports")
EFFECT_GOAL = PortSpec(tools_re.ArtifactPath, "zip")

ART = tools_re.ArtifactPath


@REG.tool
def alt_extract(f: Annotated[ART, Domain("artifact")]) -> Annotated[ART, Domain("zip")]:
    """Second producer of ArtifactPath@zip, registered only for this test.

    Measured fact: every artifact type in the real graph has exactly ONE
    producer, so any effect fault is unrecoverable -- only in-memory documents
    (ImportsDoc, TextDoc) have siblings. This local tool buys the effect case a
    fallback so the recovery path itself can be verified.
    """
    out = Path(tempfile.gettempdir()) / "rg_fault" / f"alt_{Path(f).stem}.zip"
    out.parent.mkdir(exist_ok=True)
    out.write_bytes(b"PK\x03\x04" + b"\x00" * 64)  # valid magic, post-check passes
    return str(out)


tools_re.TOOL_COST["alt_extract"] = 5.0  # loses to binwalk (1.3), wins after the ban
tools_re.TOOL_P90["alt_extract"] = 1.0


def _run_injected(label: str, sample: Path, goal: PortSpec, injector, domain: str = "pe") -> dict:
    """dry run -> patch whichever tool is first -> real run -> restore."""
    preview = P.run(f"{label}-dry", sample, domain, goal, dry_run=True)
    first = (preview.get("plan") or [None])[0]
    if first is None:
        return {"label": label, "error": "planner produced no plan", "plan": None}
    node = REG.nodes[first]
    original = node.fn
    node.fn = injector(first)
    try:
        result = P.run(label, sample, domain, goal, approve=True)
    finally:
        node.fn = original
    result["injected"] = first
    result["first_was_injected"] = first in [step["tool"] for step in result["steps"]]
    return result


def case_contract(sample: Path) -> dict:
    def injector(_name: str):
        return lambda _path: {"garbage": 1}  # valid call, wrong document

    result = _run_injected("contract", sample, CONTRACT_GOAL, injector)
    ban = result["bans"][0] if result.get("bans") else ""
    tools_run = [step["tool"] for step in result.get("steps", [])]
    return {
        "injected": result.get("injected"),
        "banned_label": ban.split(":", 1)[1].strip().split(":")[0] if ban else None,
        "repaired_to": [t for t in tools_run if t != result.get("injected")],
        "plan_status": result.get("plan_status"),
        "goal_hit": result.get("goal_hit"),
        "pass": result.get("first_was_injected")
        and ban.startswith(f"{result.get('injected')}: contract")
        and result.get("plan_status") == "ok_after_repair"
        and result.get("goal_hit"),
    }


def case_effect(apk: Path) -> dict:
    def injector(_name: str):
        def broken(src: str) -> str:
            out = Path(tempfile.gettempdir()) / "rg_fault" / f"fake_{Path(src).stem}.zip"
            out.parent.mkdir(exist_ok=True)
            out.write_bytes(b"definitely not a zip archive")  # no magic, non-zero
            return str(out)

        return broken

    result = _run_injected("effect", apk, EFFECT_GOAL, injector, domain="apk")
    ban = result["bans"][0] if result.get("bans") else ""
    tools_run = [step["tool"] for step in result.get("steps", [])]
    return {
        "injected": result.get("injected"),
        "ban": ban[:120],
        "banned_label": ban.split(":", 1)[1].strip().split(":")[0] if ban else None,
        "repaired_to": [t for t in tools_run if t != result.get("injected")],
        "plan_status": result.get("plan_status"),
        "goal_hit": result.get("goal_hit"),
        "pass": result.get("first_was_injected")
        and ban.startswith(f"{result.get('injected')}: effect")
        and result.get("plan_status") == "ok_after_repair"
        and result.get("goal_hit")
        and "alt_extract" in tools_run,
    }


def main() -> None:
    clean = Path(sys.argv[1] if len(sys.argv) > 1 else "_orig.exe")
    apk = Path(sys.argv[2] if len(sys.argv) > 2 else "_sample.apk")
    report = {"contract": case_contract(clean), "effect": case_effect(apk)}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    labels = {report["contract"]["banned_label"], report["effect"]["banned_label"]}
    ok = report["contract"]["pass"] and report["effect"]["pass"] and labels == {"contract", "effect"}
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
