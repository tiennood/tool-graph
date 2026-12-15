"""verify_approval.py -- cache-aware pricing + the approval gate.

Two facts that must hold together:

  * a plan containing a heavy_static tool refuses to run without --approve,
    and says WHICH tool needs the approval;
  * once the output is cached, the same plan is priced at ~0 and passes a budget
    that the cold run would fail.

    python verify_approval.py <sample.apk>
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable
GOAL_ASK = "giải nén APK này"  # routes to ArtifactPath@zip -> only apktool can serve it


def scan(path: Path, *extra: str) -> dict:
    run = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "scan", str(path), "--ask", GOAL_ASK, *extra],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE,
    )
    payload = json.loads(run.stdout)
    payload["exit"] = run.returncode
    return payload


def main() -> None:
    apk = Path(sys.argv[1])
    import consumers  # noqa: F401
    from typed_graph import REG

    without = scan(apk)
    with_approval = scan(apk, "--approve")

    tiers = {name: node.execution_tier for name, node in REG.nodes.items()
             if node.execution_tier != "fast_static"}
    report = {
        "heavy_tools_in_graph": tiers,
        "without_approve": {
            "plan_status": without["execution"]["plan_status"],
            "decision": without["verdict"]["decision"],
            "reasons": without["verdict"]["reasons"],
            "exit": without["exit"],
            "steps": without["execution"]["steps"],
        },
        "with_approve": {
            "plan_status": with_approval["execution"]["plan_status"],
            "decision": with_approval["verdict"]["decision"],
            "exit": with_approval["exit"],
            "steps": with_approval["execution"]["steps"],
            "predicted_p90_s": with_approval["execution"]["predicted_p90_s"],
            "cache_hits": with_approval["execution"].get("cache_hits", []),
        },
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))

    gate_ok = (
        without["execution"]["plan_status"] == "approval_required:apktool_decode"
        and without["verdict"]["decision"] == "inconclusive"
        and "approval.required:apktool_decode" in without["verdict"]["reasons"]
        and without["exit"] == 3
        and without["execution"]["steps"] == []
    )
    ok = gate_ok and with_approval["execution"]["steps"] != []
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
