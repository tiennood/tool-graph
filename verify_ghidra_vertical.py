"""verify_ghidra_vertical.py -- closing the Ghidra chain, and proving it stays opt-in.

The important assertion is the LAST one: a plain "is this safe?" question on an
ELF must still take the cheap pyelftools path. If the planner quietly prefers
the Ghidra branch, every ordinary question would need --approve.

    python verify_ghidra_vertical.py <sample.so>
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable


def cli(path: Path, ask: str, *extra: str) -> dict:
    run = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "scan", str(path), "--ask", ask, *extra],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE,
    )
    payload = json.loads(run.stdout)
    payload["exit"] = run.returncode
    return payload


def main() -> None:
    so = Path(sys.argv[1])
    import consumers  # noqa: F401
    from typed_graph import REG

    # consumer on a real FunctionsDoc. Calling the tool directly (not gating on
    # cache_probe) keeps the assertion meaningful on a cold cache.
    ghidra = REG.nodes["ghidra_functions"]
    doc = ghidra.fn(str(so))
    findings = REG.nodes["detect_ghidra_suspicious_functions"].fn(doc)

    light = cli(so, "file này có an toàn không")
    heavy_refused = cli(so, "phân tích hàm đáng ngờ trong file này")
    # Heavy analysis needs a budget that covers it: 15s for a small .so.
    heavy_approved = cli(so, "phân tích hàm đáng ngờ trong file này", "--approve", "--budget", "60")

    report = {
        "consumer": {
            "functions_seen": len(doc.functions) if doc else None,
            "rules": [f.rule for f in findings.findings] if findings else None,
        },
        "light_path": {
            "steps": light["execution"]["steps"],
            "decision": light["verdict"]["decision"],
            "exit": light["exit"],
        },
        "heavy_without_approve": {
            "plan_status": heavy_refused["execution"]["plan_status"],
            "decision": heavy_refused["verdict"]["decision"],
            "exit": heavy_refused["exit"],
        },
        "heavy_with_approve": {
            "steps": heavy_approved["execution"]["steps"],
            "decision": heavy_approved["verdict"]["decision"],
            "exit": heavy_approved["exit"],
        },
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))

    hidden = True
    for step in light["execution"]["steps"]:
        if step in ("ghidra_functions", "detect_ghidra_suspicious_functions"):
            hidden = False
    ok = (
        hidden
        and light["exit"] == 0
        and heavy_refused["execution"]["plan_status"] == "approval_required:ghidra_functions"
        and heavy_refused["exit"] == 3
        and "ghidra_functions" in heavy_approved["execution"]["steps"]
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
