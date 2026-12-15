"""verify_entrypoint.py -- drive the real CLI through subprocess, then MCP.

Checks that matter in production:
  * stdout is a single valid JSON document (no log pollution) -- MCP breaks
    otherwise;
  * exit codes distinguish clean / warn / block / inconclusive;
  * MCP answers initialize, tools/list and tools/call over stdio.

    python verify_entrypoint.py <clean.exe> <sample.apk> <sample.pdf>
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable


def cli(*args: str) -> tuple[int, str, str]:
    run = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), *args],
        capture_output=True, text=True, encoding="utf-8", cwd=HERE,
    )
    return run.returncode, run.stdout, run.stderr


def _json_stdout(stdout: str) -> dict:
    """Exactly one JSON document on stdout, nothing else."""
    return json.loads(stdout)


def case_exit_codes(clean: Path, apk: Path, pdf: Path) -> dict:
    code_clean, out_clean, _ = cli("scan", str(clean), "--ask", "file này có an toàn không")
    doc_clean = _json_stdout(out_clean)

    code_apk, out_apk, _ = cli("scan", str(apk), "--ask", "app này xin quyền gì, có nguy hiểm không")
    doc_apk = _json_stdout(out_apk)

    code_pdf, out_pdf, _ = cli("scan", str(pdf), "--ask", "tìm API tiêm tiến trình trong file này")
    doc_pdf = _json_stdout(out_pdf)

    # A budget too small for the plan must refuse BEFORE running and exit 3.
    code_budget, out_budget, _ = cli("scan", str(apk), "--ask", "app này có nguy hiểm không", "--budget", "0.001")
    doc_budget = _json_stdout(out_budget)

    return {
        "clean": {"exit": code_clean, "decision": doc_clean["verdict"]["decision"]},
        "apk": {"exit": code_apk, "decision": doc_apk["verdict"]["decision"],
                "steps": doc_apk["execution"]["steps"]},
        "pdf": {"exit": code_pdf, "decision": doc_pdf["verdict"]["decision"],
                "plan_status": doc_pdf["execution"]["plan_status"]},
        "budget": {"exit": code_budget, "decision": doc_budget["verdict"]["decision"],
                   "plan_status": doc_budget["execution"]["plan_status"],
                   "steps": doc_budget["execution"]["steps"]},
        "envelope_keys": sorted(doc_apk),
        "pass": (
            code_clean == 0 and doc_clean["verdict"]["decision"] == "allow"
            and code_apk == 2 and doc_apk["verdict"]["decision"] == "block"
            and code_pdf == 3 and doc_pdf["verdict"]["decision"] == "inconclusive"
            and code_budget == 3
            and doc_budget["execution"]["plan_status"] == "budget_refused"
            and doc_budget["execution"]["steps"] == []
            and sorted(doc_apk) == ["execution", "findings", "route", "verdict"]
        ),
    }


def case_mcp(apk: Path) -> dict:
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "scan", "arguments": {"path": str(apk), "ask": "app này có nguy hiểm không"}}},
    ]
    stdin = "\n".join(json.dumps(m) for m in messages) + "\n"
    run = subprocess.run(
        [PY, str(HERE / "entrypoint.py"), "--mcp"],
        input=stdin, capture_output=True, text=True, encoding="utf-8", cwd=HERE, timeout=600,
    )
    responses = []
    for line in run.stdout.splitlines():
        if not line.strip():
            continue
        responses.append(json.loads(line))  # every stdout line must be JSON

    by_id = {r.get("id"): r for r in responses}
    tool_payload = None
    if 3 in by_id:
        tool_payload = json.loads(by_id[3]["result"]["content"][0]["text"])
    return {
        "stdout_lines": len(responses),
        "notification_ignored": len(responses) == len([m for m in messages if "id" in m]),
        "server_name": by_id.get(1, {}).get("result", {}).get("serverInfo", {}).get("name"),
        "tools": [t["name"] for t in by_id.get(2, {}).get("result", {}).get("tools", [])],
        "verdict": (tool_payload or {}).get("verdict", {}).get("decision"),
        "pass": (
            len(responses) == 3
            and by_id.get(1, {}).get("result", {}).get("serverInfo", {}).get("name") == "re-workbench"
            and [t["name"] for t in by_id.get(2, {}).get("result", {}).get("tools", [])] == ["scan"]
            and (tool_payload or {}).get("verdict", {}).get("decision") == "block"
        ),
    }


def main() -> None:
    clean = Path(sys.argv[1] if len(sys.argv) > 1 else "_orig.exe")
    apk = Path(sys.argv[2] if len(sys.argv) > 2 else "_sample.apk")
    pdf = Path(sys.argv[3] if len(sys.argv) > 3 else "_sample.pdf")
    report = {"exit_codes": case_exit_codes(clean, apk, pdf), "mcp": case_mcp(apk)}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nPASS={report['exit_codes']['pass'] and report['mcp']['pass']}")


if __name__ == "__main__":
    main()
