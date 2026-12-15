"""verify_router.py -- natural language -> goals, on four real file types.

Each query is routed, then actually executed, then judged. The router must:
  * pick a target only from the closed vocabulary;
  * refuse an impossible combination (PDF + PE imports) BEFORE running;
  * scale max_depth with the number of goals.

    python verify_router.py <clean.exe> <lib.so> <sample.apk> <sample.pdf>
"""
import json
import sys
from pathlib import Path

import consumers  # noqa: F401
import planner_runtime as P
import router
import tools_re
from verdict import decide


def _ask(query: str, path: Path) -> dict:
    request, trace = router.route(query, path)
    out = {"query": query, "file": path.name, "status": request.status,
           "goals": [str(g) for g in request.goals], "budget_s": request.budget_s,
           "max_depth": request.max_depth, "rationale": request.rationale, "trace": trace}
    if request.status != "ok":
        return out
    run = P.run("routed", path, trace["domain"], tuple(request.goals),
                max_depth=request.max_depth, max_p90_budget=request.budget_s)
    # The verdict layer needs the actual document, not the tool names.
    findings = next(
        (value for value in run.get("outputs", {}).values()
         if isinstance(value, tools_re.FindingsDoc)),
        None,
    )
    out["executed"] = {
        "plan": run["plan"], "plan_status": run["plan_status"],
        "goal_hit": run["goal_hit"], "predicted_p90_s": run["predicted_p90_s"],
    }
    out["verdict"] = decide(
        findings, run["plan_status"], run["predicted_p90_s"], request.budget_s
    ).model_dump()
    return out


def main() -> None:
    clean = Path(sys.argv[1] if len(sys.argv) > 1 else "_orig.exe")
    so = Path(sys.argv[2] if len(sys.argv) > 2 else "_lib.so")
    apk = Path(sys.argv[3] if len(sys.argv) > 3 else "_sample.apk")
    pdf = Path(sys.argv[4] if len(sys.argv) > 4 else "_sample.pdf")

    asks = [
        ("PE", "kiểm tra mã độc, có API tiêm tiến trình không", clean),
        ("PE", "file này có an toàn không", clean),
        ("PE", "cho tôi hash và thông tin kiến trúc", clean),
        ("ELF", "kiểm tra section có quyền ghi và thực thi không", so),
        ("ELF", "file này có an toàn không", so),
        ("ELF", "disassemble this binary", so),
        ("APK", "app này xin quyền gì, có nguy hiểm không", apk),
        ("PDF", "trích nội dung văn bản", pdf),
        ("PDF", "tìm API tiêm tiến trình trong file này", pdf),
        ("PDF", "có an toàn không", pdf),
    ]
    rows = [_ask(query, path) for label, query, path in asks]
    for row, (label, _q, _p) in zip(rows, asks, strict=False):
        row["family"] = label
    print(json.dumps(rows, indent=2, ensure_ascii=False))

    pdf_injection = next(r for r in rows if r["family"] == "PDF" and "tiêm" in r["query"])
    # "disassemble" used to be listed under `functions`, so this query planned
    # the approval-gated Ghidra tier and never reached the cheap decoder.
    disasm_row = next(r for r in rows if r["query"] == "disassemble this binary")

    # The arch guard regression: objdump cannot decode a non-x86 ELF on this
    # distro, and capstone must not inherit that limitation.
    import capstone_tools  # noqa: PLC0415
    from typed_graph import REG  # noqa: PLC0415

    machine = capstone_tools._elf_facts(so)[0] if so.is_file() else None
    capstone_ok = None
    if machine is not None and machine != 0x3E and "capstone_disasm" in REG.nodes:
        try:
            capstone_ok = len(REG.nodes["capstone_disasm"].fn(str(so)).instructions) > 0
        except RuntimeError:
            capstone_ok = False

    # WePlay has an unprotected exported provider: it must block, not allow.
    checks = {
        "all_routed": all(r["status"] in ("ok", "infeasible", "empty") for r in rows),
        "pdf_refused_before_running": pdf_injection["status"] in ("infeasible", "empty"),
        "some_run_reached_goal": any(r["executed"]["goal_hit"] for r in rows if r.get("executed")),
        "apk_blocked": any(r["verdict"]["decision"] == "block" for r in rows if r.get("verdict")),
        "disasm_intent_wins": disasm_row["goals"] == ["(DisasmDoc, elf:disasm)"],
        # One keyword in two intents is what mis-routed the query above.
        "keywords_exclusive": len(router._WORD_OWNER) == sum(
            len(words) for _target, words in router.INTENTS.values()),
        "capstone_reads_non_x86": capstone_ok,
    }
    print(json.dumps(checks, indent=2))
    print(f"\nPASS={all(checks.values())}")


if __name__ == "__main__":
    main()
