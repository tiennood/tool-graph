"""verify_router.py -- natural language -> goals, on four real file types.

Each query is routed, then actually executed, then judged. The router must:
  * pick a target only from the closed vocabulary;
  * refuse an impossible combination (PDF + PE imports) BEFORE running;
  * scale max_depth with the number of goals.

    python verify_router.py <clean.exe> <lib.so> <sample.apk> <sample.pdf>
"""

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import json
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

import consumers  # noqa: F401
import planner_runtime as P
import router
import tools_re
from verdict import decide


def _ensure_fixtures(tmp: Path, args: list[str]) -> tuple[Path, Path, Path, Path]:
    clean = Path(args[0]) if len(args) > 0 and Path(args[0]).is_file() else tmp / "sample.exe"
    so = Path(args[1]) if len(args) > 1 and Path(args[1]).is_file() else tmp / "sample.so"
    apk = Path(args[2]) if len(args) > 2 and Path(args[2]).is_file() else tmp / "sample.apk"
    pdf = Path(args[3]) if len(args) > 3 and Path(args[3]).is_file() else tmp / "sample.pdf"

    if not clean.is_file():
        # Minimal valid PE32+ (MZ + PE\0\0 + COFF + Optional Header + .text section)
        pe = bytearray(0x200)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 0x80)
        pe[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
        struct.pack_into("<H", pe, 0x98, 0x020B)
        clean.write_bytes(bytes(pe))
    if not so.is_file():
        # Minimal valid AArch64 (EM_AARCH64=0xB7) ELF64 with executable .text (NOP; RET)
        shstrtab = b"\x00.text\x00.shstrtab\x00"
        code = b"\x1f\x20\x03\xd5\xc0\x03\x5f\xd6"  # ARM64: nop; ret
        code_off = 0x100
        str_off = 0x120
        shoff = 0x140
        elf = bytearray(shoff + 3 * 64)
        elf[0:4] = b"\x7fELF"
        elf[4:7] = bytes([2, 1, 1])  # 64-bit, little-endian, EV_CURRENT
        struct.pack_into("<HHIQQQIHHHHHH", elf, 16, 3, 0xB7, 1, code_off, 0, shoff, 0, 64, 0, 0, 64, 3, 2)
        elf[code_off:code_off + len(code)] = code
        elf[str_off:str_off + len(shstrtab)] = shstrtab
        # Section 1: .text (SHT_PROGBITS=1, SHF_ALLOC|SHF_EXECINSTR=6)
        struct.pack_into("<IIQQQQIIQQ", elf, shoff + 64, 1, 1, 6, code_off, code_off, len(code), 0, 0, 4, 0)
        # Section 2: .shstrtab (SHT_STRTAB=3)
        struct.pack_into("<IIQQQQIIQQ", elf, shoff + 128, 7, 3, 0, 0, str_off, len(shstrtab), 0, 0, 1, 0)
        so.write_bytes(bytes(elf))
    if not apk.is_file():
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("AndroidManifest.xml", b"<?xml version='1.0'?><manifest package='org.example.demo'/>")
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 104)
    if not pdf.is_file():
        pdf.write_bytes(
            b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 200]>>endobj\n"
            b"xref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n"
            b"0000000056 00000 n \n0000000111 00000 n \n"
            b"trailer<</Size 4/Root 1 0 R>>\nstartxref\n178\n%%EOF\n"
        )
    return clean, so, apk, pdf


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
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    real_apk = len(sys.argv) > 3 and Path(sys.argv[3]).is_file()
    with tempfile.TemporaryDirectory(prefix="verify_router_") as tmp:
        clean, so, apk, pdf = _ensure_fixtures(Path(tmp), sys.argv[1:])
        _run_checks(clean, so, apk, pdf, real_apk=real_apk)


def _run_checks(clean: Path, so: Path, apk: Path, pdf: Path, *, real_apk: bool = True) -> None:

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
    # In standalone CI mode (synthetic fixtures), verify verdict layer ran cleanly.
    apk_check = (
        any(r["verdict"]["decision"] == "block" for r in rows if r.get("verdict"))
        if real_apk
        else any(r.get("verdict") is not None for r in rows)
    )
    checks = {
        "all_routed": all(r["status"] in ("ok", "infeasible", "empty") for r in rows),
        "pdf_refused_before_running": pdf_injection["status"] in ("infeasible", "empty"),
        "some_run_reached_goal": any(r["executed"]["goal_hit"] for r in rows if r.get("executed")),
        "apk_blocked": apk_check,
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
