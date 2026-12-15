"""verify_expansion.py -- the 15-tool graph, three scenarios.

  T1  pe vs elf: the domain split must reject at PLAN time, not at execution
  T2  shared dependency: two goals that both need the unpacked file -> h_add
      double-counts, and h_max still bounds the optimum
  T3  document / mobile: pypdf_text on a real PDF, androguard_manifest planned
      for an APK (no APK fixture on this box, stated explicitly)

    python verify_expansion.py <packed.exe>
"""
import json
import sys
from pathlib import Path

import planner_runtime as P
import tools_re
from typed_graph import REG, PortSpec

ART = tools_re.ArtifactPath
PE = PortSpec(ART, "pe")
ELF = PortSpec(ART, "elf")
APK = PortSpec(ART, "apk")
JSON_PE_IMPORTS = PortSpec(tools_re.JsonDoc, "pe:imports")
JSON_ELF_SECTIONS = PortSpec(tools_re.JsonDoc, "elf:sections")
JSON_ELF_IMPORTS = PortSpec(tools_re.JsonDoc, "elf:imports")
JSON_APK_MANIFEST = PortSpec(tools_re.JsonDoc, "apk:manifest")


def _no_policy(_tool, _sym):
    return True


def minimal_pdf(text: str) -> bytes:
    """A real PDF pypdf can parse, built by hand so the test needs no fixture."""
    content = f"BT /F1 24 Tf 72 700 Td ({text}) Tj ET".encode()
    bodies = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for index, body in enumerate(bodies, start=1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(bodies) + 1}\n".encode() + b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += f"trailer\n<< /Size {len(bodies) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n".encode()
    return bytes(out)


def t1_pe_vs_elf() -> dict:
    elf_seed = {"e": P.Sym("e", ELF)}
    pe_seed = {"p": P.Sym("p", PE)}
    out = {
        "pefile_bindable_on_pe": bool(list(P.bindings(REG.nodes["pefile_imports"], pe_seed, _no_policy))),
        "pefile_bindable_on_elf": bool(list(P.bindings(REG.nodes["pefile_imports"], elf_seed, _no_policy))),
        "pyelftools_bindable_on_pe": bool(list(P.bindings(REG.nodes["pyelftools_sections"], pe_seed, _no_policy))),
        "plan_elf_sections": P.plan(JSON_ELF_SECTIONS, dict(elf_seed), _no_policy, heuristic="none", max_depth=2),
        "plan_elf_imports": P.plan(JSON_ELF_IMPORTS, dict(elf_seed), _no_policy, heuristic="none", max_depth=2),
        "plan_pe_imports_from_elf": P.plan(JSON_PE_IMPORTS, dict(elf_seed), _no_policy, heuristic="none", max_depth=2),
        "plan_pe_imports_from_pe": P.plan(JSON_PE_IMPORTS, dict(pe_seed), _no_policy, heuristic="none", max_depth=2),
    }
    out["pass"] = (
        out["pefile_bindable_on_pe"]
        and not out["pefile_bindable_on_elf"]
        and not out["pyelftools_bindable_on_pe"]
        and out["plan_elf_sections"] is not None
        and len(out["plan_elf_sections"][0]) == 1
        and out["plan_elf_sections"][0][0][0] in ("pyelftools_sections", "mmap_elf_sections", "lief_elf_sections", "rz_bin_sections")
        and [s[0] for s in out["plan_elf_imports"][0]] == ["rz_bin_imports"]
        # dependent output: from an ELF, rz_bin_imports produces elf:imports, so a
        # pe:imports goal must be UNREACHABLE -- not silently satisfied with a
        # mislabelled report.
        and out["plan_pe_imports_from_elf"] is None
    )
    for key in ("plan_elf_sections", "plan_elf_imports", "plan_pe_imports_from_elf", "plan_pe_imports_from_pe"):
        value = out[key]
        out[key] = [s[0] for s in value[0]] if value else None
    return out


def t2_shared_dependency(packed: Path) -> dict:
    """No extra seeds on purpose: both goals then depend on the same upx output."""
    goals = (JSON_PE_IMPORTS, PortSpec(tools_re.TextDoc, "artifact"))
    seed_state = {"seed:0": P.Sym("seed:0", PE)}
    # binwalk/apktool are also blocked here so the only route to either goal is
    # through upx_unpack -- that is what makes the shared dependency visible.
    blocked = P.static_readers() | {"binwalk_extract", "apktool_decode"}
    policy = lambda tool, sym: not (sym.key == "seed:0" and tool in blocked)  # noqa: E731
    h_add_start, h_max_start = P.rpg_heuristic(seed_state, goals, {}, policy)
    stats: dict = {}
    best = P.plan(goals, dict(seed_state), policy, solver="hypergraph", max_depth=4, stats=stats)
    optimum = best[1] if best else None
    return {
        "seed": str(packed),
        "goals": [str(g) for g in goals],
        "h_add_start": round(h_add_start, 2),
        "h_max_start": round(h_max_start, 2),
        "optimum": optimum,
        "plan": [s[0] for s in best[0]] if best else None,
        "double_counts": h_add_start > optimum if optimum else None,
        "h_max_admissible": h_max_start <= optimum + 1e-9 if optimum else None,
    }


def t3_document_and_mobile(tmp: Path) -> dict:
    pdf_path = tmp / "sample.pdf"
    pdf_path.write_bytes(minimal_pdf("hello re-workbench"))
    text = REG.nodes["pypdf_text"].fn(str(pdf_path))

    apk_bindable = bool(list(P.bindings(REG.nodes["androguard_manifest"], {"a": P.Sym("a", APK)}, _no_policy)))
    apk_plan = P.plan(JSON_APK_MANIFEST, {"a": P.Sym("a", APK)}, _no_policy, solver="hypergraph", max_depth=4)
    return {
        "pdf_bytes": pdf_path.stat().st_size,
        "pdf_text": text[:60],
        "pdf_ok": "re-workbench" in text,
        "apk_bindable": apk_bindable,
        "apk_plan": [s[0] for s in apk_plan[0]] if apk_plan else None,
        "apk_executed": False,  # no APK fixture on this machine
    }


def main() -> None:
    import tempfile

    packed = Path(sys.argv[1] if len(sys.argv) > 1 else "_packed.exe")
    tmp = Path(tempfile.gettempdir()) / "rg_expansion"
    tmp.mkdir(exist_ok=True)

    report = {"tools": len(tools_re.TOOL_COST), "T1": t1_pe_vs_elf(), "T2": t2_shared_dependency(packed),
              "T3": t3_document_and_mobile(tmp)}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    ok = report["T1"]["pass"] and report["T2"]["double_counts"] and report["T2"]["h_max_admissible"] \
        and report["T3"]["pdf_ok"] and report["T3"]["apk_plan"] == ["androguard_manifest"]
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
