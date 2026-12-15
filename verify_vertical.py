"""verify_vertical.py -- the vertical layer: 3-hop chains routed by domain tag.

The point of these consumers is not the rules, it is the routing: a goal of
FindingsDoc must resolve to a DIFFERENT chain for PE and for ELF, decided by the
lattice, with no branch in the planner.

  PE    sample.exe -> (imports producer) -> ImportsDoc@pe:imports -> detect_pe_injection_apis
  ELF   sample.elf -> (sections producer) -> SectionsDoc@elf:sections -> audit_elf_sections
  APK   sample.apk -> androguard_manifest -> ManifestDoc@apk:manifest -> audit_apk_manifest

PE runs for real. ELF/APK are plan-level: this box has no ELF binary and no APK,
and a fabricated fixture only proves the fixture is fake (see the audit-seed
lesson). Stated, not hidden.

    python verify_vertical.py <clean.exe>
"""
import json
import sys
from pathlib import Path

import consumers  # noqa: F401 -- ensures the nodes are registered
import planner_runtime as P
import tools_re
from models import ImportsDoc, ManifestDoc, SectionsDoc
from typed_graph import REG, PortSpec

ART = tools_re.ArtifactPath
FINDINGS = PortSpec(tools_re.FindingsDoc, "artifact")


def _no_policy(_tool, _sym):
    return True


def _chain(goal: PortSpec, seed: PortSpec) -> list[str] | None:
    result = P.plan(goal, {"s": P.Sym("s", seed)}, _no_policy, heuristic="hadd")
    return [step[0] for step in result[0]] if result else None


def main() -> None:
    sample = Path(sys.argv[1] if len(sys.argv) > 1 else "_orig.exe")

    # Ask for the PE imports document: a FindingsDoc goal is now won by die_scan
    # (0.1), which is correct but proves nothing about PE routing.
    pe_run = P.run("vertical-pe", sample, "pe", PortSpec(ImportsDoc, "pe:imports"))

    cross = {
        # the tags must refuse the wrong document outright
        "pe_consumer_on_elf_doc": bool(list(P.bindings(
            REG.nodes["detect_pe_injection_apis"],
            {"d": P.Sym("d", PortSpec(SectionsDoc, "elf:sections"))}, _no_policy))),
        "elf_consumer_on_pe_doc": bool(list(P.bindings(
            REG.nodes["audit_elf_sections"],
            {"d": P.Sym("d", PortSpec(ImportsDoc, "pe:imports"))}, _no_policy))),
        "apk_consumer_on_pe_doc": bool(list(P.bindings(
            REG.nodes["audit_apk_manifest"],
            {"d": P.Sym("d", PortSpec(ImportsDoc, "pe:imports"))}, _no_policy))),
    }

    report = {
        "tools": len(tools_re.TOOL_COST),
        "pe_executed": {
            "plan": pe_run["plan"],
            "plan_status": pe_run["plan_status"],
            "goal_hit": pe_run["goal_hit"],
            "steps": [s["tool"] for s in pe_run["steps"]],
        },
        # Ask for the SPECIFIC document, not the umbrella FindingsDoc. A generic
        # producer (die_scan) is cheaper than any domain chain and would win a
        # FindingsDoc goal -- correctly, but it proves nothing about routing.
        "elf_plan": _chain(PortSpec(SectionsDoc, "elf:sections"), PortSpec(ART, "elf")),
        "apk_plan": _chain(PortSpec(ManifestDoc, "apk:manifest"), PortSpec(ART, "apk")),
        # Property, not a tool list: a PDF may now reach FindingsDoc through any
        # generic analyser (die_scan), but NEVER through a PE/ELF-specific one.
        # Asserting "is None" broke the day a generic producer was registered.
        "pdf_findings_plan": _chain(FINDINGS, PortSpec(ART, "pdf")),
        "cross_domain_binds": cross,
        "three_hop": len(pe_run["plan"] or []) >= 2,
        "pe_imports_producer": sorted(set(pe_run["plan"] or []) & {"rz_bin_imports", "pefile_imports", "mmap_pe_imports", "lief_pe_imports"}),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    # PE/ELF-specific producers must never appear on a PDF path, whatever generic
    # analysers get registered later.
    domain_specific = {"rz_bin_imports", "rz_bin_sections", "pefile_imports",
                       "pyelftools_sections", "audit_elf_sections",
                       "detect_pe_injection_apis"}
    pdf_plan = report["pdf_findings_plan"] or []
    report["pdf_avoids_domain_specific"] = not (domain_specific & set(pdf_plan))
    ok = (
        bool(report["pe_imports_producer"])
        and report["pe_executed"]["goal_hit"]
        and report["elf_plan"] is not None
        and report["elf_plan"][-1] in ("pyelftools_sections", "rz_bin_sections", "mmap_elf_sections", "lief_elf_sections")
        and report["apk_plan"] is not None
        and report["apk_plan"][-1] == "androguard_manifest"
        and report["pdf_avoids_domain_specific"]
        and not any(cross.values())
    )
    print(f"\nPASS={ok}")


if __name__ == "__main__":
    main()
