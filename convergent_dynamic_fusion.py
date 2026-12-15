"""convergent_dynamic_fusion.py -- Multi-input convergent dynamic/blob fusion & verdict nodes.

Closes previously dead-end dynamic, formal-SMT, shellcode, firmware, and carving
branches into higher-order cross-branch kill-chain corroboration using exact
Boolean set-algebra (zero hand-tuned weights, zero magic scores, zero hardcoded
TOOL_P90 floats).

Registered `@REG.tool` nodes:
  1. `converge_dynamic_proof`:
       (emulation, deobf, iocs) -> FindingsDoc@converged:dynamic (authority="format")
  2. `converge_blob_shellcode`:
       (shellcode, firmware, carve) -> FindingsDoc@converged:blob (authority="format")
  3. `evaluate_converged_verdict`:
       (FindingsDoc@converged, ExecutionContext@artifact) -> VerdictDoc@converged:verdict
"""
from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated

import tools_re
from models import ExecutionContext, Finding, FindingsDoc
from typed_graph import REG, Domain, NonEmpty
from verdict import VerdictDoc, decide

__all__ = [
    "converge_blob_shellcode",
    "converge_dynamic_proof",
    "evaluate_converged_verdict",
]

# Ensure the disjoint `converged` lane exists under `artifact` even before core wiring.
tools_re.SEMANTIC_DOMAINS.setdefault("converged", "artifact")

# Never hardcode p90 floats: empirical ledger measurements populate TOOL_P90.
tools_re.TOOL_P90.setdefault("converge_dynamic_proof", None)
tools_re.TOOL_P90.setdefault("converge_blob_shellcode", None)
tools_re.TOOL_P90.setdefault("evaluate_converged_verdict", None)

_HIGH_MED = frozenset({"critical", "high", "medium"})


def _dedup_findings(docs: Sequence[FindingsDoc]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for doc in docs:
        for f in doc.findings:
            key = (f.rule, f.message)
            if key not in seen:
                seen.add(key)
                out.append(f)
    return out


def _rules_in(doc: FindingsDoc, *, severities: frozenset[str] | None = None) -> list[str]:
    if severities is None:
        return sorted({f.rule for f in doc.findings})
    return sorted({f.rule for f in doc.findings if f.severity.lower() in severities})


@REG.tool
def converge_dynamic_proof(
    emulation_doc: Annotated[FindingsDoc, Domain("enrich:findings:emulation")],
    deobf_doc: Annotated[FindingsDoc, Domain("enrich:findings:deobf")],
    iocs_doc: Annotated[FindingsDoc, Domain("enrich:findings:iocs")],
) -> Annotated[FindingsDoc, Domain("converged:dynamic")]:
    """Fuse Unicorn micro-emulation, Z3 SMT deobfuscation, and network/persistence IOCs."""
    merged = _dedup_findings((emulation_doc, deobf_doc, iocs_doc))
    emu_all = set(_rules_in(emulation_doc))
    deobf_all = set(_rules_in(deobf_doc))
    ioc_hm = _rules_in(iocs_doc, severities=_HIGH_MED)
    ioc_all = _rules_in(iocs_doc)

    emu_payload = sorted(
        r for r in emu_all
        if r in ("emulation.decoded_strings", "emulation.self_modifying_code")
    )
    deobf_payload = sorted(
        r for r in deobf_all
        if r in ("smt.deobf.encoded_string", "smt.deobf.opaque_predicate")
    )
    killchain: list[Finding] = []

    # 1. Both Unicorn emulation and Z3 SMT independently proved hidden/obfuscated payloads
    if emu_payload and deobf_payload:
        killchain.append(Finding(
            rule="killchain.dynamic.deobfuscated_payload",
            severity="high",
            message=(
                "Unicorn micro-emulation and Z3 SMT deobfuscation independently "
                "corroborated obfuscated runtime payload behavior"
            ),
            evidence={
                "corroborated_branches": ["emulation", "smt_deobf"],
                "trigger_rules": sorted(set(emu_payload) | set(deobf_payload)),
            },
        ))

    # 2. Dynamic execution or formal deobfuscation corroborated by high/medium C2/persistence IOCs
    dyn_or_smt = sorted(emu_all | (deobf_all & {"smt.deobf.encoded_string"}))
    if dyn_or_smt and ioc_hm:
        branches = []
        if emu_all:
            branches.append("emulation")
        if "smt.deobf.encoded_string" in deobf_all:
            branches.append("smt_deobf")
        branches.append("network_iocs")
        killchain.append(Finding(
            rule="killchain.dynamic.verified_c2_implant",
            severity="high",
            message=(
                "Dynamic/SMT runtime behavior corroborated by extracted "
                "network or persistence IOCs"
            ),
            evidence={
                "corroborated_branches": branches,
                "trigger_rules": sorted(set(dyn_or_smt) | set(ioc_hm)),
            },
        ))

    # 3. Self-modifying code paired with formal opaque predicates or raw syscall traps
    if "emulation.self_modifying_code" in emu_all and (
        "smt.deobf.opaque_predicate" in deobf_all or "emulation.syscall_trap" in emu_all
    ):
        triggers = ["emulation.self_modifying_code"]
        branches = ["emulation"]
        if "smt.deobf.opaque_predicate" in deobf_all:
            triggers.append("smt.deobf.opaque_predicate")
            branches.append("smt_deobf")
        if "emulation.syscall_trap" in emu_all:
            triggers.append("emulation.syscall_trap")
        killchain.append(Finding(
            rule="killchain.dynamic.evasive_self_modifying",
            severity="high",
            message="Self-modifying executable code combined with anti-analysis evasion",
            evidence={
                "corroborated_branches": branches,
                "trigger_rules": sorted(triggers),
            },
        ))

    # 4. Dynamic API resolution corroborated by any extracted IOC
    if "emulation.dynamic_api" in emu_all and ioc_all and not ioc_hm:
        killchain.append(Finding(
            rule="killchain.dynamic.api_resolution_with_ioc",
            severity="medium",
            message="Dynamic IAT/API resolution corroborated by extracted IOCs",
            evidence={
                "corroborated_branches": ["emulation", "network_iocs"],
                "trigger_rules": sorted({"emulation.dynamic_api"} | set(ioc_all)),
            },
        ))

    return FindingsDoc(findings=killchain + merged, authority="format")


@REG.tool
def converge_blob_shellcode(
    shellcode_doc: Annotated[FindingsDoc, Domain("enrich:findings:shellcode")],
    firmware_doc: Annotated[FindingsDoc, Domain("enrich:findings:firmware")],
    carve_doc: Annotated[FindingsDoc, Domain("enrich:findings:carve")],
) -> Annotated[FindingsDoc, Domain("converged:blob")]:
    """Fuse raw shellcode sifter, firmware ROM audit, and stream-carved payload findings."""
    merged = _dedup_findings((shellcode_doc, firmware_doc, carve_doc))
    sc_hm = _rules_in(shellcode_doc, severities=_HIGH_MED)
    sc_all = _rules_in(shellcode_doc)
    fw_all = _rules_in(firmware_doc)
    fw_hm = _rules_in(firmware_doc, severities=_HIGH_MED)
    carve_hm = _rules_in(carve_doc, severities=_HIGH_MED)
    carve_all = _rules_in(carve_doc)

    killchain: list[Finding] = []

    # 1. Shellcode primitives corroborated by carved embedded payload or firmware anomalies
    if sc_hm and (carve_all or fw_hm):
        branches = ["shellcode"]
        triggers = set(sc_hm)
        if carve_all:
            branches.append("stream_carver")
            triggers.update(carve_all)
        if fw_hm:
            branches.append("firmware")
            triggers.update(fw_hm)
        killchain.append(Finding(
            rule="killchain.dynamic.verified_shellcode",
            severity="high",
            message=(
                "Raw shellcode primitives corroborated by embedded carved payload "
                "or firmware anomaly"
            ),
            evidence={
                "corroborated_branches": branches,
                "trigger_rules": sorted(triggers),
            },
        ))

    # 2. High/medium carved polyglot payload corroborated by shellcode or firmware findings
    if carve_hm and (sc_all or fw_all) and not (sc_hm and (carve_all or fw_hm)):
        branches = ["stream_carver"]
        triggers = set(carve_hm)
        if sc_all:
            branches.append("shellcode")
            triggers.update(sc_all)
        if fw_all:
            branches.append("firmware")
            triggers.update(fw_all)
        killchain.append(Finding(
            rule="killchain.blob.polyglot_payload_dropper",
            severity="high",
            message="Carved embedded payload corroborated by shellcode/firmware signals",
            evidence={
                "corroborated_branches": branches,
                "trigger_rules": sorted(triggers),
            },
        ))

    # 3. Firmware image containing high/medium shellcode primitives
    if fw_all and sc_hm:
        killchain.append(Finding(
            rule="killchain.blob.firmware_backdoor_implant",
            severity="high",
            message="Firmware/ROM image contains corroborated raw shellcode primitives",
            evidence={
                "corroborated_branches": ["firmware", "shellcode"],
                "trigger_rules": sorted(set(fw_all) | set(sc_hm)),
            },
        ))

    return FindingsDoc(findings=killchain + merged, authority="format")


@REG.tool
def evaluate_converged_verdict(
    doc: Annotated[FindingsDoc, Domain("converged")],
    ctx: Annotated[ExecutionContext, Domain("artifact")],
) -> Annotated[VerdictDoc, NonEmpty(), Domain("converged:verdict")]:
    """Converged multi-branch FindingsDoc + ExecutionContext -> VerdictDoc."""
    if getattr(doc, "authority", "format") != "format":
        raise RuntimeError(
            f"converged verdict: findings from a {doc.authority} scanner are not sufficient evidence"
        )
    return decide(doc, ctx.plan_status, ctx.predicted_p90_s, ctx.budget_s)
