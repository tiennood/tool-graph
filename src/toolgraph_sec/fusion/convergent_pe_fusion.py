"""convergent_pe_fusion.py -- zero-weight multi-branch convergent PE threat synthesizer.

Converges 7 independent PE analysis branches across two stacked stages:
  Stage 1 (`converge_pe_threat`):
    findings:imports + enrich:findings:pe_authenticode +
    enrich:findings:pe_overlay + enrich:findings:entropy_profile
    -> FindingsDoc@converged:pe (authority="format")
  Stage 2 (`converge_pe_attribution`):
    converged:pe + enrich:findings:toolchain +
    enrich:findings:iocs + enrich:findings:yarax_builtin
    -> FindingsDoc@converged:pe_full (authority="format")

Uses exact Boolean/set-algebra MITRE ATT&CK kill-chain corroboration across >=2
independent branches (zero magic weights, zero floats, zero hardcoded TOOL_P90).
"""
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

_UNSIGNED_OR_BAD_CERT_RULES = frozenset({
    "pe.authenticode.unsigned",
    "pe.authenticode.self_signed",
    "pe.authenticode.corrupt_cert",
})
_BAD_CERT_RULES = frozenset({
    "pe.authenticode.self_signed",
    "pe.authenticode.corrupt_cert",
})
_PACKED_OR_CAVE_RULES = frozenset({
    "entropy.packed_image",
    "entropy.encrypted_payload_cave",
    "entropy.high_entropy_overlay",
})
_C2_OR_EXFIL_RULES = frozenset({
    "ioc.c2_url",
    "ioc.webhook_exfil",
    "ioc.tor_onion",
    "ioc.public_ipv4",
})
_OBFUSCATED_TOOLCHAIN_RULES = frozenset({
    "toolchain.obfuscator",
    "toolchain.packer",
    "toolchain.pyinstaller",
    "toolchain.nuitka",
    "toolchain.upx",
})


def _coerce_doc(doc: FindingsDoc | dict[str, Any]) -> FindingsDoc:
    if isinstance(doc, FindingsDoc):
        return doc
    return FindingsDoc.model_validate(doc)


def _rule_set(doc: FindingsDoc) -> set[str]:
    return {f.rule for f in doc.findings}


def _dedup_findings(items: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str]] = set()
    out: list[Finding] = []
    for f in items:
        key = (f.rule, f.message)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def corroborate_pe_stage1(
    *,
    imports_findings: FindingsDoc,
    authenticode_findings: FindingsDoc,
    overlay_findings: FindingsDoc,
    entropy_findings: FindingsDoc,
) -> FindingsDoc:
    """Stage-1 pure Boolean/set-algebra corroboration across 4 PE structural branches."""
    imp_rules = _rule_set(imports_findings)
    auth_rules = _rule_set(authenticode_findings)
    ovl_rules = _rule_set(overlay_findings)
    ent_rules = _rule_set(entropy_findings)

    has_injection = "pe.injection.triplet" in imp_rules
    has_dyn_load = "pe.dynamic_load" in imp_rules
    has_antidebug = "pe.antidebug" in imp_rules
    is_signed = "pe.authenticode.signed" in auth_rules and not bool(auth_rules & _BAD_CERT_RULES)
    is_unsigned_or_bad = bool(auth_rules & _UNSIGNED_OR_BAD_CERT_RULES)
    is_bad_cert = bool(auth_rules & _BAD_CERT_RULES)
    has_delay_susp = "pe.delay_import.suspicious" in auth_rules
    has_ordinal_exp = "pe.export.ordinal_only" in auth_rules
    has_unattrib_overlay = "pe.overlay.high_entropy_unattributed" in ovl_rules
    has_embedded_overlay_pe = "pe.overlay.embedded_pe" in ovl_rules
    has_packed_or_cave = bool(ent_rules & _PACKED_OR_CAVE_RULES)

    converged: list[Finding] = []
    mitre: set[str] = set()

    # 1. Unsigned/bad-cert + injection/dynamic-load + unattributed overlay or encrypted cave
    if is_unsigned_or_bad and (has_injection or has_dyn_load) and (has_unattrib_overlay or has_packed_or_cave):
        mitre.update(("T1055", "T1027"))
        converged.append(
            Finding(
                rule="killchain.pe.packed_injector",
                severity="high",
                message="Corroborated unsigned/packed PE with injection or dynamic-load APIs and high-entropy payload",
                evidence={
                    "corroborated_branches": ["imports", "pe_authenticode", "pe_overlay", "entropy_profile"],
                    "trigger_rules": sorted(
                        (imp_rules & {"pe.injection.triplet", "pe.dynamic_load"})
                        | (auth_rules & _UNSIGNED_OR_BAD_CERT_RULES)
                        | (ovl_rules & {"pe.overlay.high_entropy_unattributed"})
                        | (ent_rules & _PACKED_OR_CAVE_RULES)
                    ),
                    "mitre": ["T1055", "T1027"],
                },
            )
        )

    # 2. Evasive loader: unsigned + dynamic load + evasion/delay-load/ordinal-export + packed/overlay
    if (
        is_unsigned_or_bad
        and has_dyn_load
        and (has_antidebug or has_delay_susp or has_ordinal_exp)
        and (has_packed_or_cave or has_unattrib_overlay)
    ):
        mitre.update(("T1027", "T1622", "T1106"))
        converged.append(
            Finding(
                rule="killchain.pe.evasive_loader",
                severity="high",
                message="Corroborated evasive unsigned PE loader combining dynamic API resolution, evasion, and packed payload",
                evidence={
                    "corroborated_branches": ["imports", "pe_authenticode", "pe_overlay", "entropy_profile"],
                    "trigger_rules": sorted(
                        (imp_rules & {"pe.dynamic_load", "pe.antidebug"})
                        | (auth_rules & (_UNSIGNED_OR_BAD_CERT_RULES | {"pe.delay_import.suspicious", "pe.export.ordinal_only"}))
                        | (ovl_rules & {"pe.overlay.high_entropy_unattributed"})
                        | (ent_rules & _PACKED_OR_CAVE_RULES)
                    ),
                    "mitre": ["T1027", "T1622", "T1106"],
                },
            )
        )

    # 3. Tampered or self-signed Authenticode paired with injection/overlay staging
    if is_bad_cert and (has_injection or has_dyn_load or has_embedded_overlay_pe or has_unattrib_overlay):
        mitre.add("T1553.002")
        converged.append(
            Finding(
                rule="killchain.pe.tampered_signature_dropper",
                severity="high",
                message="Corroborated self-signed or corrupt Authenticode certificate paired with injection or overlay staging",
                evidence={
                    "corroborated_branches": ["imports", "pe_authenticode", "pe_overlay"],
                    "trigger_rules": sorted(
                        (auth_rules & _BAD_CERT_RULES)
                        | (imp_rules & {"pe.injection.triplet", "pe.dynamic_load"})
                        | (ovl_rules & {"pe.overlay.embedded_pe", "pe.overlay.high_entropy_unattributed"})
                    ),
                    "mitre": ["T1553.002"],
                },
            )
        )

    # 4. Embedded second-stage PE in overlay + unsigned + loader APIs
    if is_unsigned_or_bad and has_embedded_overlay_pe and (has_dyn_load or has_delay_susp):
        mitre.add("T1027.009")
        converged.append(
            Finding(
                rule="killchain.pe.embedded_stage_dropper",
                severity="high",
                message="Corroborated unsigned PE dropper carrying embedded second-stage PE in appended overlay",
                evidence={
                    "corroborated_branches": ["imports", "pe_authenticode", "pe_overlay"],
                    "trigger_rules": sorted(
                        (auth_rules & _UNSIGNED_OR_BAD_CERT_RULES)
                        | (imp_rules & {"pe.dynamic_load"})
                        | (auth_rules & {"pe.delay_import.suspicious"})
                        | {"pe.overlay.embedded_pe"}
                    ),
                    "mitre": ["T1027.009"],
                },
            )
        )

    all_out: list[Finding] = list(imports_findings.findings) + converged
    all_out.append(
        Finding(
            rule="killchain.pe.stage1_summary",
            severity="info",
            message=f"Converged 4 PE structural branches: {len(converged)} corroborated kill-chain rule(s)",
            evidence={
                "corroborated_branches": ["imports", "pe_authenticode", "pe_overlay", "entropy_profile"],
                "trigger_rules": [f.rule for f in converged],
                "mitre": sorted(mitre),
                "signed": is_signed,
                "unsigned_or_bad_cert": is_unsigned_or_bad,
                "packed_or_cave": has_packed_or_cave,
            },
        )
    )
    return FindingsDoc(findings=_dedup_findings(all_out), authority="format")


@REG.tool
def converge_pe_threat(
    imports_findings: Annotated[FindingsDoc, Domain("findings:imports")],
    authenticode_findings: Annotated[FindingsDoc, Domain("enrich:findings:pe_authenticode")],
    overlay_findings: Annotated[FindingsDoc, Domain("enrich:findings:pe_overlay")],
    entropy_findings: Annotated[FindingsDoc, Domain("enrich:findings:entropy_profile")],
) -> Annotated[FindingsDoc, Domain("converged:pe")]:
    """Stage-1 4-branch convergent PE threat synthesizer (imports + authenticode + overlay + entropy)."""
    return corroborate_pe_stage1(
        imports_findings=_coerce_doc(imports_findings),
        authenticode_findings=_coerce_doc(authenticode_findings),
        overlay_findings=_coerce_doc(overlay_findings),
        entropy_findings=_coerce_doc(entropy_findings),
    )


@REG.tool
def converge_pe_attribution(
    pe_core: Annotated[FindingsDoc, Domain("converged:pe")],
    toolchain_findings: Annotated[FindingsDoc, Domain("enrich:findings:toolchain")],
    network_iocs: Annotated[FindingsDoc, Domain("enrich:findings:iocs")],
    yarax_hits: Annotated[FindingsDoc, Domain("enrich:findings:yarax_builtin")],
) -> Annotated[FindingsDoc, Domain("converged:pe_full")]:
    """Stage-2 stacked 7-branch PE threat + toolchain + IOC + YARA-X convergent corroborator."""
    core_doc = _coerce_doc(pe_core)
    tc_doc = _coerce_doc(toolchain_findings)
    ioc_doc = _coerce_doc(network_iocs)
    yara_doc = _coerce_doc(yarax_hits)

    core_rules = _rule_set(core_doc)
    tc_rules = _rule_set(tc_doc)
    ioc_rules = _rule_set(ioc_doc)
    yara_high = sorted({f.rule for f in yara_doc.findings if f.severity == "high"})

    # Read Stage-1 summary provenance flags (signed vs unsigned/bad-cert, packed/cave).
    is_unsigned_or_bad = False
    has_packed_or_cave = False
    for f in core_doc.findings:
        if f.rule == "killchain.pe.stage1_summary":
            is_unsigned_or_bad = bool(f.evidence.get("unsigned_or_bad_cert", False))
            has_packed_or_cave = bool(f.evidence.get("packed_or_cave", False))
            break

    has_injection = "pe.injection.triplet" in core_rules
    has_dyn_load = "pe.dynamic_load" in core_rules
    has_stage1_kc = any(
        f.rule.startswith("killchain.pe.") and f.severity == "high" for f in core_doc.findings
    )
    has_c2 = bool(ioc_rules & _C2_OR_EXFIL_RULES)
    has_persist = "ioc.registry_persistence" in ioc_rules
    has_packer_tc = bool(tc_rules & _OBFUSCATED_TOOLCHAIN_RULES) or any(
        f.severity in ("medium", "high") for f in tc_doc.findings
    )

    extra: list[Finding] = []

    # 5. C2 implant corroboration (unsigned/packed/stage1-killchain + injection/dynload + C2 IOC)
    if has_c2 and (has_injection or has_stage1_kc or (has_dyn_load and (is_unsigned_or_bad or has_packed_or_cave))):
        extra.append(
            Finding(
                rule="killchain.pe.c2_implant",
                severity="high",
                message="Corroborated PE combining C2/exfiltration IOCs with injection or unsigned/packed loader branches",
                evidence={
                    "corroborated_branches": ["converged:pe", "iocs"],
                    "trigger_rules": sorted((ioc_rules & _C2_OR_EXFIL_RULES) | (core_rules & {"pe.injection.triplet", "pe.dynamic_load"})),
                    "mitre": ["T1071", "T1055"],
                },
            )
        )

    # 6. Persistent beacon corroboration (requires unsigned/bad-cert or injection to avoid signed-installer FP)
    if has_persist and (is_unsigned_or_bad or has_injection or has_stage1_kc) and (has_c2 or has_injection or has_packed_or_cave):
        extra.append(
            Finding(
                rule="killchain.pe.persistent_beacon",
                severity="high",
                message="Corroborated unsigned/malicious PE combining registry persistence with C2, injection, or packed payload",
                evidence={
                    "corroborated_branches": ["converged:pe", "iocs"],
                    "trigger_rules": sorted({"ioc.registry_persistence"} | (ioc_rules & _C2_OR_EXFIL_RULES)),
                    "mitre": ["T1547.001", "T1071"],
                },
            )
        )

    # 7. High-severity YARA-X signature corroborated by PE structural/IOC/toolchain branches
    if yara_high and (is_unsigned_or_bad or has_injection or has_stage1_kc or has_packed_or_cave or has_c2 or has_packer_tc):
        extra.append(
            Finding(
                rule="killchain.pe.yara_corroborated_threat",
                severity="high",
                message=f"High-severity YARA-X rules corroborated by converged PE branches: {', '.join(yara_high[:4])}",
                evidence={
                    "corroborated_branches": ["converged:pe", "yarax_builtin", "toolchain"],
                    "trigger_rules": yara_high[:8],
                    "mitre": ["T1027"],
                },
            )
        )

    # 8. Packed/obfuscated toolchain + unsigned/injection/C2 corroboration
    if has_packer_tc and is_unsigned_or_bad and (has_injection or has_c2 or has_packed_or_cave):
        extra.append(
            Finding(
                rule="killchain.pe.obfuscated_toolchain_implant",
                severity="high",
                message="Corroborated unsigned PE built with packed/obfuscated toolchain and injection or C2 indicators",
                evidence={
                    "corroborated_branches": ["converged:pe", "toolchain", "iocs"],
                    "trigger_rules": sorted(tc_rules | (ioc_rules & _C2_OR_EXFIL_RULES)),
                    "mitre": ["T1027.002"],
                },
            )
        )

    merged = list(core_doc.findings) + extra
    return FindingsDoc(findings=_dedup_findings(merged), authority="format")


tools_re.TOOL_P90["converge_pe_threat"] = None
tools_re.TOOL_P90["converge_pe_attribution"] = None
