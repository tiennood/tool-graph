"""convergent_unix_fusion.py -- Multi-branch convergent ELF & Mach-O threat fusion nodes.

Converges independent parallel static/structural/hardening/codesign/toolchain/entropy/IOC
branches into higher-order MITRE ATT&CK kill-chain findings using pure Boolean set algebra
(ZERO hand-tuned weights, ZERO EMA, ZERO hardcoded p90 floats).

Registered convergent `@REG.tool` nodes (both `authority="format"`, emitting
`FindingsDoc@converged:*` per #289 so `evaluate_verdict` sees 0 new subtypes and
`verify_truncation.py` stays 0/0):
  1. `converge_elf_threat`:
     `findings:sections` + `enrich:findings:elf_hardening` + `enrich:findings:toolchain`
     + `enrich:findings:entropy_profile` -> `converged:elf`
  2. `converge_macho_threat`:
     `findings:macho` + `enrich:findings:macho_codesign` + `enrich:findings:toolchain`
     + `enrich:findings:entropy_profile` -> `converged:macho`
"""
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

tools_re.SEMANTIC_DOMAINS.setdefault("converged", "artifact")

_EXEC_SUBVERSION_RULES = frozenset({
    "elf.section.wx",
    "elf.hardening.exec_stack",
    "elf.hardening.rwx_segment",
    "macho.section.wx",
    "macho.hardening.exec_stack",
    "macho.entitlements.dangerous",
})
_EVASION_RULES = frozenset({
    "toolchain.obfuscator.garble",
    "toolchain.bundler.script_freezer",
    "macho.section.packer",
    "entropy.cave.encrypted",
    "entropy.overlay.high",
    "entropy.profile.encrypted_cave",
    "entropy.profile.high_tail_overlay",
})
_NETWORK_IOC_RULES = frozenset({
    "iocs.network.url",
    "iocs.network.ipv4",
    "iocs.network.onion",
    "iocs.network.webhook",
    "ioc.network.url",
    "ioc.network.ipv4",
    "ioc.network.onion",
    "ioc.network.webhook",
    "strings.ioc.url",
    "strings.ioc.ipv4",
})
_HIJACK_RULES = frozenset({
    "elf.dynamic.rpath_hijack",
    "elf.dynamic.rpath_present",
    "macho.dylib.rpath_hijack",
    "macho.dylib.weak_load",
    "macho.dylib.suspicious_path",
})
_WEAK_HARDENING_RULES = frozenset({
    "elf.hardening.exec_stack",
    "elf.hardening.no_pie",
    "elf.hardening.no_relro",
    "elf.hardening.no_canary",
    "macho.hardening.exec_stack",
    "macho.hardening.no_pie",
    "macho.codesign.unsigned",
    "macho.codesign.adhoc",
})
_FILELESS_API_NAMES = frozenset({
    "memfd_create",
    "execveat",
    "ptrace",
    "process_vm_writev",
})
_FILELESS_ENTITLEMENTS = frozenset({
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.get-task-allow",
})


def _coerce_doc(doc: FindingsDoc | dict[str, Any]) -> FindingsDoc:
    if isinstance(doc, FindingsDoc):
        return doc
    return FindingsDoc.model_validate(doc)


def _has_prefix_match(rules: set[str], exact: frozenset[str], prefixes: tuple[str, ...] = ()) -> set[str]:
    matched = rules & exact
    if prefixes:
        matched |= {r for r in rules if r.startswith(prefixes)}
    return matched


def _fuse_unix_branches(
    family: str,
    branch_docs: dict[str, FindingsDoc | dict[str, Any]],
) -> FindingsDoc:
    """Deterministic set-algebra fusion across Unix executable analysis branches."""
    merged: list[Finding] = []
    seen_keys: set[tuple[str, str, str]] = set()
    rules_by_branch: dict[str, set[str]] = {}
    all_rules: set[str] = set()
    has_fileless_api = False
    has_fileless_ent = False

    for bname, raw_doc in branch_docs.items():
        doc = _coerce_doc(raw_doc)
        b_rules: set[str] = set()
        for f in doc.findings:
            b_rules.add(f.rule)
            all_rules.add(f.rule)
            key = (f.rule, f.severity, f.message)
            if key not in seen_keys:
                seen_keys.add(key)
                merged.append(f)
            ev = f.evidence if isinstance(f.evidence, dict) else {}
            if f.rule == "elf.dynamic.suspicious_imports":
                hr = ev.get("high_risk") or ()
                if any(str(sym) in _FILELESS_API_NAMES for sym in hr):
                    has_fileless_api = True
            elif f.rule == "macho.entitlements.dangerous":
                ents = ev.get("entitlements") or ()
                if any(str(ent) in _FILELESS_ENTITLEMENTS for ent in ents):
                    has_fileless_ent = True
        rules_by_branch[bname] = b_rules

    exec_hits = sorted(_has_prefix_match(all_rules, _EXEC_SUBVERSION_RULES))
    if has_fileless_api:
        exec_hits = sorted(set(exec_hits) | {"elf.dynamic.suspicious_imports"})
    evasion_hits = sorted(_has_prefix_match(all_rules, _EVASION_RULES))
    net_hits = sorted(
        _has_prefix_match(
            all_rules,
            _NETWORK_IOC_RULES,
            ("iocs.network.", "ioc.network.", "ioc.c2_", "ioc.public_ip", "ioc.onion", "ioc.webhook"),
        )
    )
    hijack_hits = sorted(_has_prefix_match(all_rules, _HIJACK_RULES))
    weak_hits = sorted(_has_prefix_match(all_rules, _WEAK_HARDENING_RULES))

    corroborated: list[Finding] = []
    active_branches = sorted(b for b, rs in rules_by_branch.items() if rs)

    # Rule 1: Evasive Implant (Execution subversion + Evasion/Obfuscation + Hardening/Signing weakness)
    if exec_hits and evasion_hits and (net_hits or weak_hits):
        trigger = sorted(set(exec_hits) | set(evasion_hits) | set(net_hits) | set(weak_hits))
        corroborated.append(Finding(
            rule="killchain.unix.evasive_implant",
            severity="high",
            message=(
                f"{family.upper()} convergent kill-chain: execution subversion + "
                f"obfuscation/entropy evasion corroborated across branches"
            ),
            evidence={
                "mitre": ["T1027", "T1055"],
                "corroborated_branches": active_branches,
                "trigger_rules": trigger,
            },
        ))

    # Rule 2: Fileless Memory Loader (fileless API/entitlement + W+X/exec-stack/encrypted-cave)
    mem_subversion = sorted(all_rules & {
        "elf.section.wx", "elf.hardening.rwx_segment", "elf.hardening.exec_stack",
        "macho.section.wx", "macho.hardening.exec_stack",
    } | set(evasion_hits))
    if (has_fileless_api or has_fileless_ent) and mem_subversion:
        corroborated.append(Finding(
            rule="killchain.unix.fileless_memory_loader",
            severity="high",
            message=(
                f"{family.upper()} convergent kill-chain: fileless/memory-injection primitive "
                f"corroborated with RWX/encrypted memory anomaly"
            ),
            evidence={
                "mitre": ["T1620", "T1055"],
                "corroborated_branches": active_branches,
                "trigger_rules": sorted(set(exec_hits) | set(mem_subversion)),
            },
        ))

    # Rule 3: Library / Dylib Hijack Chain (RPATH/weak-dylib hijack + weakened signing/hardening)
    if hijack_hits and (weak_hits or "macho.entitlements.dangerous" in all_rules):
        corroborated.append(Finding(
            rule="killchain.unix.dylib_rpath_hijack_chain",
            severity="high",
            message=(
                f"{family.upper()} convergent kill-chain: library/dylib hijack vector "
                f"compounded by weakened hardening or signing"
            ),
            evidence={
                "mitre": ["T1574.004", "T1574.006"],
                "corroborated_branches": active_branches,
                "trigger_rules": sorted(set(hijack_hits) | set(weak_hits)),
            },
        ))

    # Rule 4: Packed Unhardened Dropper (evasion/packer/freezer + unsigned/unhardened across >=2 branches)
    if evasion_hits and weak_hits and not exec_hits:
        corroborated.append(Finding(
            rule="killchain.unix.packed_unhardened_implant",
            severity="high",
            message=(
                f"{family.upper()} convergent kill-chain: packed/obfuscated binary "
                f"with weakened hardening/signing across branches"
            ),
            evidence={
                "mitre": ["T1027.002"],
                "corroborated_branches": active_branches,
                "trigger_rules": sorted(set(evasion_hits) | set(weak_hits)),
            },
        ))

    # Rule 5: Unhardened Exploitation Surface (>=2 hardening gaps + sensitive dynamic/entitlement capability)
    if len(weak_hits) >= 2 and (
        "elf.dynamic.suspicious_imports" in all_rules
        or "macho.entitlements.elevated" in all_rules
        or "macho.entitlements.dangerous" in all_rules
    ):
        corroborated.append(Finding(
            rule="killchain.unix.unhardened_exec_surface",
            severity="medium",
            message=(
                f"{family.upper()} combines {len(weak_hits)} binary hardening gap(s) "
                f"with sensitive runtime capabilities"
            ),
            evidence={
                "mitre": ["T1203"],
                "corroborated_branches": active_branches,
                "trigger_rules": sorted(set(weak_hits)),
            },
        ))

    out_findings = corroborated + merged
    if out_findings:
        out_findings.append(Finding(
            rule="convergence.unix.summary",
            severity="info",
            message=(
                f"fused {len(branch_docs)} {family.upper()} branches "
                f"({len(active_branches)} active, {len(corroborated)} kill-chain corroboration(s))"
            ),
            evidence={
                "family": family,
                "branches_fused": sorted(branch_docs),
                "corroborated_branches": active_branches,
                "killchain_rules": [f.rule for f in corroborated],
            },
        ))

    return FindingsDoc(findings=out_findings, authority="format")


@REG.tool
def converge_elf_threat(
    sections: Annotated[FindingsDoc, Domain("findings:sections")],
    hardening: Annotated[FindingsDoc, Domain("enrich:findings:elf_hardening")],
    toolchain: Annotated[FindingsDoc, Domain("enrich:findings:toolchain")],
    entropy: Annotated[FindingsDoc, Domain("enrich:findings:entropy_profile")],
) -> Annotated[FindingsDoc, Domain("converged:elf")]:
    """Converge 4 parallel ELF branches into deterministic MITRE ATT&CK kill-chain findings."""
    return _fuse_unix_branches(
        "elf",
        {
            "sections": sections,
            "hardening": hardening,
            "toolchain": toolchain,
            "entropy": entropy,
        },
    )


@REG.tool
def converge_macho_threat(
    sections: Annotated[FindingsDoc, Domain("findings:macho")],
    codesign: Annotated[FindingsDoc, Domain("enrich:findings:macho_codesign")],
    toolchain: Annotated[FindingsDoc, Domain("enrich:findings:toolchain")],
    entropy: Annotated[FindingsDoc, Domain("enrich:findings:entropy_profile")],
) -> Annotated[FindingsDoc, Domain("converged:macho")]:
    """Converge 4 parallel Mach-O branches into deterministic MITRE ATT&CK kill-chain findings."""
    return _fuse_unix_branches(
        "macho",
        {
            "sections": sections,
            "codesign": codesign,
            "toolchain": toolchain,
            "entropy": entropy,
        },
    )


# Measured empirically in latency_ledger.jsonl (zero hardcoded p90s).
tools_re.TOOL_P90["converge_elf_threat"] = None
tools_re.TOOL_P90["converge_macho_threat"] = None
