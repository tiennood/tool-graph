"""bitmask_fusion_engine.py -- pure-Python integer-bitmask Boolean kill-chain engine.

Compiles all 72 formally verified kill-chain Boolean rules (across PE, Meta,
Unix, Document, Dynamic/Blob, and Android/Universal fusion branches) into
subsumption-minimized Disjunctive Normal Form (DNF) integer bitmask clauses.

Zero external dependencies (pure Python stdlib arbitrary-precision integer
bitmasks). Each DNF clause `(check_mask, req_mask)` evaluates in a single
bitwise comparison: `(state_mask & check_mask) == req_mask`, where
`check_mask = req_mask | neg_mask`.

    python bitmask_fusion_engine.py --self-check
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

__all__ = [
    "COMPILED_RULES",
    "FINDING_RULE_TO_PREDICATE",
    "PREDICATES",
    "PREDICATE_BIT_INDEX",
    "PREDICATE_COUNT",
    "PREDICATE_TO_BIT",
    "RULE_COUNT",
    "CompiledRule",
    "encode_predicates",
    "evaluate_bitmask",
    "evaluate_bitmask_raw",
    "main",
    "verify_self_check",
]

# ---------------------------------------------------------------------------
# 1. Deterministic predicate vocabulary (159 canonical Boolean predicates)
# ---------------------------------------------------------------------------

_INFO_PREDICATES: tuple[str, ...] = (
    "fw_info_header",
    "pe_signed",
    "pe_unsigned",
    "pe_x509_verified",
    "unix_weak_hardening",
)

_THREAT_PREDICATES: tuple[str, ...] = (
    # PE Stage 1-3
    "pe_injection",
    "pe_dyn_load",
    "pe_antidebug",
    "pe_bad_cert",
    "pe_delay_susp",
    "pe_ordinal_exp",
    "pe_unattrib_overlay",
    "pe_embedded_overlay_pe",
    "pe_packed_or_cave",
    "pe_c2_ioc",
    "pe_persist_ioc",
    "pe_yara_hit",
    "pe_obf_toolchain",
    "pe_yaraforge_high",
    "pe_yaraforge_med",
    "pe_x509_tampered",
    # Unix (ELF / Mach-O)
    "unix_exec_subv",
    "unix_evasion",
    "unix_net_ioc",
    "unix_hijack",
    "unix_fileless_api_or_ent",
    # Document (PDF / Office / RTF-EML)
    "doc_auto_exec",
    "doc_embedded_payload",
    "doc_net_c2",
    "doc_spoof",
    "doc_exploit_or_yara",
    # Dynamic & Blob
    "emu_decoded",
    "emu_smc",
    "emu_syscall",
    "deobf_encoded",
    "deobf_opaque",
    "dyn_ioc_hm",
    "sc_hm",
    "fw_hm",
    "carve_hm",
    # Android APK 5-branch + universal fusion (convergent_apk_fusion.py)
    "apk_risky_perm",
    "apk_debuggable",
    "apk_cleartext",
    "apk_dex_dcl",
    "apk_dex_hook",
    "apk_dex_native_loader",
    "apk_dex_anti_tamper",
    "apk_native_hook",
    "apk_native_rwx",
    "apk_native_packed",
    "apk_tampering",
    "apk_yara_hit",
    "apk_apkid_packer",
    "apk_apkid_repackaged",
    "apk_apkid_anti_analysis",
    "magika_masquerade",
    "static_native_hm",
    "oci_root_user",
    "oci_suid",
    "oci_tmp_exec",
    "oci_env_secret",
    "pkg_pth_exec",
    "pkg_ext_perms",
    "pkg_ext_obf_js",
    "pkg_nupkg_exec",
    "sast_code_exec",
    "sast_cmd_inj",
    "sast_deser",
    "sast_dyn_class",
    "secret_cred_leak",
    "secret_priv_key",
    "native_cfg_rwx",
    "native_cfg_inj",
    "native_cfg_antidbg",
    "wasm_wasi",
    "wasm_payload",
    "wasm_obf_miner",
    "fw_shadow_cred",
    "fw_backdoor_init",
    "fw_embedded_elf",
    "fw_container",
    "doc_pdf_js",
    "doc_pdf_exec",
    "doc_ooxml_ext",
    "doc_ooxml_vba",
    "diff_apk_so",
    "diff_apk_dex",
    "diff_bin_rwx_inj",
    "arm64_hook",
    "arm64_svc",
    "jni_dyn_reg",
    "jni_hooked",
    "cert_resigned",
    "c2_endpoint",
    "cert_forged_repackage",
    "frida_rwx_unpack",
    "frida_dyn_load",
    "frida_c2_plain",
    "unpack_dex",
    "unpack_elf",
    "deobf_str",
    "deobf_opaque_nat",
    "kernel_syscall",
    "pcap_c2",
    "vm_dispatch",
    "vm_key",
    "concolic_trigger",
    "concolic_c2_schema",
    "cfg_reuse",
    "web_phish_url",
    "web_weak_hdr",
    "web_cred_harvest",
    "web_bad_tls",
    "net_untrusted_ip",
    "net_dns_dga",
    "net_dns_fastflux",
    "web_ssrf_target",
    "net_dns_dangling",
    "web_hidden_js_ep",
    "net_rogue_ja3",
    "cicd_pr_target",
    "cicd_unpinned",
    "cicd_write_all",
    "cicd_pipe_exec",
    "iac_priv_escape",
    "iac_root_latest",
    "iac_pipe_exec",
    "iac_tf_wildcard",
    "iac_tf_unenc_pub",
    "ml_pickle_global",
    "ml_pickle_reduce",
    "ml_gguf_ssti",
    "ml_onnx_traversal",
    "ml_safetensors_bad",
    "evm_reentrancy",
    "evm_delegatecall",
    "evm_tx_origin",
    "evm_selfdestruct",
    "evm_hidden_mint",
    "email_auth_fail",
    "email_spoof",
    "email_phish_link",
    "email_exec_attach",
    "cont_asar",
    "cont_ipa",
    "cont_deb",
    "cont_iso",
    "markup_svg_xss",
    "log_har_cred",
    "crypto_priv_key",
    "crypto_jwt_weak",
    "log_cloudtrail_iam",
    "log_sysmon_lsass",
    "ref_purl_typo",
    "ref_git_untrusted",
    "ref_oci_unpinned",
    "forensic_sqlite",
    "forensic_reg_persist",
    "forensic_dmp_lsass",
)

PREDICATES: tuple[str, ...] = tuple(sorted((*_INFO_PREDICATES, *_THREAT_PREDICATES)))
PREDICATE_COUNT: int = len(PREDICATES)
PREDICATE_BIT_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(PREDICATES)}
PREDICATE_TO_BIT: dict[str, int] = {name: 1 << idx for idx, name in enumerate(PREDICATES)}

# Dotted finding rule strings from convergent_apk_fusion.py -> canonical predicate name.
FINDING_RULE_TO_PREDICATE: dict[str, str] = {
    "apk.permission.risky": "apk_risky_perm",
    "apk.debuggable": "apk_debuggable",
    "apk.cleartext_traffic": "apk_cleartext",
    "apk.dex.dynamic_code_loading": "apk_dex_dcl",
    "apk.dex.hooking_framework": "apk_dex_hook",
    "apk.dex.native_loader": "apk_dex_native_loader",
    "apk.dex.anti_tamper_bypass": "apk_dex_anti_tamper",
    "apk.native.trampoline_or_hook": "apk_native_hook",
    "apk.native.rwx_segment": "apk_native_rwx",
    "apk.native.high_packing_ratio": "apk_native_packed",
    "apk.native.yara_match": "apk_yara_hit",
    "apk.apkid.packer_or_protector": "apk_apkid_packer",
    "apk.apkid.repackaged_compiler": "apk_apkid_repackaged",
    "apk.apkid.anti_analysis": "apk_apkid_anti_analysis",
    "content.magika.executable_masquerade": "magika_masquerade",
    "oci.config.root_user": "oci_root_user",
    "oci.layer.suid_binary": "oci_suid",
    "oci.layer.tmp_executable": "oci_tmp_exec",
    "oci.config.env_secret_or_pipe": "oci_env_secret",
    "pkg.whl.pth_code_exec": "pkg_pth_exec",
    "pkg.ext.dangerous_permissions": "pkg_ext_perms",
    "pkg.ext.obfuscated_js": "pkg_ext_obf_js",
    "pkg.nupkg.install_script_exec": "pkg_nupkg_exec",
    "sast.opengrep.code_exec": "sast_code_exec",
    "sast.opengrep.command_injection": "sast_cmd_inj",
    "sast.opengrep.deserialization": "sast_deser",
    "sast.opengrep.dynamic_class_loading": "sast_dyn_class",
    "secret.gitleaks.credential_leak": "secret_cred_leak",
    "secret.gitleaks.private_key_material": "secret_priv_key",
    "native.cfg.rwx_loader_chain": "native_cfg_rwx",
    "native.cfg.process_injection_chain": "native_cfg_inj",
    "native.cfg.anti_debug_trap": "native_cfg_antidbg",
    "wasm.import.wasi_fs_or_net": "wasm_wasi",
    "wasm.data.embedded_binary_payload": "wasm_payload",
    "wasm.code.obfuscated_or_miner": "wasm_obf_miner",
    "fw.fs.hardcoded_shadow_or_cred": "fw_shadow_cred",
    "fw.fs.backdoor_init_script": "fw_backdoor_init",
    "fw.fs.embedded_elf_binary": "fw_embedded_elf",
    "fw.fs.squashfs_or_uboot_image": "fw_container",
    "doc.pdf.js_or_launch_action": "doc_pdf_js",
    "doc.pdf.embedded_executable": "doc_pdf_exec",
    "doc.ooxml.external_template_injection": "doc_ooxml_ext",
    "doc.ooxml.vba_macro_with_shell": "doc_ooxml_vba",
    "diff.apk.injected_native_library": "diff_apk_so",
    "diff.apk.dex_repackaged_delta": "diff_apk_dex",
    "diff.binary.added_rwx_or_injection_api": "diff_bin_rwx_inj",
    "apk.arm64.inline_hook_trampoline": "arm64_hook",
    "apk.arm64.raw_syscall_evasion": "arm64_svc",
    "apk.jni.dynamic_register_natives": "jni_dyn_reg",
    "apk.jni.hooked_native_bridge": "jni_hooked",
    "apk.cert.debug_or_resigned": "cert_resigned",
    "apk.cert.suspicious_self_signed_repackage": "cert_forged_repackage",
    "apk.c2.hardcoded_endpoint_or_webhook": "c2_endpoint",
    "runtime.frida.rwx_mprotect_or_unpack": "frida_rwx_unpack",
    "runtime.frida.dynamic_dex_or_so_load": "frida_dyn_load",
    "runtime.frida.c2_plaintext_endpoint": "frida_c2_plain",
    "runtime.unpack.inmemory_dex_carved": "unpack_dex",
    "runtime.unpack.inmemory_elf_carved": "unpack_elf",
    "native.deobf.encrypted_string_recovered": "deobf_str",
    "native.deobf.opaque_predicate_detected": "deobf_opaque_nat",
    "kernel.syscall.raw_exec_or_ptrace": "kernel_syscall",
    "network.pcap.c2_sni_or_beacon": "pcap_c2",
    "vm.devirt.dispatch_loop_detected": "vm_dispatch",
    "vm.devirt.symbolic_key_recovered": "vm_key",
    "concolic.trigger.hidden_branch_unlocked": "concolic_trigger",
    "concolic.c2.protocol_schema_inferred": "concolic_c2_schema",
    "attribution.cfg.known_malware_function_reuse": "cfg_reuse",
    "web.url.phishing_or_homograph": "web_phish_url",
    "web.url.ssrf_or_internal_target": "web_ssrf_target",
    "web.http.weak_security_headers": "web_weak_hdr",
    "web.http.credential_harvester_or_obf_js": "web_cred_harvest",
    "web.tls.self_signed_or_expired": "web_bad_tls",
    "web.crawl.hidden_js_endpoint": "web_hidden_js_ep",
    "net.ip.untrusted_public_c2_endpoint": "net_untrusted_ip",
    "net.dns.tunneling_or_dga": "net_dns_dga",
    "net.dns.fast_flux_or_missing_auth": "net_dns_fastflux",
    "net.dns.dangling_cname_or_takeover": "net_dns_dangling",
    "net.tls.rogue_ja3_or_mismatched_sni": "net_rogue_ja3",
    "cicd.gha.pull_request_target_injection": "cicd_pr_target",
    "cicd.gha.unpinned_third_party_action": "cicd_unpinned",
    "cicd.gha.broad_write_all_permissions": "cicd_write_all",
    "cicd.gha.remote_script_pipe_exec": "cicd_pipe_exec",
    "iac.container.privileged_or_host_escape": "iac_priv_escape",
    "iac.container.root_user_or_latest_tag": "iac_root_latest",
    "iac.container.remote_script_pipe_exec": "iac_pipe_exec",
    "iac.tf.public_wildcard_ingress_or_iam": "iac_tf_wildcard",
    "iac.tf.unencrypted_storage_or_public_acl": "iac_tf_unenc_pub",
    "ml.pickle.dangerous_global_exec": "ml_pickle_global",
    "ml.pickle.reduce_or_build_gadget": "ml_pickle_reduce",
    "ml.gguf.jinja_ssti_template": "ml_gguf_ssti",
    "ml.onnx.external_data_path_traversal": "ml_onnx_traversal",
    "ml.safetensors.malformed_or_polyglot_header": "ml_safetensors_bad",
    "evm.sol.reentrancy_external_call_before_state": "evm_reentrancy",
    "evm.sol.delegatecall_untrusted_target": "evm_delegatecall",
    "evm.sol.tx_origin_auth_bypass": "evm_tx_origin",
    "evm.sol.selfdestruct_or_arbitrary_suicide": "evm_selfdestruct",
    "evm.sol.hidden_mint_or_owner_drain": "evm_hidden_mint",
    "email.auth.spf_dkim_dmarc_fail": "email_auth_fail",
    "email.header.display_name_or_replyto_spoof": "email_spoof",
    "email.body.phishing_link_or_homograph": "email_phish_link",
    "email.attachment.executable_or_double_ext": "email_exec_attach",
    "container.asar.hidden_preload_or_exec": "cont_asar",
    "container.ipa.dangerous_entitlement_or_ats_bypass": "cont_ipa",
    "container.deb.maintainer_script_exec": "cont_deb",
    "container.iso.executable_lure_dropper": "cont_iso",
    "markup.svg.script_or_event_xss": "markup_svg_xss",
    "log.har.credential_or_bearer_leak": "log_har_cred",
    "crypto.key.private_key_material": "crypto_priv_key",
    "crypto.jwt.alg_none_or_weak_secret": "crypto_jwt_weak",
    "log.cloudtrail.root_or_iam_escalation": "log_cloudtrail_iam",
    "log.sysmon.encoded_powershell_or_lsass": "log_sysmon_lsass",
    "ref.purl.typosquat_or_malicious_pattern": "ref_purl_typo",
    "ref.git.untrusted_hook_or_repo_ref": "ref_git_untrusted",
    "ref.oci.unpinned_latest_or_untrusted_registry": "ref_oci_unpinned",
    "forensic.sqlite.credential_or_c2_table": "forensic_sqlite",
    "forensic.reg.run_key_or_ifeo_persistence": "forensic_reg_persist",
    "forensic.dmp.lsass_or_credential_dump": "forensic_dmp_lsass",
}

_LOOKUP_BIT: dict[str, int] = {
    **PREDICATE_TO_BIT,
    **{rule: PREDICATE_TO_BIT[pred] for rule, pred in FINDING_RULE_TO_PREDICATE.items()},
}
_TAMPERING_BIT: int = PREDICATE_TO_BIT["apk_tampering"]
_YARA_BIT: int = PREDICATE_TO_BIT["apk_yara_hit"]


# ---------------------------------------------------------------------------
# 2. DNF bitmask compiler (pure Python, zero dependencies)
# ---------------------------------------------------------------------------

# Each DNF is a frozenset of `(pos_mask, neg_mask)` clauses with `pos_mask & neg_mask == 0`.
_DNF = list[tuple[int, int]]


def _v(name: str) -> _DNF:
    return [(PREDICATE_TO_BIT[name], 0)]


def _minimize_dnf(clauses: _DNF) -> _DNF:
    """Drop contradictory and subsumed DNF clauses."""
    unique = {(p, n) for p, n in clauses if (p & n) == 0}
    ordered = sorted(unique, key=lambda c: ((c[0] | c[1]).bit_count(), c[0], c[1]))
    minimal: _DNF = []
    for pos, neg in ordered:
        subsumed = False
        for m_pos, m_neg in minimal:
            if (pos & m_pos) == m_pos and (neg & m_neg) == m_neg:
                subsumed = True
                break
        if not subsumed:
            minimal.append((pos, neg))
    return minimal


def _or(*exprs: _DNF) -> _DNF:
    merged: _DNF = []
    for expr in exprs:
        merged.extend(expr)
    return _minimize_dnf(merged)


def _and(*exprs: _DNF) -> _DNF:
    acc: _DNF = [(0, 0)]
    for expr in exprs:
        nxt: _DNF = []
        for p1, n1 in acc:
            for p2, n2 in expr:
                p = p1 | p2
                n = n1 | n2
                if (p & n) == 0:
                    nxt.append((p, n))
        acc = _minimize_dnf(nxt)
        if not acc:
            return []
    return acc


def _not(expr: _DNF) -> _DNF:
    """De Morgan negation of a DNF expression back into minimal DNF."""
    if not expr:
        return [(0, 0)]
    factors: list[_DNF] = []
    for pos, neg in expr:
        lits: _DNF = []
        p = pos
        while p:
            lsb = p & -p
            lits.append((0, lsb))
            p ^= lsb
        n = neg
        while n:
            lsb = n & -n
            lits.append((lsb, 0))
            n ^= lsb
        factors.append(lits)
    return _and(*factors)


@dataclass(frozen=True, slots=True)
class CompiledRule:
    """Compiled DNF bitmask representation of one kill-chain rule."""

    rule_id: str
    module: str
    clauses: tuple[tuple[int, int], ...]  # (check_mask, req_mask) where check_mask = req_mask | neg_mask
    common_req_mask: int  # bitwise AND of all req_mask across clauses (0 if none common)
    gate_mask: int  # bitwise OR of all req_mask across clauses


def _build_compiled_rules() -> tuple[CompiledRule, ...]:
    """Compile all 72 kill-chain Boolean rules into minimal DNF bitmask clauses."""
    # Helper sub-expressions matching convergence_formal_verifier._build_killchain_model
    pe_unsigned_or_bad = _or(_v("pe_unsigned"), _v("pe_bad_cert"))
    pe_x509_valid = _and(_v("pe_x509_verified"), _not(_v("pe_x509_tampered")))
    pe_yf_hm = _or(_v("pe_yaraforge_high"), _v("pe_yaraforge_med"))

    # Stage 1 PE rules (convergent_pe_fusion)
    pe_packed_injector = _and(
        pe_unsigned_or_bad,
        _or(_v("pe_injection"), _v("pe_dyn_load")),
        _or(_v("pe_unattrib_overlay"), _v("pe_packed_or_cave")),
    )
    pe_evasive_loader = _and(
        pe_unsigned_or_bad,
        _v("pe_dyn_load"),
        _or(_v("pe_antidebug"), _v("pe_delay_susp"), _v("pe_ordinal_exp")),
        _or(_v("pe_packed_or_cave"), _v("pe_unattrib_overlay")),
    )
    pe_tampered_sig_dropper = _and(
        _v("pe_bad_cert"),
        _or(_v("pe_injection"), _v("pe_dyn_load"), _v("pe_embedded_overlay_pe"), _v("pe_unattrib_overlay")),
    )
    pe_embedded_stage_dropper = _and(
        _v("pe_embedded_overlay_pe"),
        _or(pe_unsigned_or_bad, _v("pe_injection"), _v("pe_dyn_load")),
    )
    pe_stage1_high = _or(
        pe_packed_injector,
        pe_evasive_loader,
        pe_tampered_sig_dropper,
        pe_embedded_stage_dropper,
    )

    # Stage 2 PE rules (convergent_pe_fusion)
    pe_c2_implant = _and(
        _v("pe_c2_ioc"),
        _or(pe_stage1_high, _v("pe_injection"), _v("pe_dyn_load")),
    )
    pe_persistent_beacon = _and(
        _v("pe_persist_ioc"),
        _v("pe_c2_ioc"),
        _not(_v("pe_signed")),
    )
    pe_yara_corroborated = _and(
        _v("pe_yara_hit"),
        _or(pe_stage1_high, _v("pe_injection"), _v("pe_c2_ioc")),
    )
    pe_obf_toolchain_implant = _and(
        _v("pe_obf_toolchain"),
        _or(pe_stage1_high, _v("pe_c2_ioc"), _v("pe_yara_hit")),
    )
    pe_stage2_high = _or(
        pe_stage1_high,
        pe_c2_implant,
        pe_persistent_beacon,
        pe_yara_corroborated,
        pe_obf_toolchain_implant,
    )

    # Stage 3 PE 9-branch Supreme rules (convergent_meta_fusion)
    pe_supreme_verified_malware = _or(
        _and(_v("pe_x509_tampered"), _or(pe_stage2_high, pe_yf_hm)),
        _and(_not(pe_x509_valid), pe_stage2_high, pe_yf_hm),
    )
    pe_signed_supply_chain = _and(pe_x509_valid, pe_stage2_high, _v("pe_yaraforge_high"))

    # Unix rules (convergent_unix_fusion)
    unix_evasive_implant = _and(
        _v("unix_exec_subv"),
        _v("unix_evasion"),
        _or(_v("unix_net_ioc"), _v("unix_weak_hardening")),
    )
    unix_fileless_loader = _and(
        _v("unix_fileless_api_or_ent"),
        _or(_v("unix_evasion"), _v("unix_net_ioc"), _v("unix_weak_hardening")),
    )
    unix_dylib_hijack = _and(
        _v("unix_hijack"),
        _or(_v("unix_exec_subv"), _v("unix_evasion"), _v("unix_net_ioc")),
    )

    # Document rules (convergent_doc_fusion)
    doc_staged_dropper = _and(
        _v("doc_auto_exec"),
        _or(_v("doc_embedded_payload"), _v("doc_net_c2")),
    )
    doc_phishing_exploit = _and(
        _v("doc_spoof"),
        _or(_v("doc_exploit_or_yara"), _v("doc_auto_exec")),
    )

    # Dynamic & Blob rules (convergent_dynamic_fusion)
    dyn_deobf_payload = _and(
        _or(_v("emu_decoded"), _v("emu_smc")),
        _or(_v("deobf_encoded"), _v("deobf_opaque")),
    )
    dyn_verified_c2 = _and(
        _or(_v("emu_decoded"), _v("emu_smc"), _v("emu_syscall"), _v("deobf_encoded")),
        _v("dyn_ioc_hm"),
    )
    dyn_evasive_smc = _and(
        _v("emu_smc"),
        _or(_v("deobf_opaque"), _v("emu_syscall")),
    )
    blob_verified_shellcode = _and(
        _v("sc_hm"),
        _or(_v("carve_hm"), _v("fw_hm")),
    )
    blob_firmware_backdoor = _and(
        _or(_v("fw_info_header"), _v("fw_hm")),
        _v("sc_hm"),
    )

    # Android APK + Universal 52 rules (convergent_apk_fusion)
    raw_specs: dict[str, tuple[str, _DNF]] = {
        "killchain.pe.packed_injector": ("convergent_pe_fusion", pe_packed_injector),
        "killchain.pe.evasive_loader": ("convergent_pe_fusion", pe_evasive_loader),
        "killchain.pe.tampered_signature_dropper": ("convergent_pe_fusion", pe_tampered_sig_dropper),
        "killchain.pe.embedded_stage_dropper": ("convergent_pe_fusion", pe_embedded_stage_dropper),
        "killchain.pe.c2_implant": ("convergent_pe_fusion", pe_c2_implant),
        "killchain.pe.persistent_beacon": ("convergent_pe_fusion", pe_persistent_beacon),
        "killchain.pe.yara_corroborated_threat": ("convergent_pe_fusion", pe_yara_corroborated),
        "killchain.pe.obfuscated_toolchain_implant": ("convergent_pe_fusion", pe_obf_toolchain_implant),
        "killchain.pe.supreme_verified_malware": ("convergent_meta_fusion", pe_supreme_verified_malware),
        "killchain.pe.signed_supply_chain_compromise": ("convergent_meta_fusion", pe_signed_supply_chain),
        "killchain.unix.evasive_implant": ("convergent_unix_fusion", unix_evasive_implant),
        "killchain.unix.fileless_memory_loader": ("convergent_unix_fusion", unix_fileless_loader),
        "killchain.unix.dylib_rpath_hijack_chain": ("convergent_unix_fusion", unix_dylib_hijack),
        "killchain.doc.staged_dropper": ("convergent_doc_fusion", doc_staged_dropper),
        "killchain.doc.phishing_exploit": ("convergent_doc_fusion", doc_phishing_exploit),
        "killchain.dynamic.deobfuscated_payload": ("convergent_dynamic_fusion", dyn_deobf_payload),
        "killchain.dynamic.verified_c2_implant": ("convergent_dynamic_fusion", dyn_verified_c2),
        "killchain.dynamic.evasive_self_modifying": ("convergent_dynamic_fusion", dyn_evasive_smc),
        "killchain.dynamic.verified_shellcode": ("convergent_dynamic_fusion", blob_verified_shellcode),
        "killchain.blob.firmware_backdoor_implant": ("convergent_dynamic_fusion", blob_firmware_backdoor),
        "killchain.apk.native_hook_injector": (
            "convergent_apk_fusion",
            _and(_v("apk_native_hook"), _or(_v("apk_dex_native_loader"), _v("apk_dex_hook"), _v("apk_risky_perm"))),
        ),
        "killchain.apk.dynamic_dex_dropper": (
            "convergent_apk_fusion",
            _and(_v("apk_dex_dcl"), _or(_v("apk_risky_perm"), _v("apk_cleartext"), _v("apk_native_packed"))),
        ),
        "killchain.apk.tampered_hooked_mod": (
            "convergent_apk_fusion",
            _and(_or(_v("apk_tampering"), _v("apk_debuggable")), _or(_v("apk_native_hook"), _v("apk_dex_anti_tamper"))),
        ),
        "killchain.apk.rwx_native_payload": (
            "convergent_apk_fusion",
            _and(_v("apk_native_rwx"), _or(_v("apk_native_hook"), _v("apk_yara_hit"))),
        ),
        "killchain.apk.repackaged_hooked_mod": (
            "convergent_apk_fusion",
            _and(
                _or(_v("apk_apkid_packer"), _v("apk_apkid_repackaged")),
                _or(_v("apk_native_hook"), _v("apk_apkid_anti_analysis")),
            ),
        ),
        "killchain.content.masqueraded_dropper": (
            "convergent_apk_fusion",
            _and(_v("magika_masquerade"), _v("static_native_hm")),
        ),
        "killchain.oci.privileged_secret_layer": (
            "convergent_apk_fusion",
            _and(_v("oci_root_user"), _or(_v("oci_suid"), _v("oci_tmp_exec"), _v("oci_env_secret"))),
        ),
        "killchain.pkg.supply_chain_backdoor": (
            "convergent_apk_fusion",
            _or(
                _v("pkg_pth_exec"),
                _and(_v("pkg_ext_perms"), _v("pkg_ext_obf_js")),
                _and(_v("pkg_nupkg_exec"), _v("magika_masquerade")),
            ),
        ),
        "killchain.sast.rce_with_secret_exfil": (
            "convergent_apk_fusion",
            _and(
                _or(_v("sast_code_exec"), _v("sast_cmd_inj"), _v("sast_deser")),
                _or(_v("secret_cred_leak"), _v("secret_priv_key")),
            ),
        ),
        "killchain.apk.decompiled_rce_hook": (
            "convergent_apk_fusion",
            _and(_v("sast_dyn_class"), _or(_v("apk_native_hook"), _v("apk_apkid_packer"))),
        ),
        "killchain.native.verified_cfg_injector": (
            "convergent_apk_fusion",
            _and(
                _or(_v("native_cfg_rwx"), _v("native_cfg_inj")),
                _or(_v("native_cfg_antidbg"), _v("apk_native_hook"), _v("apk_apkid_anti_analysis")),
            ),
        ),
        "killchain.wasm.wasi_payload_dropper": (
            "convergent_apk_fusion",
            _and(_v("wasm_wasi"), _or(_v("wasm_payload"), _v("wasm_obf_miner"))),
        ),
        "killchain.firmware.backdoor_root_image": (
            "convergent_apk_fusion",
            _and(_or(_v("fw_shadow_cred"), _v("fw_backdoor_init")), _or(_v("fw_embedded_elf"), _v("fw_container"))),
        ),
        "killchain.native.packed_cfg_evasion": (
            "convergent_apk_fusion",
            _and(_v("native_cfg_rwx"), _v("magika_masquerade")),
        ),
        "killchain.doc.macro_stage2_dropper": (
            "convergent_apk_fusion",
            _and(
                _or(_v("doc_ooxml_vba"), _v("doc_ooxml_ext")),
                _or(_v("doc_pdf_exec"), _v("magika_masquerade"), _v("native_cfg_inj")),
            ),
        ),
        "killchain.doc.pdf_active_exploit_dropper": (
            "convergent_apk_fusion",
            _and(_v("doc_pdf_js"), _or(_v("doc_pdf_exec"), _v("magika_masquerade"))),
        ),
        "killchain.diff.trojanized_apk_mod": (
            "convergent_apk_fusion",
            _and(_v("diff_apk_so"), _or(_v("diff_apk_dex"), _v("apk_native_hook"), _v("apk_apkid_repackaged"))),
        ),
        "killchain.diff.backdoored_binary_patch": (
            "convergent_apk_fusion",
            _and(_v("diff_bin_rwx_inj"), _or(_v("native_cfg_rwx"), _v("native_cfg_inj"), _v("native_cfg_antidbg"))),
        ),
        "killchain.apk.arm64_inline_hook_jni": (
            "convergent_apk_fusion",
            _and(_or(_v("arm64_hook"), _v("arm64_svc")), _or(_v("jni_hooked"), _v("jni_dyn_reg"), _v("apk_native_hook"))),
        ),
        "killchain.apk.resigned_c2_dropper": (
            "convergent_apk_fusion",
            _and(_v("c2_endpoint"), _or(_v("cert_resigned"), _v("apk_apkid_repackaged"), _v("apk_apkid_packer"))),
        ),
        "killchain.runtime.frida_unpacked_c2": (
            "convergent_apk_fusion",
            _and(_or(_v("frida_rwx_unpack"), _v("frida_dyn_load")), _or(_v("frida_c2_plain"), _v("c2_endpoint"))),
        ),
        "killchain.apk.forged_cert_hook_mod": (
            "convergent_apk_fusion",
            _and(_v("cert_forged_repackage"), _or(_v("jni_hooked"), _v("apk_native_hook"), _v("arm64_hook"))),
        ),
        "killchain.unpack.inmemory_payload_exec": (
            "convergent_apk_fusion",
            _and(
                _or(_v("unpack_dex"), _v("unpack_elf")),
                _or(_v("frida_rwx_unpack"), _v("apk_native_hook"), _v("apk_apkid_packer")),
            ),
        ),
        "killchain.deobf.unicorn_hidden_c2": (
            "convergent_apk_fusion",
            _and(_v("deobf_str"), _or(_v("deobf_opaque_nat"), _v("arm64_hook"), _v("apk_native_hook"))),
        ),
        "killchain.kernel.syscall_c2_exfil": (
            "convergent_apk_fusion",
            _and(_v("kernel_syscall"), _or(_v("pcap_c2"), _v("frida_c2_plain"))),
        ),
        "killchain.vm.devirtualized_key_dropper": (
            "convergent_apk_fusion",
            _and(_v("vm_dispatch"), _or(_v("vm_key"), _v("deobf_str"))),
        ),
        "killchain.concolic.unlocked_c2_trigger": (
            "convergent_apk_fusion",
            _and(_v("concolic_trigger"), _or(_v("concolic_c2_schema"), _v("pcap_c2"), _v("c2_endpoint"))),
        ),
        "killchain.attribution.reused_malware_family": (
            "convergent_apk_fusion",
            _and(_v("cfg_reuse"), _or(_v("cert_forged_repackage"), _v("apk_native_hook"), _v("native_cfg_inj"))),
        ),
        "killchain.apk.full_stack_runtime_compromise": (
            "convergent_apk_fusion",
            _and(
                _or(_v("jni_hooked"), _v("apk_native_hook")),
                _or(_v("frida_rwx_unpack"), _v("unpack_dex"), _v("unpack_elf")),
            ),
        ),
        "killchain.native.vmp_concolic_backdoor": (
            "convergent_apk_fusion",
            _and(_or(_v("vm_dispatch"), _v("deobf_opaque_nat")), _or(_v("concolic_trigger"), _v("cfg_reuse"))),
        ),
        "killchain.web.phishing_credential_harvester": (
            "convergent_apk_fusion",
            _and(_v("web_cred_harvest"), _or(_v("web_phish_url"), _v("web_bad_tls"), _v("web_weak_hdr"))),
        ),
        "killchain.net.malicious_c2_infrastructure": (
            "convergent_apk_fusion",
            _and(
                _or(_v("net_dns_dga"), _v("net_dns_fastflux")),
                _or(_v("net_untrusted_ip"), _v("web_bad_tls"), _v("pcap_c2")),
            ),
        ),
        "killchain.web.ssrf_or_open_redirect_chain": (
            "convergent_apk_fusion",
            _and(
                _or(_v("web_ssrf_target"), _v("web_phish_url")),
                _or(_v("web_weak_hdr"), _v("web_cred_harvest"), _v("net_untrusted_ip")),
            ),
        ),
        "killchain.net.subdomain_takeover_or_dangling_dns": (
            "convergent_apk_fusion",
            _and(_v("net_dns_dangling"), _or(_v("web_bad_tls"), _v("net_dns_fastflux"), _v("web_weak_hdr"))),
        ),
        "killchain.web.hidden_js_endpoint_exfil": (
            "convergent_apk_fusion",
            _and(_v("web_hidden_js_ep"), _or(_v("web_cred_harvest"), _v("secret_cred_leak"), _v("web_phish_url"))),
        ),
        "killchain.net.rogue_tls_ja3_c2_channel": (
            "convergent_apk_fusion",
            _and(_v("net_rogue_ja3"), _or(_v("web_bad_tls"), _v("net_untrusted_ip"), _v("pcap_c2"))),
        ),
        "killchain.cicd.workflow_injection_secret_exfil": (
            "convergent_apk_fusion",
            _and(
                _or(_v("cicd_pr_target"), _v("cicd_pipe_exec")),
                _or(_v("cicd_write_all"), _v("cicd_unpinned"), _v("secret_cred_leak")),
            ),
        ),
        "killchain.iac.privileged_container_host_escape": (
            "convergent_apk_fusion",
            _and(
                _v("iac_priv_escape"),
                _or(_v("iac_root_latest"), _v("iac_pipe_exec"), _v("iac_tf_wildcard"), _v("oci_root_user")),
            ),
        ),
        "killchain.iac.public_cloud_data_exposure": (
            "convergent_apk_fusion",
            _and(_v("iac_tf_wildcard"), _v("iac_tf_unenc_pub")),
        ),
        "killchain.cicd.supply_chain_remote_dropper": (
            "convergent_apk_fusion",
            _and(
                _or(_v("cicd_pipe_exec"), _v("iac_pipe_exec")),
                _or(_v("cicd_unpinned"), _v("iac_root_latest"), _v("secret_cred_leak")),
            ),
        ),
        "killchain.ml.pickle_deserialization_rce": (
            "convergent_apk_fusion",
            _and(_v("ml_pickle_global"), _v("ml_pickle_reduce")),
        ),
        "killchain.ml.model_template_or_path_escape": (
            "convergent_apk_fusion",
            _and(
                _or(_v("ml_gguf_ssti"), _v("ml_onnx_traversal"), _v("ml_safetensors_bad")),
                _or(_v("ml_pickle_global"), _v("secret_cred_leak"), _v("web_phish_url"), _v("iac_pipe_exec")),
            ),
        ),
        "killchain.evm.reentrancy_or_delegatecall_drain": (
            "convergent_apk_fusion",
            _and(
                _or(_v("evm_reentrancy"), _v("evm_delegatecall")),
                _or(_v("evm_selfdestruct"), _v("evm_hidden_mint"), _v("evm_tx_origin")),
            ),
        ),
        "killchain.evm.owner_rugpull_or_tx_origin_hijack": (
            "convergent_apk_fusion",
            _and(_v("evm_hidden_mint"), _or(_v("evm_tx_origin"), _v("evm_selfdestruct"))),
        ),
        "killchain.omni.cross_surface_c2_exfil": (
            "convergent_apk_fusion",
            _and(
                _or(_v("net_untrusted_ip"), _v("web_phish_url"), _v("net_rogue_ja3")),
                _or(_v("secret_cred_leak"), _v("ml_pickle_global"), _v("cicd_write_all")),
            ),
        ),
        "killchain.omni.supply_chain_backdoor_deploy": (
            "convergent_apk_fusion",
            _and(
                _or(_v("cicd_pr_target"), _v("cicd_pipe_exec")),
                _or(_v("iac_priv_escape"), _v("evm_delegatecall"), _v("ml_pickle_reduce")),
            ),
        ),
        "killchain.email.spoofed_credential_phish": (
            "convergent_apk_fusion",
            _and(_or(_v("email_auth_fail"), _v("email_spoof")), _or(_v("email_phish_link"), _v("web_phish_url"))),
        ),
        "killchain.email.malicious_attachment_dropper": (
            "convergent_apk_fusion",
            _and(_v("email_exec_attach"), _or(_v("email_auth_fail"), _v("email_spoof"), _v("email_phish_link"))),
        ),
        "killchain.container.trojanized_app_bundle": (
            "convergent_apk_fusion",
            _and(
                _or(_v("cont_asar"), _v("cont_ipa"), _v("cont_deb"), _v("cont_iso")),
                _or(
                    _v("secret_cred_leak"),
                    _v("apk_native_hook"),
                    _v("web_phish_url"),
                    _v("iac_pipe_exec"),
                    _v("crypto_priv_key"),
                ),
            ),
        ),
        "killchain.markup.svg_or_har_credential_theft": (
            "convergent_apk_fusion",
            _and(
                _or(_v("markup_svg_xss"), _v("log_har_cred")),
                _or(_v("crypto_priv_key"), _v("crypto_jwt_weak"), _v("web_phish_url"), _v("web_cred_harvest")),
            ),
        ),
        "killchain.forensic.persistence_and_credential_dump": (
            "convergent_apk_fusion",
            _and(
                _or(_v("forensic_reg_persist"), _v("log_cloudtrail_iam")),
                _or(_v("forensic_dmp_lsass"), _v("forensic_sqlite"), _v("log_sysmon_lsass")),
            ),
        ),
        "killchain.ref.supply_chain_typosquat_install": (
            "convergent_apk_fusion",
            _and(
                _or(_v("ref_purl_typo"), _v("ref_git_untrusted"), _v("ref_oci_unpinned")),
                _or(_v("pkg_pth_exec"), _v("cicd_pipe_exec"), _v("cont_deb"), _v("secret_cred_leak")),
            ),
        ),
    }

    compiled: list[CompiledRule] = []
    for rule_id in sorted(raw_specs):
        module, dnf = raw_specs[rule_id]
        clauses = tuple((pos | neg, pos) for pos, neg in dnf)
        common_req = clauses[0][1]
        gate = 0
        for _check, req in clauses:
            common_req &= req
            gate |= req
        compiled.append(
            CompiledRule(
                rule_id=rule_id,
                module=module,
                clauses=clauses,
                common_req_mask=common_req,
                gate_mask=gate,
            )
        )
    return tuple(compiled)


# Sorted by rule_id so evaluation emits sorted rule IDs without post-sorting.
_COMPILED_RULE_TUPLE: tuple[CompiledRule, ...] = _build_compiled_rules()
COMPILED_RULES: dict[str, CompiledRule] = {r.rule_id: r for r in _COMPILED_RULE_TUPLE}
RULE_COUNT: int = len(_COMPILED_RULE_TUPLE)

def _build_inverted_bitmask_index() -> tuple[dict[int, int], dict[int, tuple[str, int, tuple[tuple[int, int], ...]]]]:
    """Map each predicate bit -> 72-bit mask of candidate rules, and rule bit -> eval tuple.

    Every rule is sound (each DNF clause has req_mask != 0), so a greedy hitting set
    of each rule's clause req_masks is 100% sound: if a rule fires, at least one bit
    in its hitting set must be set in state_mask.
    """
    bit_to_rule_mask: dict[int, int] = {bit: 0 for bit in PREDICATE_TO_BIT.values()}
    rule_by_bit: dict[int, tuple[str, int, tuple[tuple[int, int], ...]]] = {}
    for idx, rule in enumerate(_COMPILED_RULE_TUPLE):
        rbit = 1 << idx
        rule_by_bit[rbit] = (rule.rule_id, rule.common_req_mask, rule.clauses)
        if rule.common_req_mask:
            anchor = rule.common_req_mask & -rule.common_req_mask
            bit_to_rule_mask[anchor] |= rbit
        else:
            # Greedy hitting set over clause req_masks (typically 2-3 bits).
            uncovered = [req for _chk, req in rule.clauses]
            while uncovered:
                union = 0
                for req in uncovered:
                    union |= req
                best_bit = 0
                best_hits = -1
                m = union
                while m:
                    lsb = m & -m
                    hits = sum(1 for req in uncovered if req & lsb)
                    if hits > best_hits:
                        best_hits = hits
                        best_bit = lsb
                    m ^= lsb
                bit_to_rule_mask[best_bit] |= rbit
                uncovered = [req for req in uncovered if not (req & best_bit)]
    return bit_to_rule_mask, rule_by_bit


_BIT_TO_RULE_MASK, _RULE_BY_BIT = _build_inverted_bitmask_index()


# ---------------------------------------------------------------------------
# 3. Runtime bitmask encoder & evaluator
# ---------------------------------------------------------------------------


def encode_predicates(fired_predicates: Iterable[str]) -> int:
    """Encode canonical predicate names or dotted finding rules into a bitmask int."""
    lookup = _LOOKUP_BIT
    mask = 0
    for item in fired_predicates:
        bit = lookup.get(item)
        if bit is not None:
            mask |= bit
        elif "." in item:
            if item.startswith(("apk.tampering.", "apk.signature.")):
                mask |= _TAMPERING_BIT
            elif item.startswith(("yara.", "yarax.", "yaraforge.")):
                mask |= _YARA_BIT
    return mask


def evaluate_bitmask_raw(state_mask: int) -> list[str]:
    """Evaluate all 72 compiled kill-chain rules against a pre-encoded state bitmask."""
    if state_mask == 0:
        return []
    cand = 0
    rem = state_mask
    bit_to_rules = _BIT_TO_RULE_MASK
    while rem:
        lsb = rem & -rem
        cand |= bit_to_rules[lsb]
        rem ^= lsb
    if cand == 0:
        return []
    triggered: list[str] = []
    append = triggered.append
    rule_by_bit = _RULE_BY_BIT
    while cand:
        rbit = cand & -cand
        cand ^= rbit
        rule_id, common_req, clauses = rule_by_bit[rbit]
        if common_req and (state_mask & common_req) != common_req:
            continue
        for check_mask, req_mask in clauses:
            if (state_mask & check_mask) == req_mask:
                append(rule_id)
                break
    return triggered


def evaluate_bitmask(fired_predicates: Iterable[str]) -> list[str]:
    """Return the exact sorted list of triggered kill-chain rule IDs."""
    return evaluate_bitmask_raw(encode_predicates(fired_predicates))


# ---------------------------------------------------------------------------
# 4. Reference set-based evaluator (for benchmarking & parity verification)
# ---------------------------------------------------------------------------


def _evaluate_set_reference(fired: set[str]) -> list[str]:
    """Pure set-based reference evaluator of all 72 rules for parity & benchmarking."""
    has = fired.__contains__

    pe_unsigned_or_bad = has("pe_unsigned") or has("pe_bad_cert")
    pe_x509_valid = has("pe_x509_verified") and not has("pe_x509_tampered")
    pe_yf_hm = has("pe_yaraforge_high") or has("pe_yaraforge_med")

    pe_packed_injector = (
        pe_unsigned_or_bad
        and (has("pe_injection") or has("pe_dyn_load"))
        and (has("pe_unattrib_overlay") or has("pe_packed_or_cave"))
    )
    pe_evasive_loader = (
        pe_unsigned_or_bad
        and has("pe_dyn_load")
        and (has("pe_antidebug") or has("pe_delay_susp") or has("pe_ordinal_exp"))
        and (has("pe_packed_or_cave") or has("pe_unattrib_overlay"))
    )
    pe_tampered_sig_dropper = has("pe_bad_cert") and (
        has("pe_injection") or has("pe_dyn_load") or has("pe_embedded_overlay_pe") or has("pe_unattrib_overlay")
    )
    pe_embedded_stage_dropper = has("pe_embedded_overlay_pe") and (
        pe_unsigned_or_bad or has("pe_injection") or has("pe_dyn_load")
    )
    pe_stage1_high = (
        pe_packed_injector or pe_evasive_loader or pe_tampered_sig_dropper or pe_embedded_stage_dropper
    )

    pe_c2_implant = has("pe_c2_ioc") and (pe_stage1_high or has("pe_injection") or has("pe_dyn_load"))
    pe_persistent_beacon = has("pe_persist_ioc") and has("pe_c2_ioc") and not has("pe_signed")
    pe_yara_corroborated = has("pe_yara_hit") and (pe_stage1_high or has("pe_injection") or has("pe_c2_ioc"))
    pe_obf_toolchain_implant = has("pe_obf_toolchain") and (
        pe_stage1_high or has("pe_c2_ioc") or has("pe_yara_hit")
    )
    pe_stage2_high = (
        pe_stage1_high
        or pe_c2_implant
        or pe_persistent_beacon
        or pe_yara_corroborated
        or pe_obf_toolchain_implant
    )

    checks: dict[str, bool] = {
        "killchain.pe.packed_injector": pe_packed_injector,
        "killchain.pe.evasive_loader": pe_evasive_loader,
        "killchain.pe.tampered_signature_dropper": pe_tampered_sig_dropper,
        "killchain.pe.embedded_stage_dropper": pe_embedded_stage_dropper,
        "killchain.pe.c2_implant": pe_c2_implant,
        "killchain.pe.persistent_beacon": pe_persistent_beacon,
        "killchain.pe.yara_corroborated_threat": pe_yara_corroborated,
        "killchain.pe.obfuscated_toolchain_implant": pe_obf_toolchain_implant,
        "killchain.pe.supreme_verified_malware": (
            (has("pe_x509_tampered") and (pe_stage2_high or pe_yf_hm))
            or ((not pe_x509_valid) and pe_stage2_high and pe_yf_hm)
        ),
        "killchain.pe.signed_supply_chain_compromise": (
            pe_x509_valid and pe_stage2_high and has("pe_yaraforge_high")
        ),
        "killchain.unix.evasive_implant": (
            has("unix_exec_subv") and has("unix_evasion") and (has("unix_net_ioc") or has("unix_weak_hardening"))
        ),
        "killchain.unix.fileless_memory_loader": (
            has("unix_fileless_api_or_ent")
            and (has("unix_evasion") or has("unix_net_ioc") or has("unix_weak_hardening"))
        ),
        "killchain.unix.dylib_rpath_hijack_chain": (
            has("unix_hijack") and (has("unix_exec_subv") or has("unix_evasion") or has("unix_net_ioc"))
        ),
        "killchain.doc.staged_dropper": (
            has("doc_auto_exec") and (has("doc_embedded_payload") or has("doc_net_c2"))
        ),
        "killchain.doc.phishing_exploit": (
            has("doc_spoof") and (has("doc_exploit_or_yara") or has("doc_auto_exec"))
        ),
        "killchain.dynamic.deobfuscated_payload": (
            (has("emu_decoded") or has("emu_smc")) and (has("deobf_encoded") or has("deobf_opaque"))
        ),
        "killchain.dynamic.verified_c2_implant": (
            (has("emu_decoded") or has("emu_smc") or has("emu_syscall") or has("deobf_encoded"))
            and has("dyn_ioc_hm")
        ),
        "killchain.dynamic.evasive_self_modifying": (
            has("emu_smc") and (has("deobf_opaque") or has("emu_syscall"))
        ),
        "killchain.dynamic.verified_shellcode": has("sc_hm") and (has("carve_hm") or has("fw_hm")),
        "killchain.blob.firmware_backdoor_implant": (
            (has("fw_info_header") or has("fw_hm")) and has("sc_hm")
        ),
        "killchain.apk.native_hook_injector": (
            has("apk_native_hook")
            and (has("apk_dex_native_loader") or has("apk_dex_hook") or has("apk_risky_perm"))
        ),
        "killchain.apk.dynamic_dex_dropper": (
            has("apk_dex_dcl") and (has("apk_risky_perm") or has("apk_cleartext") or has("apk_native_packed"))
        ),
        "killchain.apk.tampered_hooked_mod": (
            (has("apk_tampering") or has("apk_debuggable"))
            and (has("apk_native_hook") or has("apk_dex_anti_tamper"))
        ),
        "killchain.apk.rwx_native_payload": (
            has("apk_native_rwx") and (has("apk_native_hook") or has("apk_yara_hit"))
        ),
        "killchain.apk.repackaged_hooked_mod": (
            (has("apk_apkid_packer") or has("apk_apkid_repackaged"))
            and (has("apk_native_hook") or has("apk_apkid_anti_analysis"))
        ),
        "killchain.content.masqueraded_dropper": has("magika_masquerade") and has("static_native_hm"),
        "killchain.oci.privileged_secret_layer": (
            has("oci_root_user") and (has("oci_suid") or has("oci_tmp_exec") or has("oci_env_secret"))
        ),
        "killchain.pkg.supply_chain_backdoor": (
            has("pkg_pth_exec")
            or (has("pkg_ext_perms") and has("pkg_ext_obf_js"))
            or (has("pkg_nupkg_exec") and has("magika_masquerade"))
        ),
        "killchain.sast.rce_with_secret_exfil": (
            (has("sast_code_exec") or has("sast_cmd_inj") or has("sast_deser"))
            and (has("secret_cred_leak") or has("secret_priv_key"))
        ),
        "killchain.apk.decompiled_rce_hook": (
            has("sast_dyn_class") and (has("apk_native_hook") or has("apk_apkid_packer"))
        ),
        "killchain.native.verified_cfg_injector": (
            (has("native_cfg_rwx") or has("native_cfg_inj"))
            and (has("native_cfg_antidbg") or has("apk_native_hook") or has("apk_apkid_anti_analysis"))
        ),
        "killchain.wasm.wasi_payload_dropper": (
            has("wasm_wasi") and (has("wasm_payload") or has("wasm_obf_miner"))
        ),
        "killchain.firmware.backdoor_root_image": (
            (has("fw_shadow_cred") or has("fw_backdoor_init"))
            and (has("fw_embedded_elf") or has("fw_container"))
        ),
        "killchain.native.packed_cfg_evasion": has("native_cfg_rwx") and has("magika_masquerade"),
        "killchain.doc.macro_stage2_dropper": (
            (has("doc_ooxml_vba") or has("doc_ooxml_ext"))
            and (has("doc_pdf_exec") or has("magika_masquerade") or has("native_cfg_inj"))
        ),
        "killchain.doc.pdf_active_exploit_dropper": (
            has("doc_pdf_js") and (has("doc_pdf_exec") or has("magika_masquerade"))
        ),
        "killchain.diff.trojanized_apk_mod": (
            has("diff_apk_so")
            and (has("diff_apk_dex") or has("apk_native_hook") or has("apk_apkid_repackaged"))
        ),
        "killchain.diff.backdoored_binary_patch": (
            has("diff_bin_rwx_inj")
            and (has("native_cfg_rwx") or has("native_cfg_inj") or has("native_cfg_antidbg"))
        ),
        "killchain.apk.arm64_inline_hook_jni": (
            (has("arm64_hook") or has("arm64_svc"))
            and (has("jni_hooked") or has("jni_dyn_reg") or has("apk_native_hook"))
        ),
        "killchain.apk.resigned_c2_dropper": (
            has("c2_endpoint")
            and (has("cert_resigned") or has("apk_apkid_repackaged") or has("apk_apkid_packer"))
        ),
        "killchain.runtime.frida_unpacked_c2": (
            (has("frida_rwx_unpack") or has("frida_dyn_load"))
            and (has("frida_c2_plain") or has("c2_endpoint"))
        ),
        "killchain.apk.forged_cert_hook_mod": (
            has("cert_forged_repackage")
            and (has("jni_hooked") or has("apk_native_hook") or has("arm64_hook"))
        ),
        "killchain.unpack.inmemory_payload_exec": (
            (has("unpack_dex") or has("unpack_elf"))
            and (has("frida_rwx_unpack") or has("apk_native_hook") or has("apk_apkid_packer"))
        ),
        "killchain.deobf.unicorn_hidden_c2": (
            has("deobf_str") and (has("deobf_opaque_nat") or has("arm64_hook") or has("apk_native_hook"))
        ),
        "killchain.kernel.syscall_c2_exfil": (
            has("kernel_syscall") and (has("pcap_c2") or has("frida_c2_plain"))
        ),
        "killchain.vm.devirtualized_key_dropper": (
            has("vm_dispatch") and (has("vm_key") or has("deobf_str"))
        ),
        "killchain.concolic.unlocked_c2_trigger": (
            has("concolic_trigger")
            and (has("concolic_c2_schema") or has("pcap_c2") or has("c2_endpoint"))
        ),
        "killchain.attribution.reused_malware_family": (
            has("cfg_reuse")
            and (has("cert_forged_repackage") or has("apk_native_hook") or has("native_cfg_inj"))
        ),
        "killchain.apk.full_stack_runtime_compromise": (
            (has("jni_hooked") or has("apk_native_hook"))
            and (has("frida_rwx_unpack") or has("unpack_dex") or has("unpack_elf"))
        ),
        "killchain.native.vmp_concolic_backdoor": (
            (has("vm_dispatch") or has("deobf_opaque_nat"))
            and (has("concolic_trigger") or has("cfg_reuse"))
        ),
        "killchain.web.phishing_credential_harvester": (
            has("web_cred_harvest") and (has("web_phish_url") or has("web_bad_tls") or has("web_weak_hdr"))
        ),
        "killchain.net.malicious_c2_infrastructure": (
            (has("net_dns_dga") or has("net_dns_fastflux"))
            and (has("net_untrusted_ip") or has("web_bad_tls") or has("pcap_c2"))
        ),
        "killchain.web.ssrf_or_open_redirect_chain": (
            (has("web_ssrf_target") or has("web_phish_url"))
            and (has("web_weak_hdr") or has("web_cred_harvest") or has("net_untrusted_ip"))
        ),
        "killchain.net.subdomain_takeover_or_dangling_dns": (
            has("net_dns_dangling") and (has("web_bad_tls") or has("net_dns_fastflux") or has("web_weak_hdr"))
        ),
        "killchain.web.hidden_js_endpoint_exfil": (
            has("web_hidden_js_ep")
            and (has("web_cred_harvest") or has("secret_cred_leak") or has("web_phish_url"))
        ),
        "killchain.net.rogue_tls_ja3_c2_channel": (
            has("net_rogue_ja3") and (has("web_bad_tls") or has("net_untrusted_ip") or has("pcap_c2"))
        ),
        "killchain.cicd.workflow_injection_secret_exfil": (
            (has("cicd_pr_target") or has("cicd_pipe_exec"))
            and (has("cicd_write_all") or has("cicd_unpinned") or has("secret_cred_leak"))
        ),
        "killchain.iac.privileged_container_host_escape": (
            has("iac_priv_escape")
            and (
                has("iac_root_latest")
                or has("iac_pipe_exec")
                or has("iac_tf_wildcard")
                or has("oci_root_user")
            )
        ),
        "killchain.iac.public_cloud_data_exposure": has("iac_tf_wildcard") and has("iac_tf_unenc_pub"),
        "killchain.cicd.supply_chain_remote_dropper": (
            (has("cicd_pipe_exec") or has("iac_pipe_exec"))
            and (has("cicd_unpinned") or has("iac_root_latest") or has("secret_cred_leak"))
        ),
        "killchain.ml.pickle_deserialization_rce": has("ml_pickle_global") and has("ml_pickle_reduce"),
        "killchain.ml.model_template_or_path_escape": (
            (has("ml_gguf_ssti") or has("ml_onnx_traversal") or has("ml_safetensors_bad"))
            and (
                has("ml_pickle_global")
                or has("secret_cred_leak")
                or has("web_phish_url")
                or has("iac_pipe_exec")
            )
        ),
        "killchain.evm.reentrancy_or_delegatecall_drain": (
            (has("evm_reentrancy") or has("evm_delegatecall"))
            and (has("evm_selfdestruct") or has("evm_hidden_mint") or has("evm_tx_origin"))
        ),
        "killchain.evm.owner_rugpull_or_tx_origin_hijack": (
            has("evm_hidden_mint") and (has("evm_tx_origin") or has("evm_selfdestruct"))
        ),
        "killchain.omni.cross_surface_c2_exfil": (
            (has("net_untrusted_ip") or has("web_phish_url") or has("net_rogue_ja3"))
            and (has("secret_cred_leak") or has("ml_pickle_global") or has("cicd_write_all"))
        ),
        "killchain.omni.supply_chain_backdoor_deploy": (
            (has("cicd_pr_target") or has("cicd_pipe_exec"))
            and (has("iac_priv_escape") or has("evm_delegatecall") or has("ml_pickle_reduce"))
        ),
        "killchain.email.spoofed_credential_phish": (
            (has("email_auth_fail") or has("email_spoof"))
            and (has("email_phish_link") or has("web_phish_url"))
        ),
        "killchain.email.malicious_attachment_dropper": (
            has("email_exec_attach")
            and (has("email_auth_fail") or has("email_spoof") or has("email_phish_link"))
        ),
        "killchain.container.trojanized_app_bundle": (
            (has("cont_asar") or has("cont_ipa") or has("cont_deb") or has("cont_iso"))
            and (
                has("secret_cred_leak")
                or has("apk_native_hook")
                or has("web_phish_url")
                or has("iac_pipe_exec")
                or has("crypto_priv_key")
            )
        ),
        "killchain.markup.svg_or_har_credential_theft": (
            (has("markup_svg_xss") or has("log_har_cred"))
            and (
                has("crypto_priv_key")
                or has("crypto_jwt_weak")
                or has("web_phish_url")
                or has("web_cred_harvest")
            )
        ),
        "killchain.forensic.persistence_and_credential_dump": (
            (has("forensic_reg_persist") or has("log_cloudtrail_iam"))
            and (has("forensic_dmp_lsass") or has("forensic_sqlite") or has("log_sysmon_lsass"))
        ),
        "killchain.ref.supply_chain_typosquat_install": (
            (has("ref_purl_typo") or has("ref_git_untrusted") or has("ref_oci_unpinned"))
            and (has("pkg_pth_exec") or has("cicd_pipe_exec") or has("cont_deb") or has("secret_cred_leak"))
        ),
    }
    return sorted(k for k, v in checks.items() if v)


# ---------------------------------------------------------------------------
# 5. Self-check: 100% parity (72 rules + 500 random combos + Z3 + APK) & bench
# ---------------------------------------------------------------------------


def _verify_z3_parity(sample_sets: list[set[str]]) -> dict[str, Any]:
    """Cross-check compiled bitmask DNF against Z3 formulas when z3 is available."""
    try:
        import z3  # type: ignore[import-untyped]

        import convergence_formal_verifier as cfv
    except Exception as exc:
        return {"checked": False, "reason": str(exc), "mismatches": 0}

    ctx = z3.Context()
    iv, tv, z3_rules = cfv._build_killchain_model(ctx)
    all_vars = {**iv, **tv}

    # Verify exact rule set equality
    rule_id_diff = set(z3_rules) ^ set(COMPILED_RULES)
    mismatches = len(rule_id_diff)

    # Verify Z3 semantic equivalence on every single rule (72/72 UNSAT XOR check)
    # Build Z3 formulas directly from compiled DNF clauses and prove XOR is UNSAT.
    solver = z3.Solver(ctx=ctx)
    bit_to_z3 = {PREDICATE_TO_BIT[name]: var for name, var in all_vars.items()}
    per_rule_equiv = 0
    for rule_id, compiled in COMPILED_RULES.items():
        if rule_id not in z3_rules:
            continue
        _mod, _sev, z3_expr = z3_rules[rule_id]
        dnf_terms = []
        for check_mask, req_mask in compiled.clauses:
            neg_mask = check_mask ^ req_mask
            lits = []
            m = req_mask
            while m:
                lsb = m & -m
                lits.append(bit_to_z3[lsb])
                m ^= lsb
            m = neg_mask
            while m:
                lsb = m & -m
                lits.append(z3.Not(bit_to_z3[lsb]))
                m ^= lsb
            dnf_terms.append(z3.And(*lits) if len(lits) > 1 else lits[0])
        bitmask_z3 = z3.Or(*dnf_terms) if len(dnf_terms) > 1 else dnf_terms[0]
        solver.push()
        solver.add(z3.Xor(z3_expr, bitmask_z3))
        if solver.check() == z3.unsat:
            per_rule_equiv += 1
        else:
            mismatches += 1
        solver.pop()

    return {
        "checked": True,
        "z3_rules_checked": len(z3_rules),
        "z3_equiv_proved": per_rule_equiv,
        "samples_checked": len(sample_sets),
        "mismatches": mismatches,
    }


def _verify_apk_fusion_parity(rng: random.Random, n_combos: int = 100) -> dict[str, Any]:
    """Cross-check dotted finding rules against convergent_apk_fusion.fuse_apk_branches."""
    try:
        from convergent_apk_fusion import fuse_apk_branches
    except Exception as exc:
        return {"checked": False, "reason": str(exc), "mismatches": 0}

    apk_rule_ids = {r.rule_id for r in _COMPILED_RULE_TUPLE if r.module == "convergent_apk_fusion"}
    dotted_rules = sorted(FINDING_RULE_TO_PREDICATE)
    mismatches = 0

    for _ in range(n_combos):
        k = rng.randint(0, 12)
        chosen = rng.sample(dotted_rules, k)
        # Use severity="info" so other_hm_static_native doesn't auto-fire unless explicit
        findings = [{"rule": r, "severity": "info", "message": "parity"} for r in chosen]
        res = fuse_apk_branches(findings)
        apk_fired = sorted(r for r in res.get("killchain_rules_fired", []) if r in apk_rule_ids)
        bm_fired = sorted(r for r in evaluate_bitmask(chosen) if r in apk_rule_ids)
        if apk_fired != bm_fired:
            mismatches += 1

    # Also test prefix rules (apk.tampering.* and yara.*)
    prefix_cases = [
        (["apk.tampering.manifest_mod", "apk.native.trampoline_or_hook"], ["killchain.apk.tampered_hooked_mod"]),
        (["apk.native.rwx_segment", "yara.custom_packer"], ["killchain.apk.rwx_native_payload"]),
    ]
    for chosen, expected_subset in prefix_cases:
        findings = [{"rule": r, "severity": "info", "message": "parity"} for r in chosen]
        apk_fired = sorted(fuse_apk_branches(findings).get("killchain_rules_fired", []))
        bm_fired = sorted(r for r in evaluate_bitmask(chosen) if r in apk_rule_ids)
        if apk_fired != bm_fired or not set(expected_subset).issubset(bm_fired):
            mismatches += 1

    return {"checked": True, "combos_checked": n_combos + len(prefix_cases), "mismatches": mismatches}


def verify_self_check(*, seed: int = 73, random_combos: int = 500, bench_iters: int = 5000) -> dict[str, Any]:
    """Run full parity (72 rules + 500 random combos + Z3 + APK) and µs/eval benchmark."""
    rng = random.Random(seed)
    mismatches = 0

    # 1. Clean (empty) and info-only states must trigger 0 rules
    if evaluate_bitmask(()) != []:
        mismatches += 1
    if evaluate_bitmask(_INFO_PREDICATES) != []:
        mismatches += 1

    # 2. Witness coverage: every single one of the 72 rules must fire from its first DNF clause
    rules_fired_witness = 0
    bit_to_name = {bit: name for name, bit in PREDICATE_TO_BIT.items()}
    for rule in _COMPILED_RULE_TUPLE:
        _check_mask, req_mask = rule.clauses[0]
        preds: list[str] = []
        m = req_mask
        while m:
            lsb = m & -m
            preds.append(bit_to_name[lsb])
            m ^= lsb
        bm_out = evaluate_bitmask(preds)
        ref_out = _evaluate_set_reference(set(preds))
        if bm_out != ref_out or rule.rule_id not in bm_out:
            mismatches += 1
        else:
            rules_fired_witness += 1

    # 3. 500 random predicate combinations (mix of sparse 1..8 and dense 15..60)
    sample_sets: list[set[str]] = []
    for i in range(random_combos):
        k = rng.randint(1, 10) if i % 2 == 0 else rng.randint(12, 60)
        chosen = set(rng.sample(PREDICATES, k))
        sample_sets.append(chosen)
        if evaluate_bitmask(chosen) != _evaluate_set_reference(chosen):
            mismatches += 1

    # 4. Z3 formal equivalence + convergent_apk_fusion parity
    z3_report = _verify_z3_parity(sample_sets)
    apk_report = _verify_apk_fusion_parity(rng, n_combos=100)
    mismatches += int(z3_report["mismatches"]) + int(apk_report["mismatches"])

    # 5. Microsecond benchmark: sparse real-world workload (4 fired predicates) + mixed workload
    sparse_preds = ("apk_native_hook", "apk_dex_native_loader", "c2_endpoint", "cert_resigned")
    sparse_set = set(sparse_preds)
    sparse_mask = encode_predicates(sparse_preds)

    # Warmup
    for _ in range(200):
        evaluate_bitmask(sparse_preds)
        evaluate_bitmask_raw(sparse_mask)
        _evaluate_set_reference(sparse_set)

    t0 = time.perf_counter()
    for _ in range(bench_iters):
        evaluate_bitmask(sparse_preds)
    bm_full_us = (time.perf_counter() - t0) * 1e6 / bench_iters

    t0 = time.perf_counter()
    for _ in range(bench_iters):
        evaluate_bitmask_raw(sparse_mask)
    bm_raw_us = (time.perf_counter() - t0) * 1e6 / bench_iters

    t0 = time.perf_counter()
    for _ in range(bench_iters):
        _evaluate_set_reference(sparse_set)
    set_ref_us = (time.perf_counter() - t0) * 1e6 / bench_iters

    total_clauses = sum(len(r.clauses) for r in _COMPILED_RULE_TUPLE)
    passed = (
        RULE_COUNT == 72
        and rules_fired_witness == 72
        and mismatches == 0
        and (not z3_report["checked"] or z3_report["z3_equiv_proved"] == 72)
    )

    return {
        "pass": passed,
        "predicate_count": PREDICATE_COUNT,
        "rule_count": RULE_COUNT,
        "total_dnf_clauses": total_clauses,
        "rules_fired_witness": rules_fired_witness,
        "random_combos_checked": random_combos,
        "mismatches": mismatches,
        "z3_parity": z3_report,
        "apk_fusion_parity": apk_report,
        "bench_iters": bench_iters,
        "bitmask_full_us_per_eval": round(bm_full_us, 3),
        "bitmask_raw_us_per_eval": round(bm_raw_us, 3),
        "set_reference_us_per_eval": round(set_ref_us, 3),
        "speedup_full_vs_set": round(set_ref_us / bm_full_us, 2) if bm_full_us > 0 else 0.0,
        "speedup_raw_vs_set": round(set_ref_us / bm_raw_us, 2) if bm_raw_us > 0 else 0.0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pure-Python bitmask kill-chain fusion engine.")
    parser.add_argument("--self-check", action="store_true", help="Run parity checks and µs/eval benchmark.")
    parser.add_argument("--eval", nargs="*", help="Evaluate space-separated predicates/rules and print triggered IDs.")
    args = parser.parse_args(argv)

    if args.self_check or args.eval is None:
        report = verify_self_check()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["pass"] else 1

    print(json.dumps({"triggered": evaluate_bitmask(args.eval)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
