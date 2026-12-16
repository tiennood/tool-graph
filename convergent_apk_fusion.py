"""convergent_apk_fusion.py -- zero-weight 5-branch Android APK kill-chain fusion.

Fuses independent findings from 5 Android analysis branches using pure Boolean
set-algebra corroboration (zero hand-tuned weights or numeric scores):
  1. manifest   -- apk.permission.risky, apk.exported.unprotected,
                   apk.debuggable, apk.cleartext_traffic
  2. dex        -- apk.dex.dynamic_code_loading, apk.dex.hooking_framework,
                   apk.dex.native_loader, apk.dex.anti_tamper_bypass
  3. native_so  -- apk.native.trampoline_or_hook, apk.native.rwx_segment,
                   apk.native.high_packing_ratio
  4. tampering  -- apk.tampering.*, apk.signature.*
  5. signatures -- yara.*, yarax.*, yaraforge.*, apk.native.yara_match

All 4 Stage 1-2 `killchain.apk.*` high-severity rules are formally verified
in Z3 SMT by `convergence_formal_verifier.py` (Soundness UNSAT, Monotonicity
UNSAT, Non-Vacuity SAT minimal witnesses, Authority Isolation).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from bitmask_fusion_engine import evaluate_bitmask
from models import Finding, FindingsDoc

__all__ = [
    "SCHEMA_VERSION",
    "fuse_apk_branches",
    "fuse_apk_findings_doc",
    "main",
]

SCHEMA_VERSION = "rewb.convergent_apk.v1"

_MAGIKA_RULE = "content.magika.executable_masquerade"
_TAMPERING_PREFIXES = ("apk.tampering.", "apk.signature.")
_YARA_PREFIXES = ("yara.", "yarax.", "yaraforge.")

_RULE_TO_BRANCH: dict[str, str] = {
    "apk.permission.risky": "manifest",
    "apk.exported.unprotected": "manifest",
    "apk.debuggable": "manifest",
    "apk.cleartext_traffic": "manifest",
    "apk.dex.dynamic_code_loading": "dex",
    "apk.dex.hooking_framework": "dex",
    "apk.dex.native_loader": "dex",
    "apk.dex.anti_tamper_bypass": "dex",
    "apk.native.trampoline_or_hook": "native_so",
    "apk.native.rwx_segment": "native_so",
    "apk.native.high_packing_ratio": "native_so",
    "apk.native.yara_match": "signatures",
    "apk.apkid.packer_or_protector": "apkid",
    "apk.apkid.repackaged_compiler": "apkid",
    "apk.apkid.anti_analysis": "apkid",
    "content.magika.executable_masquerade": "magika",
    "oci.config.root_user": "oci",
    "oci.layer.suid_binary": "oci",
    "oci.layer.tmp_executable": "oci",
    "oci.config.env_secret_or_pipe": "oci",
    "pkg.whl.pth_code_exec": "package",
    "pkg.ext.dangerous_permissions": "package",
    "pkg.ext.obfuscated_js": "package",
    "pkg.nupkg.install_script_exec": "package",
    "sast.opengrep.code_exec": "sast",
    "sast.opengrep.command_injection": "sast",
    "sast.opengrep.deserialization": "sast",
    "sast.opengrep.dynamic_class_loading": "sast",
    "secret.gitleaks.credential_leak": "secrets",
    "secret.gitleaks.private_key_material": "secrets",
    "native.cfg.rwx_loader_chain": "native_cfg",
    "native.cfg.process_injection_chain": "native_cfg",
    "native.cfg.anti_debug_trap": "native_cfg",
    "wasm.import.wasi_fs_or_net": "wasm",
    "wasm.data.embedded_binary_payload": "wasm",
    "wasm.code.obfuscated_or_miner": "wasm",
    "fw.fs.hardcoded_shadow_or_cred": "firmware",
    "fw.fs.backdoor_init_script": "firmware",
    "fw.fs.embedded_elf_binary": "firmware",
    "fw.fs.squashfs_or_uboot_image": "firmware",
    "doc.pdf.js_or_launch_action": "document",
    "doc.pdf.embedded_executable": "document",
    "doc.ooxml.external_template_injection": "document",
    "doc.ooxml.vba_macro_with_shell": "document",
    "diff.apk.injected_native_library": "diff",
    "diff.apk.dex_repackaged_delta": "diff",
    "diff.binary.added_rwx_or_injection_api": "diff",
    "apk.arm64.inline_hook_trampoline": "arm64_disasm",
    "apk.arm64.raw_syscall_evasion": "arm64_disasm",
    "apk.jni.dynamic_register_natives": "jni_bridge",
    "apk.jni.hooked_native_bridge": "jni_bridge",
    "apk.cert.debug_or_resigned": "cert_c2",
    "apk.cert.suspicious_self_signed_repackage": "cert_c2",
    "apk.c2.hardcoded_endpoint_or_webhook": "cert_c2",
    "runtime.frida.rwx_mprotect_or_unpack": "runtime_frida",
    "runtime.frida.dynamic_dex_or_so_load": "runtime_frida",
    "runtime.frida.c2_plaintext_endpoint": "runtime_frida",
    "runtime.unpack.inmemory_dex_carved": "runtime_unpack",
    "runtime.unpack.inmemory_elf_carved": "runtime_unpack",
    "native.deobf.encrypted_string_recovered": "unicorn_deobf",
    "native.deobf.opaque_predicate_detected": "unicorn_deobf",
    "kernel.syscall.raw_exec_or_ptrace": "kernel_pcap",
    "network.pcap.c2_sni_or_beacon": "kernel_pcap",
    "vm.devirt.dispatch_loop_detected": "vm_devirt",
    "vm.devirt.symbolic_key_recovered": "vm_devirt",
    "concolic.trigger.hidden_branch_unlocked": "concolic_c2",
    "concolic.c2.protocol_schema_inferred": "concolic_c2",
    "attribution.cfg.known_malware_function_reuse": "cfg_attribution",
    "web.url.phishing_or_homograph": "web_surface",
    "web.url.ssrf_or_internal_target": "web_surface",
    "web.http.weak_security_headers": "web_surface",
    "web.http.credential_harvester_or_obf_js": "web_surface",
    "web.tls.self_signed_or_expired": "web_surface",
    "web.crawl.hidden_js_endpoint": "web_surface",
    "net.ip.untrusted_public_c2_endpoint": "net_recon",
    "net.dns.tunneling_or_dga": "net_recon",
    "net.dns.fast_flux_or_missing_auth": "net_recon",
    "net.dns.dangling_cname_or_takeover": "net_recon",
    "net.tls.rogue_ja3_or_mismatched_sni": "net_recon",
    "cicd.gha.pull_request_target_injection": "iac_cicd",
    "cicd.gha.unpinned_third_party_action": "iac_cicd",
    "cicd.gha.broad_write_all_permissions": "iac_cicd",
    "cicd.gha.remote_script_pipe_exec": "iac_cicd",
    "iac.container.privileged_or_host_escape": "iac_cicd",
    "iac.container.root_user_or_latest_tag": "iac_cicd",
    "iac.container.remote_script_pipe_exec": "iac_cicd",
    "iac.tf.public_wildcard_ingress_or_iam": "iac_cicd",
    "iac.tf.unencrypted_storage_or_public_acl": "iac_cicd",
    "ml.pickle.dangerous_global_exec": "ml_model",
    "ml.pickle.reduce_or_build_gadget": "ml_model",
    "ml.gguf.jinja_ssti_template": "ml_model",
    "ml.onnx.external_data_path_traversal": "ml_model",
    "ml.safetensors.malformed_or_polyglot_header": "ml_model",
    "evm.sol.reentrancy_external_call_before_state": "smart_contract_evm",
    "evm.sol.delegatecall_untrusted_target": "smart_contract_evm",
    "evm.sol.tx_origin_auth_bypass": "smart_contract_evm",
    "evm.sol.selfdestruct_or_arbitrary_suicide": "smart_contract_evm",
    "evm.sol.hidden_mint_or_owner_drain": "smart_contract_evm",
    "email.auth.spf_dkim_dmarc_fail": "email_phishing",
    "email.header.display_name_or_replyto_spoof": "email_phishing",
    "email.body.phishing_link_or_homograph": "email_phishing",
    "email.attachment.executable_or_double_ext": "email_phishing",
    "container.asar.hidden_preload_or_exec": "recursive_container",
    "container.ipa.dangerous_entitlement_or_ats_bypass": "recursive_container",
    "container.deb.maintainer_script_exec": "recursive_container",
    "container.iso.executable_lure_dropper": "recursive_container",
    "markup.svg.script_or_event_xss": "declarative_text",
    "log.har.credential_or_bearer_leak": "declarative_text",
    "crypto.key.private_key_material": "declarative_text",
    "crypto.jwt.alg_none_or_weak_secret": "declarative_text",
    "log.cloudtrail.root_or_iam_escalation": "declarative_text",
    "log.sysmon.encoded_powershell_or_lsass": "declarative_text",
    "ref.purl.typosquat_or_malicious_pattern": "live_ref",
    "ref.git.untrusted_hook_or_repo_ref": "live_ref",
    "ref.oci.unpinned_latest_or_untrusted_registry": "live_ref",
    "forensic.sqlite.credential_or_c2_table": "forensic_binary",
    "forensic.reg.run_key_or_ifeo_persistence": "forensic_binary",
    "forensic.dmp.lsass_or_credential_dump": "forensic_binary",
}


def _active_branches_fast(rules: set[str]) -> list[str]:
    active: set[str] = set()
    lookup = _RULE_TO_BRANCH
    for r in rules:
        branch = lookup.get(r)
        if branch is not None:
            active.add(branch)
        elif r.startswith(_TAMPERING_PREFIXES):
            active.add("tampering")
        elif r.startswith(_YARA_PREFIXES):
            active.add("signatures")
    return sorted(active)


def _as_finding_dicts(source: Any) -> list[dict[str, Any]]:
    if source is None:
        return []
    if isinstance(source, FindingsDoc):
        return [f.model_dump() for f in source.findings]
    if isinstance(source, Mapping) and isinstance(source.get("findings"), list):
        return _as_finding_dicts(source["findings"])
    out: list[dict[str, Any]] = []
    if isinstance(source, Sequence) and not isinstance(source, (str, bytes, bytearray)):
        for item in source:
            if isinstance(item, Finding):
                out.append(item.model_dump())
            elif isinstance(item, Mapping):
                out.append(
                    {
                        "rule": str(item.get("rule") or item.get("rule_id") or ""),
                        "severity": str(item.get("severity") or "info"),
                        "message": str(item.get("message") or item.get("summary") or ""),
                        "evidence": dict(item["evidence"]) if isinstance(item.get("evidence"), Mapping) else {},
                    }
                )
    return out


def _dedup_findings(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        rule = str(item.get("rule") or "")
        msg = str(item.get("message") or "")
        if not rule:
            continue
        key = (rule, msg)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def fuse_apk_branches(
    findings: Sequence[Any] | Mapping[str, Any] | FindingsDoc | None = None,
    *,
    manifest: Any = None,
    dex: Any = None,
    native_so: Any = None,
    tampering: Any = None,
    signatures: Any = None,
) -> dict[str, Any]:
    """Corroborate 5 independent APK branches into deterministic killchain.apk.* findings."""
    started = time.perf_counter()

    merged: list[dict[str, Any]] = []
    for src in (findings, manifest, dex, native_so, tampering, signatures):
        merged.extend(_as_finding_dicts(src))
    upstream = _dedup_findings(merged)

    rules = {str(f.get("rule") or "") for f in upstream}

    # Fast-path 128-bit bitmask pre-filter: short-circuit in ~2 µs when 0 killchain rules fire.
    _other_hm = _MAGIKA_RULE in rules and any(
        str(f.get("severity") or "").lower() in ("high", "medium")
        and str(f.get("rule") or "") != _MAGIKA_RULE
        and not str(f.get("rule") or "").startswith("killchain.")
        for f in upstream
    )
    _bitmask_preds = rules | {"static_native_hm"} if _other_hm else rules
    if not evaluate_bitmask(_bitmask_preds):
        active_branches = _active_branches_fast(rules)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)
        return {
            "schema_version": SCHEMA_VERSION,
            "schema": SCHEMA_VERSION,
            "branches_active": active_branches,
            "branch_count": len(active_branches),
            "killchain_rules_fired": [],
            "findings": upstream,
            "elapsed_ms": elapsed_ms,
        }

    # Exact Boolean predicates across the 5 independent Android branches (0 weights).
    manifest_risky_perm = "apk.permission.risky" in rules
    manifest_exported = "apk.exported.unprotected" in rules
    manifest_debuggable = "apk.debuggable" in rules
    manifest_cleartext = "apk.cleartext_traffic" in rules

    dex_dynamic_code_loading = "apk.dex.dynamic_code_loading" in rules
    dex_hooking_framework = "apk.dex.hooking_framework" in rules
    dex_native_loader = "apk.dex.native_loader" in rules
    dex_anti_tamper_bypass = "apk.dex.anti_tamper_bypass" in rules

    native_trampoline_or_hook = "apk.native.trampoline_or_hook" in rules
    native_rwx_segment = "apk.native.rwx_segment" in rules
    native_high_packing = "apk.native.high_packing_ratio" in rules

    tampering_or_sig = any(r.startswith(("apk.tampering.", "apk.signature.")) for r in rules)
    sig_yara_match = (
        "apk.native.yara_match" in rules
        or any(r.startswith(("yara.", "yarax.", "yaraforge.")) for r in rules)
    )

    apkid_packer = "apk.apkid.packer_or_protector" in rules
    apkid_repackaged = "apk.apkid.repackaged_compiler" in rules
    apkid_anti_analysis = "apk.apkid.anti_analysis" in rules
    magika_masquerade = "content.magika.executable_masquerade" in rules
    other_hm_static_native = any(
        str(f.get("severity") or "").lower() in ("high", "medium")
        and str(f.get("rule") or "") != "content.magika.executable_masquerade"
        and not str(f.get("rule") or "").startswith("killchain.")
        for f in upstream
    )

    oci_root_user = "oci.config.root_user" in rules
    oci_suid = "oci.layer.suid_binary" in rules
    oci_tmp_exec = "oci.layer.tmp_executable" in rules
    oci_env_secret = "oci.config.env_secret_or_pipe" in rules

    pkg_pth_exec = "pkg.whl.pth_code_exec" in rules
    pkg_ext_perms = "pkg.ext.dangerous_permissions" in rules
    pkg_ext_obf_js = "pkg.ext.obfuscated_js" in rules
    pkg_nupkg_exec = "pkg.nupkg.install_script_exec" in rules

    sast_code_exec = "sast.opengrep.code_exec" in rules
    sast_cmd_inj = "sast.opengrep.command_injection" in rules
    sast_deser = "sast.opengrep.deserialization" in rules
    sast_dyn_class = "sast.opengrep.dynamic_class_loading" in rules
    secret_cred_leak = "secret.gitleaks.credential_leak" in rules
    secret_priv_key = "secret.gitleaks.private_key_material" in rules

    native_cfg_rwx = "native.cfg.rwx_loader_chain" in rules
    native_cfg_inj = "native.cfg.process_injection_chain" in rules
    native_cfg_antidbg = "native.cfg.anti_debug_trap" in rules
    wasm_wasi = "wasm.import.wasi_fs_or_net" in rules
    wasm_payload = "wasm.data.embedded_binary_payload" in rules
    wasm_obf_miner = "wasm.code.obfuscated_or_miner" in rules

    fw_shadow_cred = "fw.fs.hardcoded_shadow_or_cred" in rules
    fw_backdoor_init = "fw.fs.backdoor_init_script" in rules
    fw_embedded_elf = "fw.fs.embedded_elf_binary" in rules
    fw_container = "fw.fs.squashfs_or_uboot_image" in rules

    doc_pdf_js = "doc.pdf.js_or_launch_action" in rules
    doc_pdf_exec = "doc.pdf.embedded_executable" in rules
    doc_ooxml_ext = "doc.ooxml.external_template_injection" in rules
    doc_ooxml_vba = "doc.ooxml.vba_macro_with_shell" in rules

    diff_apk_so = "diff.apk.injected_native_library" in rules
    diff_apk_dex = "diff.apk.dex_repackaged_delta" in rules
    diff_bin_rwx_inj = "diff.binary.added_rwx_or_injection_api" in rules

    arm64_hook = "apk.arm64.inline_hook_trampoline" in rules
    arm64_svc = "apk.arm64.raw_syscall_evasion" in rules
    jni_dyn_reg = "apk.jni.dynamic_register_natives" in rules
    jni_hooked = "apk.jni.hooked_native_bridge" in rules
    cert_resigned = "apk.cert.debug_or_resigned" in rules
    cert_forged_repackage = "apk.cert.suspicious_self_signed_repackage" in rules
    c2_endpoint = "apk.c2.hardcoded_endpoint_or_webhook" in rules
    frida_rwx_unpack = "runtime.frida.rwx_mprotect_or_unpack" in rules
    frida_dyn_load = "runtime.frida.dynamic_dex_or_so_load" in rules
    frida_c2_plain = "runtime.frida.c2_plaintext_endpoint" in rules
    unpack_dex = "runtime.unpack.inmemory_dex_carved" in rules
    unpack_elf = "runtime.unpack.inmemory_elf_carved" in rules
    deobf_str = "native.deobf.encrypted_string_recovered" in rules
    deobf_opaque = "native.deobf.opaque_predicate_detected" in rules
    kernel_syscall = "kernel.syscall.raw_exec_or_ptrace" in rules
    pcap_c2 = "network.pcap.c2_sni_or_beacon" in rules
    vm_dispatch = "vm.devirt.dispatch_loop_detected" in rules
    vm_key = "vm.devirt.symbolic_key_recovered" in rules
    concolic_trigger = "concolic.trigger.hidden_branch_unlocked" in rules
    concolic_c2_schema = "concolic.c2.protocol_schema_inferred" in rules
    cfg_reuse = "attribution.cfg.known_malware_function_reuse" in rules
    web_phish_url = "web.url.phishing_or_homograph" in rules
    web_ssrf_target = "web.url.ssrf_or_internal_target" in rules
    web_weak_hdr = "web.http.weak_security_headers" in rules
    web_cred_harvest = "web.http.credential_harvester_or_obf_js" in rules
    web_bad_tls = "web.tls.self_signed_or_expired" in rules
    web_hidden_js_ep = "web.crawl.hidden_js_endpoint" in rules
    net_untrusted_ip = "net.ip.untrusted_public_c2_endpoint" in rules
    net_dns_dga = "net.dns.tunneling_or_dga" in rules
    net_dns_fastflux = "net.dns.fast_flux_or_missing_auth" in rules
    net_dns_dangling = "net.dns.dangling_cname_or_takeover" in rules
    net_rogue_ja3 = "net.tls.rogue_ja3_or_mismatched_sni" in rules
    cicd_pr_target = "cicd.gha.pull_request_target_injection" in rules
    cicd_unpinned = "cicd.gha.unpinned_third_party_action" in rules
    cicd_write_all = "cicd.gha.broad_write_all_permissions" in rules
    cicd_pipe_exec = "cicd.gha.remote_script_pipe_exec" in rules
    iac_priv_escape = "iac.container.privileged_or_host_escape" in rules
    iac_root_latest = "iac.container.root_user_or_latest_tag" in rules
    iac_pipe_exec = "iac.container.remote_script_pipe_exec" in rules
    iac_tf_wildcard = "iac.tf.public_wildcard_ingress_or_iam" in rules
    iac_tf_unenc_pub = "iac.tf.unencrypted_storage_or_public_acl" in rules
    ml_pickle_global = "ml.pickle.dangerous_global_exec" in rules
    ml_pickle_reduce = "ml.pickle.reduce_or_build_gadget" in rules
    ml_gguf_ssti = "ml.gguf.jinja_ssti_template" in rules
    ml_onnx_traversal = "ml.onnx.external_data_path_traversal" in rules
    ml_safetensors_bad = "ml.safetensors.malformed_or_polyglot_header" in rules
    evm_reentrancy = "evm.sol.reentrancy_external_call_before_state" in rules
    evm_delegatecall = "evm.sol.delegatecall_untrusted_target" in rules
    evm_tx_origin = "evm.sol.tx_origin_auth_bypass" in rules
    evm_selfdestruct = "evm.sol.selfdestruct_or_arbitrary_suicide" in rules
    evm_hidden_mint = "evm.sol.hidden_mint_or_owner_drain" in rules
    email_auth_fail = "email.auth.spf_dkim_dmarc_fail" in rules
    email_spoof = "email.header.display_name_or_replyto_spoof" in rules
    email_phish_link = "email.body.phishing_link_or_homograph" in rules
    email_exec_attach = "email.attachment.executable_or_double_ext" in rules
    cont_asar = "container.asar.hidden_preload_or_exec" in rules
    cont_ipa = "container.ipa.dangerous_entitlement_or_ats_bypass" in rules
    cont_deb = "container.deb.maintainer_script_exec" in rules
    cont_iso = "container.iso.executable_lure_dropper" in rules
    markup_svg_xss = "markup.svg.script_or_event_xss" in rules
    log_har_cred = "log.har.credential_or_bearer_leak" in rules
    crypto_priv_key = "crypto.key.private_key_material" in rules
    crypto_jwt_weak = "crypto.jwt.alg_none_or_weak_secret" in rules
    log_cloudtrail_iam = "log.cloudtrail.root_or_iam_escalation" in rules
    log_sysmon_lsass = "log.sysmon.encoded_powershell_or_lsass" in rules
    ref_purl_typo = "ref.purl.typosquat_or_malicious_pattern" in rules
    ref_git_untrusted = "ref.git.untrusted_hook_or_repo_ref" in rules
    ref_oci_unpinned = "ref.oci.unpinned_latest_or_untrusted_registry" in rules
    forensic_sqlite = "forensic.sqlite.credential_or_c2_table" in rules
    forensic_reg_persist = "forensic.reg.run_key_or_ifeo_persistence" in rules
    forensic_dmp_lsass = "forensic.dmp.lsass_or_credential_dump" in rules

    branches_active: list[str] = []
    if manifest_risky_perm or manifest_exported or manifest_debuggable or manifest_cleartext:
        branches_active.append("manifest")
    if dex_dynamic_code_loading or dex_hooking_framework or dex_native_loader or dex_anti_tamper_bypass:
        branches_active.append("dex")
    if native_trampoline_or_hook or native_rwx_segment or native_high_packing:
        branches_active.append("native_so")
    if tampering_or_sig:
        branches_active.append("tampering")
    if sig_yara_match:
        branches_active.append("signatures")
    if apkid_packer or apkid_repackaged or apkid_anti_analysis:
        branches_active.append("apkid")
    if magika_masquerade:
        branches_active.append("magika")
    if oci_root_user or oci_suid or oci_tmp_exec or oci_env_secret:
        branches_active.append("oci")
    if pkg_pth_exec or pkg_ext_perms or pkg_ext_obf_js or pkg_nupkg_exec:
        branches_active.append("package")
    if sast_code_exec or sast_cmd_inj or sast_deser or sast_dyn_class:
        branches_active.append("sast")
    if secret_cred_leak or secret_priv_key:
        branches_active.append("secrets")
    if native_cfg_rwx or native_cfg_inj or native_cfg_antidbg:
        branches_active.append("native_cfg")
    if wasm_wasi or wasm_payload or wasm_obf_miner:
        branches_active.append("wasm")
    if fw_shadow_cred or fw_backdoor_init or fw_embedded_elf or fw_container:
        branches_active.append("firmware")
    if doc_pdf_js or doc_pdf_exec or doc_ooxml_ext or doc_ooxml_vba:
        branches_active.append("document")
    if diff_apk_so or diff_apk_dex or diff_bin_rwx_inj:
        branches_active.append("diff")
    if arm64_hook or arm64_svc:
        branches_active.append("arm64_disasm")
    if jni_dyn_reg or jni_hooked:
        branches_active.append("jni_bridge")
    if cert_resigned or cert_forged_repackage or c2_endpoint:
        branches_active.append("cert_c2")
    if frida_rwx_unpack or frida_dyn_load or frida_c2_plain:
        branches_active.append("runtime_frida")
    if unpack_dex or unpack_elf:
        branches_active.append("runtime_unpack")
    if deobf_str or deobf_opaque:
        branches_active.append("unicorn_deobf")
    if kernel_syscall or pcap_c2:
        branches_active.append("kernel_pcap")
    if vm_dispatch or vm_key:
        branches_active.append("vm_devirt")
    if concolic_trigger or concolic_c2_schema:
        branches_active.append("concolic_c2")
    if cfg_reuse:
        branches_active.append("cfg_attribution")
    if web_phish_url or web_ssrf_target or web_weak_hdr or web_cred_harvest or web_bad_tls or web_hidden_js_ep:
        branches_active.append("web_surface")
    if net_untrusted_ip or net_dns_dga or net_dns_fastflux or net_dns_dangling or net_rogue_ja3:
        branches_active.append("net_recon")
    if (
        cicd_pr_target
        or cicd_unpinned
        or cicd_write_all
        or cicd_pipe_exec
        or iac_priv_escape
        or iac_root_latest
        or iac_pipe_exec
        or iac_tf_wildcard
        or iac_tf_unenc_pub
    ):
        branches_active.append("iac_cicd")
    if ml_pickle_global or ml_pickle_reduce or ml_gguf_ssti or ml_onnx_traversal or ml_safetensors_bad:
        branches_active.append("ml_model")
    if evm_reentrancy or evm_delegatecall or evm_tx_origin or evm_selfdestruct or evm_hidden_mint:
        branches_active.append("smart_contract_evm")
    if email_auth_fail or email_spoof or email_phish_link or email_exec_attach:
        branches_active.append("email_phishing")
    if cont_asar or cont_ipa or cont_deb or cont_iso:
        branches_active.append("recursive_container")
    if (
        markup_svg_xss
        or log_har_cred
        or crypto_priv_key
        or crypto_jwt_weak
        or log_cloudtrail_iam
        or log_sysmon_lsass
    ):
        branches_active.append("declarative_text")
    if ref_purl_typo or ref_git_untrusted or ref_oci_unpinned:
        branches_active.append("live_ref")
    if forensic_sqlite or forensic_reg_persist or forensic_dmp_lsass:
        branches_active.append("forensic_binary")

    corroborated: list[dict[str, Any]] = []

    # Rule 1: killchain.apk.native_hook_injector (T1574, T1055)
    if native_trampoline_or_hook and (dex_native_loader or dex_hooking_framework or manifest_risky_perm):
        triggers = ["apk.native.trampoline_or_hook"]
        branches = ["native_so"]
        if dex_native_loader:
            triggers.append("apk.dex.native_loader")
            branches.append("dex")
        if dex_hooking_framework:
            triggers.append("apk.dex.hooking_framework")
            if "dex" not in branches:
                branches.append("dex")
        if manifest_risky_perm:
            triggers.append("apk.permission.risky")
            branches.append("manifest")
        corroborated.append(
            {
                "rule": "killchain.apk.native_hook_injector",
                "severity": "high",
                "message": "Native .so hook/trampoline corroborated by DEX loader/hook or risky permissions",
                "evidence": {
                    "mitre": ["T1574", "T1055"],
                    "corroborated_branches": sorted(branches),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 2: killchain.apk.dynamic_dex_dropper (T1407)
    if dex_dynamic_code_loading and (manifest_risky_perm or manifest_cleartext or native_high_packing):
        triggers = ["apk.dex.dynamic_code_loading"]
        branches = ["dex"]
        if manifest_risky_perm:
            triggers.append("apk.permission.risky")
            branches.append("manifest")
        if manifest_cleartext:
            triggers.append("apk.cleartext_traffic")
            if "manifest" not in branches:
                branches.append("manifest")
        if native_high_packing:
            triggers.append("apk.native.high_packing_ratio")
            branches.append("native_so")
        corroborated.append(
            {
                "rule": "killchain.apk.dynamic_dex_dropper",
                "severity": "high",
                "message": "Dynamic DEX code loading corroborated by network/permission or packed native payload",
                "evidence": {
                    "mitre": ["T1407"],
                    "corroborated_branches": sorted(branches),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 3: killchain.apk.tampered_hooked_mod (T1542)
    if (tampering_or_sig or manifest_debuggable) and (native_trampoline_or_hook or dex_anti_tamper_bypass):
        triggers = []
        branches = []
        if tampering_or_sig:
            triggers.extend(sorted(r for r in rules if r.startswith(("apk.tampering.", "apk.signature."))))
            branches.append("tampering")
        if manifest_debuggable:
            triggers.append("apk.debuggable")
            branches.append("manifest")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if dex_anti_tamper_bypass:
            triggers.append("apk.dex.anti_tamper_bypass")
            branches.append("dex")
        corroborated.append(
            {
                "rule": "killchain.apk.tampered_hooked_mod",
                "severity": "high",
                "message": "Tampered/debuggable APK corroborated by native trampoline or anti-tamper bypass",
                "evidence": {
                    "mitre": ["T1542"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(set(triggers)),
                },
            }
        )

    # Rule 4: killchain.apk.rwx_native_payload (T1055)
    if native_rwx_segment and (native_trampoline_or_hook or sig_yara_match):
        triggers = ["apk.native.rwx_segment"]
        branches = ["native_so"]
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
        if sig_yara_match:
            yara_hits = sorted(
                r for r in rules if r == "apk.native.yara_match" or r.startswith(("yara.", "yarax.", "yaraforge."))
            )
            triggers.extend(yara_hits[:4])
            branches.append("signatures")
        corroborated.append(
            {
                "rule": "killchain.apk.rwx_native_payload",
                "severity": "high",
                "message": "Writable+executable ELF PT_LOAD segment corroborated by hook/trampoline or YARA hit",
                "evidence": {
                    "mitre": ["T1055"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(set(triggers)),
                },
            }
        )

    # Rule 5: killchain.apk.repackaged_hooked_mod (T1574, T1027)
    if (apkid_packer or apkid_repackaged) and (native_trampoline_or_hook or apkid_anti_analysis):
        triggers = []
        branches = ["apkid"]
        if apkid_packer:
            triggers.append("apk.apkid.packer_or_protector")
        if apkid_repackaged:
            triggers.append("apk.apkid.repackaged_compiler")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if apkid_anti_analysis:
            triggers.append("apk.apkid.anti_analysis")
        corroborated.append(
            {
                "rule": "killchain.apk.repackaged_hooked_mod",
                "severity": "high",
                "message": "APKiD packer/repackaged compiler corroborated by native hook/trampoline or anti-analysis",
                "evidence": {
                    "mitre": ["T1574", "T1027"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(set(triggers)),
                },
            }
        )

    # Rule 6: killchain.content.masqueraded_dropper (T1036.007, T1204)
    if magika_masquerade and other_hm_static_native:
        other_rules = sorted(
            {
                str(f.get("rule") or "")
                for f in upstream
                if str(f.get("severity") or "").lower() in ("high", "medium")
                and str(f.get("rule") or "") != "content.magika.executable_masquerade"
                and not str(f.get("rule") or "").startswith("killchain.")
            }
        )
        corroborated.append(
            {
                "rule": "killchain.content.masqueraded_dropper",
                "severity": "high",
                "message": "Magika executable masquerade corroborated by high/medium static or native finding",
                "evidence": {
                    "mitre": ["T1036.007", "T1204"],
                    "corroborated_branches": sorted(set(branches_active) | {"magika"}),
                    "trigger_rules": ["content.magika.executable_masquerade", *other_rules[:4]],
                },
            }
        )

    # Rule 7: killchain.oci.privileged_secret_layer (T1611, T1552)
    if oci_root_user and (oci_suid or oci_tmp_exec or oci_env_secret):
        triggers = ["oci.config.root_user"]
        if oci_suid:
            triggers.append("oci.layer.suid_binary")
        if oci_tmp_exec:
            triggers.append("oci.layer.tmp_executable")
        if oci_env_secret:
            triggers.append("oci.config.env_secret_or_pipe")
        corroborated.append(
            {
                "rule": "killchain.oci.privileged_secret_layer",
                "severity": "high",
                "message": "Root OCI container corroborated by SUID binary, /tmp executable, or env secret/pipe",
                "evidence": {
                    "mitre": ["T1611", "T1552"],
                    "corroborated_branches": ["oci"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 8: killchain.pkg.supply_chain_backdoor (T1195.002, T1059)
    if pkg_pth_exec or (pkg_ext_perms and pkg_ext_obf_js) or (pkg_nupkg_exec and magika_masquerade):
        triggers = []
        branches = ["package"]
        if pkg_pth_exec:
            triggers.append("pkg.whl.pth_code_exec")
        if pkg_ext_perms and pkg_ext_obf_js:
            triggers.extend(["pkg.ext.dangerous_permissions", "pkg.ext.obfuscated_js"])
        if pkg_nupkg_exec and magika_masquerade:
            triggers.extend(["pkg.nupkg.install_script_exec", "content.magika.executable_masquerade"])
            branches.append("magika")
        corroborated.append(
            {
                "rule": "killchain.pkg.supply_chain_backdoor",
                "severity": "high",
                "message": "Package supply-chain backdoor via .pth auto-exec, over-privileged obfuscated extension, or masqueraded install script",
                "evidence": {
                    "mitre": ["T1195.002", "T1059"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(set(triggers)),
                },
            }
        )

    # Rule 9: killchain.sast.rce_with_secret_exfil (T1059, T1552)
    if (sast_code_exec or sast_cmd_inj or sast_deser) and (secret_cred_leak or secret_priv_key):
        triggers = []
        if sast_code_exec:
            triggers.append("sast.opengrep.code_exec")
        if sast_cmd_inj:
            triggers.append("sast.opengrep.command_injection")
        if sast_deser:
            triggers.append("sast.opengrep.deserialization")
        if secret_cred_leak:
            triggers.append("secret.gitleaks.credential_leak")
        if secret_priv_key:
            triggers.append("secret.gitleaks.private_key_material")
        corroborated.append(
            {
                "rule": "killchain.sast.rce_with_secret_exfil",
                "severity": "high",
                "message": "OpenGrep AST RCE/deserialization sink corroborated by Gitleaks secret/key leak",
                "evidence": {
                    "mitre": ["T1059", "T1552"],
                    "corroborated_branches": ["sast", "secrets"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 10: killchain.apk.decompiled_rce_hook (T1574, T1406)
    if sast_dyn_class and (native_trampoline_or_hook or apkid_packer):
        triggers = ["sast.opengrep.dynamic_class_loading"]
        branches = ["sast"]
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if apkid_packer:
            triggers.append("apk.apkid.packer_or_protector")
            branches.append("apkid")
        corroborated.append(
            {
                "rule": "killchain.apk.decompiled_rce_hook",
                "severity": "high",
                "message": "AST dynamic class loading corroborated by native hook/trampoline or APKiD packer",
                "evidence": {
                    "mitre": ["T1574", "T1406"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 11: killchain.native.verified_cfg_injector (T1055)
    if (native_cfg_rwx or native_cfg_inj) and (
        native_cfg_antidbg or native_trampoline_or_hook or apkid_anti_analysis
    ):
        triggers = []
        branches = ["native_cfg"]
        if native_cfg_rwx:
            triggers.append("native.cfg.rwx_loader_chain")
        if native_cfg_inj:
            triggers.append("native.cfg.process_injection_chain")
        if native_cfg_antidbg:
            triggers.append("native.cfg.anti_debug_trap")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if apkid_anti_analysis:
            triggers.append("apk.apkid.anti_analysis")
            branches.append("apkid")
        corroborated.append(
            {
                "rule": "killchain.native.verified_cfg_injector",
                "severity": "high",
                "message": "Native CFG RWX/injection chain corroborated by anti-debug trap or hook/anti-analysis",
                "evidence": {
                    "mitre": ["T1055"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 12: killchain.wasm.wasi_payload_dropper (T1027, T1105)
    if wasm_wasi and (wasm_payload or wasm_obf_miner):
        triggers = ["wasm.import.wasi_fs_or_net"]
        if wasm_payload:
            triggers.append("wasm.data.embedded_binary_payload")
        if wasm_obf_miner:
            triggers.append("wasm.code.obfuscated_or_miner")
        corroborated.append(
            {
                "rule": "killchain.wasm.wasi_payload_dropper",
                "severity": "high",
                "message": "WASM WASI filesystem/network import corroborated by embedded binary payload or obfuscated miner",
                "evidence": {
                    "mitre": ["T1027", "T1105"],
                    "corroborated_branches": ["wasm"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 13: killchain.firmware.backdoor_root_image (T1542, T1078)
    if (fw_shadow_cred or fw_backdoor_init) and (fw_embedded_elf or fw_container):
        triggers = []
        if fw_shadow_cred:
            triggers.append("fw.fs.hardcoded_shadow_or_cred")
        if fw_backdoor_init:
            triggers.append("fw.fs.backdoor_init_script")
        if fw_embedded_elf:
            triggers.append("fw.fs.embedded_elf_binary")
        if fw_container:
            triggers.append("fw.fs.squashfs_or_uboot_image")
        corroborated.append(
            {
                "rule": "killchain.firmware.backdoor_root_image",
                "severity": "high",
                "message": "Firmware image corroborated by hardcoded root credential or init backdoor script",
                "evidence": {
                    "mitre": ["T1542", "T1078"],
                    "corroborated_branches": ["firmware"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 14: killchain.native.packed_cfg_evasion (T1027, T1055)
    if native_cfg_rwx and magika_masquerade:
        corroborated.append(
            {
                "rule": "killchain.native.packed_cfg_evasion",
                "severity": "high",
                "message": "Native CFG RWX loader chain corroborated by Magika executable masquerade",
                "evidence": {
                    "mitre": ["T1027", "T1055"],
                    "corroborated_branches": ["magika", "native_cfg"],
                    "trigger_rules": ["content.magika.executable_masquerade", "native.cfg.rwx_loader_chain"],
                },
            }
        )

    # Rule 15: killchain.doc.macro_stage2_dropper (T1566.001, T1059)
    if (doc_ooxml_vba or doc_ooxml_ext) and (doc_pdf_exec or magika_masquerade or native_cfg_inj):
        triggers = []
        branches = ["document"]
        if doc_ooxml_vba:
            triggers.append("doc.ooxml.vba_macro_with_shell")
        if doc_ooxml_ext:
            triggers.append("doc.ooxml.external_template_injection")
        if doc_pdf_exec:
            triggers.append("doc.pdf.embedded_executable")
        if magika_masquerade:
            triggers.append("content.magika.executable_masquerade")
            branches.append("magika")
        if native_cfg_inj:
            triggers.append("native.cfg.process_injection_chain")
            branches.append("native_cfg")
        corroborated.append(
            {
                "rule": "killchain.doc.macro_stage2_dropper",
                "severity": "high",
                "message": "OOXML macro/remote template corroborated by stage-2 executable payload or injection chain",
                "evidence": {
                    "mitre": ["T1566.001", "T1059"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 16: killchain.doc.pdf_active_exploit_dropper (T1204.002, T1027)
    if doc_pdf_js and (doc_pdf_exec or magika_masquerade):
        triggers = ["doc.pdf.js_or_launch_action"]
        branches = ["document"]
        if doc_pdf_exec:
            triggers.append("doc.pdf.embedded_executable")
        if magika_masquerade:
            triggers.append("content.magika.executable_masquerade")
            branches.append("magika")
        corroborated.append(
            {
                "rule": "killchain.doc.pdf_active_exploit_dropper",
                "severity": "high",
                "message": "PDF JavaScript/launch action corroborated by embedded executable or Magika masquerade",
                "evidence": {
                    "mitre": ["T1204.002", "T1027"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 17: killchain.diff.trojanized_apk_mod (T1195.002, T1574)
    if diff_apk_so and (diff_apk_dex or native_trampoline_or_hook or apkid_repackaged):
        triggers = ["diff.apk.injected_native_library"]
        branches = ["diff"]
        if diff_apk_dex:
            triggers.append("diff.apk.dex_repackaged_delta")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if apkid_repackaged:
            triggers.append("apk.apkid.repackaged_compiler")
            branches.append("apkid")
        corroborated.append(
            {
                "rule": "killchain.diff.trojanized_apk_mod",
                "severity": "high",
                "message": "Injected native library in APK patch diff corroborated by DEX repackaging or hook",
                "evidence": {
                    "mitre": ["T1195.002", "T1574"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 18: killchain.diff.backdoored_binary_patch (T1554)
    if diff_bin_rwx_inj and (native_cfg_rwx or native_cfg_inj or native_cfg_antidbg):
        triggers = ["diff.binary.added_rwx_or_injection_api"]
        if native_cfg_rwx:
            triggers.append("native.cfg.rwx_loader_chain")
        if native_cfg_inj:
            triggers.append("native.cfg.process_injection_chain")
        if native_cfg_antidbg:
            triggers.append("native.cfg.anti_debug_trap")
        corroborated.append(
            {
                "rule": "killchain.diff.backdoored_binary_patch",
                "severity": "high",
                "message": "Binary patch diff adding RWX/injection API corroborated by native CFG chain",
                "evidence": {
                    "mitre": ["T1554"],
                    "corroborated_branches": ["diff", "native_cfg"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 19: killchain.apk.arm64_inline_hook_jni (T1574, T1106)
    if (arm64_hook or arm64_svc) and (jni_hooked or jni_dyn_reg or native_trampoline_or_hook):
        triggers = []
        branches = ["arm64_disasm"]
        if arm64_hook:
            triggers.append("apk.arm64.inline_hook_trampoline")
        if arm64_svc:
            triggers.append("apk.arm64.raw_syscall_evasion")
        if jni_hooked:
            triggers.append("apk.jni.hooked_native_bridge")
            branches.append("jni_bridge")
        if jni_dyn_reg:
            triggers.append("apk.jni.dynamic_register_natives")
            if "jni_bridge" not in branches:
                branches.append("jni_bridge")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        corroborated.append(
            {
                "rule": "killchain.apk.arm64_inline_hook_jni",
                "severity": "high",
                "message": "ARM64 inline hook/raw syscall in .so corroborated by dynamic/hooked JNI bridge",
                "evidence": {
                    "mitre": ["T1574", "T1106"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 20: killchain.apk.resigned_c2_dropper (T1071, T1553)
    if c2_endpoint and (cert_resigned or apkid_repackaged or apkid_packer):
        triggers = ["apk.c2.hardcoded_endpoint_or_webhook"]
        branches = ["cert_c2"]
        if cert_resigned:
            triggers.append("apk.cert.debug_or_resigned")
        if apkid_repackaged:
            triggers.append("apk.apkid.repackaged_compiler")
            branches.append("apkid")
        if apkid_packer:
            triggers.append("apk.apkid.packer_or_protector")
            if "apkid" not in branches:
                branches.append("apkid")
        corroborated.append(
            {
                "rule": "killchain.apk.resigned_c2_dropper",
                "severity": "high",
                "message": "Hardcoded C2/webhook endpoint corroborated by debug/resigned cert or APKiD repackaging",
                "evidence": {
                    "mitre": ["T1071", "T1553"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 21: killchain.runtime.frida_unpacked_c2 (T1027.002, T1071)
    if (frida_rwx_unpack or frida_dyn_load) and (frida_c2_plain or c2_endpoint):
        triggers = []
        branches = ["runtime_frida"]
        if frida_rwx_unpack:
            triggers.append("runtime.frida.rwx_mprotect_or_unpack")
        if frida_dyn_load:
            triggers.append("runtime.frida.dynamic_dex_or_so_load")
        if frida_c2_plain:
            triggers.append("runtime.frida.c2_plaintext_endpoint")
        if c2_endpoint:
            triggers.append("apk.c2.hardcoded_endpoint_or_webhook")
            branches.append("cert_c2")
        corroborated.append(
            {
                "rule": "killchain.runtime.frida_unpacked_c2",
                "severity": "high",
                "message": "Frida runtime RWX unpack/dynamic load corroborated by plaintext C2 or hardcoded endpoint",
                "evidence": {
                    "mitre": ["T1027.002", "T1071"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 22: killchain.apk.forged_cert_hook_mod (T1553.002, T1574)
    if cert_forged_repackage and (jni_hooked or native_trampoline_or_hook or arm64_hook):
        triggers = ["apk.cert.suspicious_self_signed_repackage"]
        branches = ["cert_c2"]
        if jni_hooked:
            triggers.append("apk.jni.hooked_native_bridge")
            branches.append("jni_bridge")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if arm64_hook:
            triggers.append("apk.arm64.inline_hook_trampoline")
            branches.append("arm64_disasm")
        corroborated.append(
            {
                "rule": "killchain.apk.forged_cert_hook_mod",
                "severity": "high",
                "message": "Forged self-signed repackage certificate corroborated by JNI, native, or ARM64 inline hook",
                "evidence": {
                    "mitre": ["T1553.002", "T1574"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 23: killchain.unpack.inmemory_payload_exec (T1027.002)
    if (unpack_dex or unpack_elf) and (frida_rwx_unpack or native_trampoline_or_hook or apkid_packer):
        triggers = []
        branches = ["runtime_unpack"]
        if unpack_dex:
            triggers.append("runtime.unpack.inmemory_dex_carved")
        if unpack_elf:
            triggers.append("runtime.unpack.inmemory_elf_carved")
        if frida_rwx_unpack:
            triggers.append("runtime.frida.rwx_mprotect_or_unpack")
            branches.append("runtime_frida")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if apkid_packer:
            triggers.append("apk.apkid.packer_or_protector")
            branches.append("apkid")
        corroborated.append(
            {
                "rule": "killchain.unpack.inmemory_payload_exec",
                "severity": "high",
                "message": "In-memory carved DEX/ELF payload corroborated by RWX unpack, hook, or packer",
                "evidence": {
                    "mitre": ["T1027.002"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 24: killchain.deobf.unicorn_hidden_c2 (T1140)
    if deobf_str and (deobf_opaque or arm64_hook or native_trampoline_or_hook):
        triggers = ["native.deobf.encrypted_string_recovered"]
        branches = ["unicorn_deobf"]
        if deobf_opaque:
            triggers.append("native.deobf.opaque_predicate_detected")
        if arm64_hook:
            triggers.append("apk.arm64.inline_hook_trampoline")
            branches.append("arm64_disasm")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        corroborated.append(
            {
                "rule": "killchain.deobf.unicorn_hidden_c2",
                "severity": "high",
                "message": "Unicorn-emulated encrypted string corroborated by opaque predicate or native hook",
                "evidence": {
                    "mitre": ["T1140"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 25: killchain.kernel.syscall_c2_exfil (T1106, T1071)
    if kernel_syscall and (pcap_c2 or frida_c2_plain):
        triggers = ["kernel.syscall.raw_exec_or_ptrace"]
        branches = ["kernel_pcap"]
        if pcap_c2:
            triggers.append("network.pcap.c2_sni_or_beacon")
        if frida_c2_plain:
            triggers.append("runtime.frida.c2_plaintext_endpoint")
            branches.append("runtime_frida")
        corroborated.append(
            {
                "rule": "killchain.kernel.syscall_c2_exfil",
                "severity": "high",
                "message": "Kernel raw exec/ptrace syscall corroborated by PCAP or Frida C2 exfiltration",
                "evidence": {
                    "mitre": ["T1106", "T1071"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 26: killchain.vm.devirtualized_key_dropper (T1027.002, T1140)
    if vm_dispatch and (vm_key or deobf_str):
        triggers = ["vm.devirt.dispatch_loop_detected"]
        branches = ["vm_devirt"]
        if vm_key:
            triggers.append("vm.devirt.symbolic_key_recovered")
        if deobf_str:
            triggers.append("native.deobf.encrypted_string_recovered")
            branches.append("unicorn_deobf")
        corroborated.append(
            {
                "rule": "killchain.vm.devirtualized_key_dropper",
                "severity": "high",
                "message": "Virtualized VM dispatch loop corroborated by Z3 symbolic key or decrypted string",
                "evidence": {
                    "mitre": ["T1027.002", "T1140"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 27: killchain.concolic.unlocked_c2_trigger (T1497, T1071)
    if concolic_trigger and (concolic_c2_schema or pcap_c2 or c2_endpoint):
        triggers = ["concolic.trigger.hidden_branch_unlocked"]
        branches = ["concolic_c2"]
        if concolic_c2_schema:
            triggers.append("concolic.c2.protocol_schema_inferred")
        if pcap_c2:
            triggers.append("network.pcap.c2_sni_or_beacon")
            branches.append("kernel_pcap")
        if c2_endpoint:
            triggers.append("apk.c2.hardcoded_endpoint_or_webhook")
            branches.append("cert_c2")
        corroborated.append(
            {
                "rule": "killchain.concolic.unlocked_c2_trigger",
                "severity": "high",
                "message": "Concolic Z3-unlocked trigger branch corroborated by C2 protocol schema or beacon",
                "evidence": {
                    "mitre": ["T1497", "T1071"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 28: killchain.attribution.reused_malware_family (T1587.001)
    if cfg_reuse and (cert_forged_repackage or native_trampoline_or_hook or native_cfg_inj):
        triggers = ["attribution.cfg.known_malware_function_reuse"]
        branches = ["cfg_attribution"]
        if cert_forged_repackage:
            triggers.append("apk.cert.suspicious_self_signed_repackage")
            branches.append("cert_c2")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if native_cfg_inj:
            triggers.append("native.cfg.process_injection_chain")
            branches.append("native_cfg")
        corroborated.append(
            {
                "rule": "killchain.attribution.reused_malware_family",
                "severity": "high",
                "message": "WL-2 CFG malware function reuse corroborated by forged cert, hook, or injection chain",
                "evidence": {
                    "mitre": ["T1587.001"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 29: killchain.apk.full_stack_runtime_compromise (T1574, T1027.002)
    if (jni_hooked or native_trampoline_or_hook) and (frida_rwx_unpack or unpack_dex or unpack_elf):
        triggers = []
        branches = []
        if jni_hooked:
            triggers.append("apk.jni.hooked_native_bridge")
            branches.append("jni_bridge")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if frida_rwx_unpack:
            triggers.append("runtime.frida.rwx_mprotect_or_unpack")
            branches.append("runtime_frida")
        if unpack_dex:
            triggers.append("runtime.unpack.inmemory_dex_carved")
            branches.append("runtime_unpack")
        if unpack_elf:
            triggers.append("runtime.unpack.inmemory_elf_carved")
            if "runtime_unpack" not in branches:
                branches.append("runtime_unpack")
        corroborated.append(
            {
                "rule": "killchain.apk.full_stack_runtime_compromise",
                "severity": "high",
                "message": "Full-stack APK compromise: native/JNI hook corroborated by Frida RWX unpack or carved RAM payload",
                "evidence": {
                    "mitre": ["T1574", "T1027.002"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 30: killchain.native.vmp_concolic_backdoor (T1027, T1497)
    if (vm_dispatch or deobf_opaque) and (concolic_trigger or cfg_reuse):
        triggers = []
        branches = []
        if vm_dispatch:
            triggers.append("vm.devirt.dispatch_loop_detected")
            branches.append("vm_devirt")
        if deobf_opaque:
            triggers.append("native.deobf.opaque_predicate_detected")
            branches.append("unicorn_deobf")
        if concolic_trigger:
            triggers.append("concolic.trigger.hidden_branch_unlocked")
            branches.append("concolic_c2")
        if cfg_reuse:
            triggers.append("attribution.cfg.known_malware_function_reuse")
            branches.append("cfg_attribution")
        corroborated.append(
            {
                "rule": "killchain.native.vmp_concolic_backdoor",
                "severity": "high",
                "message": "Virtualized/opaque native binary corroborated by Z3 concolic trigger unlock or WL-2 malware CFG reuse",
                "evidence": {
                    "mitre": ["T1027", "T1497"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 31: killchain.web.phishing_credential_harvester (T1566.002, T1056.003)
    if web_cred_harvest and (web_phish_url or web_bad_tls or web_weak_hdr):
        triggers = ["web.http.credential_harvester_or_obf_js"]
        if web_phish_url:
            triggers.append("web.url.phishing_or_homograph")
        if web_bad_tls:
            triggers.append("web.tls.self_signed_or_expired")
        if web_weak_hdr:
            triggers.append("web.http.weak_security_headers")
        corroborated.append(
            {
                "rule": "killchain.web.phishing_credential_harvester",
                "severity": "high",
                "message": "Credential harvester/obfuscated JS corroborated by phishing/homograph URL, bad TLS, or weak headers",
                "evidence": {
                    "mitre": ["T1566.002", "T1056.003"],
                    "corroborated_branches": ["web_surface"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 32: killchain.net.malicious_c2_infrastructure (T1071, T1583.001)
    if (net_dns_dga or net_dns_fastflux) and (net_untrusted_ip or web_bad_tls or pcap_c2):
        triggers = []
        branches = ["net_recon"]
        if net_dns_dga:
            triggers.append("net.dns.tunneling_or_dga")
        if net_dns_fastflux:
            triggers.append("net.dns.fast_flux_or_missing_auth")
        if net_untrusted_ip:
            triggers.append("net.ip.untrusted_public_c2_endpoint")
        if web_bad_tls:
            triggers.append("web.tls.self_signed_or_expired")
            branches.append("web_surface")
        if pcap_c2:
            triggers.append("network.pcap.c2_sni_or_beacon")
            branches.append("kernel_pcap")
        corroborated.append(
            {
                "rule": "killchain.net.malicious_c2_infrastructure",
                "severity": "high",
                "message": "DGA/tunneling or fast-flux DNS corroborated by untrusted public C2 IP, bad TLS, or PCAP beacon",
                "evidence": {
                    "mitre": ["T1071", "T1583.001"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 33: killchain.web.ssrf_or_open_redirect_chain (T1190, T1566.002)
    if (web_ssrf_target or web_phish_url) and (web_weak_hdr or web_cred_harvest or net_untrusted_ip):
        triggers = []
        branches = ["web_surface"]
        if web_ssrf_target:
            triggers.append("web.url.ssrf_or_internal_target")
        if web_phish_url:
            triggers.append("web.url.phishing_or_homograph")
        if web_weak_hdr:
            triggers.append("web.http.weak_security_headers")
        if web_cred_harvest:
            triggers.append("web.http.credential_harvester_or_obf_js")
        if net_untrusted_ip:
            triggers.append("net.ip.untrusted_public_c2_endpoint")
            branches.append("net_recon")
        corroborated.append(
            {
                "rule": "killchain.web.ssrf_or_open_redirect_chain",
                "severity": "high",
                "message": "SSRF/open-redirect or phishing URL corroborated by weak headers, harvester JS, or untrusted endpoint",
                "evidence": {
                    "mitre": ["T1190", "T1566.002"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 34: killchain.net.subdomain_takeover_or_dangling_dns (T1584.001)
    if net_dns_dangling and (web_bad_tls or net_dns_fastflux or web_weak_hdr):
        triggers = ["net.dns.dangling_cname_or_takeover"]
        branches = ["net_recon"]
        if web_bad_tls:
            triggers.append("web.tls.self_signed_or_expired")
            branches.append("web_surface")
        if net_dns_fastflux:
            triggers.append("net.dns.fast_flux_or_missing_auth")
        if web_weak_hdr:
            triggers.append("web.http.weak_security_headers")
            if "web_surface" not in branches:
                branches.append("web_surface")
        corroborated.append(
            {
                "rule": "killchain.net.subdomain_takeover_or_dangling_dns",
                "severity": "high",
                "message": "Dangling CNAME / subdomain takeover corroborated by bad TLS, fast-flux DNS, or weak headers",
                "evidence": {
                    "mitre": ["T1584.001"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 35: killchain.web.hidden_js_endpoint_exfil (T1059.007, T1041)
    if web_hidden_js_ep and (web_cred_harvest or secret_cred_leak or web_phish_url):
        triggers = ["web.crawl.hidden_js_endpoint"]
        branches = ["web_surface"]
        if web_cred_harvest:
            triggers.append("web.http.credential_harvester_or_obf_js")
        if secret_cred_leak:
            triggers.append("secret.gitleaks.credential_leak")
            branches.append("secrets")
        if web_phish_url:
            triggers.append("web.url.phishing_or_homograph")
        corroborated.append(
            {
                "rule": "killchain.web.hidden_js_endpoint_exfil",
                "severity": "high",
                "message": "Crawled hidden JS endpoint corroborated by credential harvester, secret leak, or phishing URL",
                "evidence": {
                    "mitre": ["T1059.007", "T1041"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 36: killchain.net.rogue_tls_ja3_c2_channel (T1573.002, T1071)
    if net_rogue_ja3 and (web_bad_tls or net_untrusted_ip or pcap_c2):
        triggers = ["net.tls.rogue_ja3_or_mismatched_sni"]
        branches = ["net_recon"]
        if web_bad_tls:
            triggers.append("web.tls.self_signed_or_expired")
            branches.append("web_surface")
        if net_untrusted_ip:
            triggers.append("net.ip.untrusted_public_c2_endpoint")
        if pcap_c2:
            triggers.append("network.pcap.c2_sni_or_beacon")
            branches.append("kernel_pcap")
        corroborated.append(
            {
                "rule": "killchain.net.rogue_tls_ja3_c2_channel",
                "severity": "high",
                "message": "Rogue TLS JA3/mismatched SNI corroborated by bad TLS cert, untrusted C2 IP, or PCAP beacon",
                "evidence": {
                    "mitre": ["T1573.002", "T1071"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 37: killchain.cicd.workflow_injection_secret_exfil (T1195.002, T1552)
    if (cicd_pr_target or cicd_pipe_exec) and (cicd_write_all or cicd_unpinned or secret_cred_leak):
        triggers = []
        branches = ["iac_cicd"]
        if cicd_pr_target:
            triggers.append("cicd.gha.pull_request_target_injection")
        if cicd_pipe_exec:
            triggers.append("cicd.gha.remote_script_pipe_exec")
        if cicd_write_all:
            triggers.append("cicd.gha.broad_write_all_permissions")
        if cicd_unpinned:
            triggers.append("cicd.gha.unpinned_third_party_action")
        if secret_cred_leak:
            triggers.append("secret.gitleaks.credential_leak")
            branches.append("secrets")
        corroborated.append(
            {
                "rule": "killchain.cicd.workflow_injection_secret_exfil",
                "severity": "high",
                "message": "CI/CD workflow injection or remote pipe-exec corroborated by write-all permissions, unpinned action, or secret leak",
                "evidence": {
                    "mitre": ["T1195.002", "T1552"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 38: killchain.iac.privileged_container_host_escape (T1611)
    if iac_priv_escape and (iac_root_latest or iac_pipe_exec or iac_tf_wildcard or oci_root_user):
        triggers = ["iac.container.privileged_or_host_escape"]
        branches = ["iac_cicd"]
        if iac_root_latest:
            triggers.append("iac.container.root_user_or_latest_tag")
        if iac_pipe_exec:
            triggers.append("iac.container.remote_script_pipe_exec")
        if iac_tf_wildcard:
            triggers.append("iac.tf.public_wildcard_ingress_or_iam")
        if oci_root_user:
            triggers.append("oci.config.root_user")
            branches.append("oci")
        corroborated.append(
            {
                "rule": "killchain.iac.privileged_container_host_escape",
                "severity": "high",
                "message": "Privileged container/host-escape IaC spec corroborated by root user, remote pipe-exec, or public wildcard exposure",
                "evidence": {
                    "mitre": ["T1611"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 39: killchain.iac.public_cloud_data_exposure (T1530)
    if iac_tf_wildcard and iac_tf_unenc_pub:
        corroborated.append(
            {
                "rule": "killchain.iac.public_cloud_data_exposure",
                "severity": "high",
                "message": "Terraform public wildcard ingress/IAM corroborated by unencrypted storage or public ACL",
                "evidence": {
                    "mitre": ["T1530"],
                    "corroborated_branches": ["iac_cicd"],
                    "trigger_rules": [
                        "iac.tf.public_wildcard_ingress_or_iam",
                        "iac.tf.unencrypted_storage_or_public_acl",
                    ],
                },
            }
        )

    # Rule 40: killchain.cicd.supply_chain_remote_dropper (T1195.002, T1059)
    if (cicd_pipe_exec or iac_pipe_exec) and (cicd_unpinned or iac_root_latest or secret_cred_leak):
        triggers = []
        branches = ["iac_cicd"]
        if cicd_pipe_exec:
            triggers.append("cicd.gha.remote_script_pipe_exec")
        if iac_pipe_exec:
            triggers.append("iac.container.remote_script_pipe_exec")
        if cicd_unpinned:
            triggers.append("cicd.gha.unpinned_third_party_action")
        if iac_root_latest:
            triggers.append("iac.container.root_user_or_latest_tag")
        if secret_cred_leak:
            triggers.append("secret.gitleaks.credential_leak")
            branches.append("secrets")
        corroborated.append(
            {
                "rule": "killchain.cicd.supply_chain_remote_dropper",
                "severity": "high",
                "message": "CI/CD or container remote script pipe-exec corroborated by unpinned action, root/latest image, or secret leak",
                "evidence": {
                    "mitre": ["T1195.002", "T1059"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 41: killchain.ml.pickle_deserialization_rce (T1059, T1203)
    if ml_pickle_global and ml_pickle_reduce:
        corroborated.append(
            {
                "rule": "killchain.ml.pickle_deserialization_rce",
                "severity": "high",
                "message": "ML pickle artifact pairs dangerous global callable with REDUCE/NEWOBJ/BUILD execution gadget",
                "evidence": {
                    "mitre": ["T1059", "T1203"],
                    "corroborated_branches": ["ml_model"],
                    "trigger_rules": [
                        "ml.pickle.dangerous_global_exec",
                        "ml.pickle.reduce_or_build_gadget",
                    ],
                },
            }
        )

    # Rule 42: killchain.ml.model_template_or_path_escape (T1195.002, T1059)
    if (ml_gguf_ssti or ml_onnx_traversal or ml_safetensors_bad) and (
        ml_pickle_global or secret_cred_leak or web_phish_url or iac_pipe_exec
    ):
        triggers = []
        branches = ["ml_model"]
        if ml_gguf_ssti:
            triggers.append("ml.gguf.jinja_ssti_template")
        if ml_onnx_traversal:
            triggers.append("ml.onnx.external_data_path_traversal")
        if ml_safetensors_bad:
            triggers.append("ml.safetensors.malformed_or_polyglot_header")
        if ml_pickle_global:
            triggers.append("ml.pickle.dangerous_global_exec")
        if secret_cred_leak:
            triggers.append("secret.gitleaks.credential_leak")
            branches.append("secrets")
        if web_phish_url:
            triggers.append("web.url.phishing_or_homograph")
            branches.append("web_surface")
        if iac_pipe_exec:
            triggers.append("iac.container.remote_script_pipe_exec")
            branches.append("iac_cicd")
        corroborated.append(
            {
                "rule": "killchain.ml.model_template_or_path_escape",
                "severity": "high",
                "message": "ML model GGUF SSTI, ONNX path traversal, or safetensors polyglot corroborated by exec/secret/phishing/pipe-exec",
                "evidence": {
                    "mitre": ["T1195.002", "T1059"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 43: killchain.evm.reentrancy_or_delegatecall_drain (T1190, T1496)
    if (evm_reentrancy or evm_delegatecall) and (evm_selfdestruct or evm_hidden_mint or evm_tx_origin):
        triggers = []
        if evm_reentrancy:
            triggers.append("evm.sol.reentrancy_external_call_before_state")
        if evm_delegatecall:
            triggers.append("evm.sol.delegatecall_untrusted_target")
        if evm_selfdestruct:
            triggers.append("evm.sol.selfdestruct_or_arbitrary_suicide")
        if evm_hidden_mint:
            triggers.append("evm.sol.hidden_mint_or_owner_drain")
        if evm_tx_origin:
            triggers.append("evm.sol.tx_origin_auth_bypass")
        corroborated.append(
            {
                "rule": "killchain.evm.reentrancy_or_delegatecall_drain",
                "severity": "high",
                "message": "EVM reentrancy/untrusted delegatecall corroborated by selfdestruct, owner drain, or tx.origin bypass",
                "evidence": {
                    "mitre": ["T1190", "T1496"],
                    "corroborated_branches": ["smart_contract_evm"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 44: killchain.evm.owner_rugpull_or_tx_origin_hijack (T1078, T1485)
    if evm_hidden_mint and (evm_tx_origin or evm_selfdestruct):
        triggers = ["evm.sol.hidden_mint_or_owner_drain"]
        if evm_tx_origin:
            triggers.append("evm.sol.tx_origin_auth_bypass")
        if evm_selfdestruct:
            triggers.append("evm.sol.selfdestruct_or_arbitrary_suicide")
        corroborated.append(
            {
                "rule": "killchain.evm.owner_rugpull_or_tx_origin_hijack",
                "severity": "high",
                "message": "EVM hidden mint/owner drain corroborated by tx.origin auth bypass or arbitrary selfdestruct",
                "evidence": {
                    "mitre": ["T1078", "T1485"],
                    "corroborated_branches": ["smart_contract_evm"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 45: killchain.omni.cross_surface_c2_exfil (T1041, T1071)
    if (net_untrusted_ip or web_phish_url or net_rogue_ja3) and (
        secret_cred_leak or ml_pickle_global or cicd_write_all
    ):
        triggers = []
        branches = []
        if net_untrusted_ip:
            triggers.append("net.ip.untrusted_public_c2_endpoint")
            branches.append("net_recon")
        if web_phish_url:
            triggers.append("web.url.phishing_or_homograph")
            branches.append("web_surface")
        if net_rogue_ja3:
            triggers.append("net.tls.rogue_ja3_or_mismatched_sni")
            if "net_recon" not in branches:
                branches.append("net_recon")
        if secret_cred_leak:
            triggers.append("secret.gitleaks.credential_leak")
            branches.append("secrets")
        if ml_pickle_global:
            triggers.append("ml.pickle.dangerous_global_exec")
            branches.append("ml_model")
        if cicd_write_all:
            triggers.append("cicd.gha.broad_write_all_permissions")
            branches.append("iac_cicd")
        corroborated.append(
            {
                "rule": "killchain.omni.cross_surface_c2_exfil",
                "severity": "high",
                "message": "Cross-surface C2/phishing/rogue-TLS corroborated by secret leak, ML pickle RCE, or CI/CD write-all permissions",
                "evidence": {
                    "mitre": ["T1041", "T1071"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 46: killchain.omni.supply_chain_backdoor_deploy (T1195.002, T1611)
    if (cicd_pr_target or cicd_pipe_exec) and (iac_priv_escape or evm_delegatecall or ml_pickle_reduce):
        triggers = []
        branches = ["iac_cicd"]
        if cicd_pr_target:
            triggers.append("cicd.gha.pull_request_target_injection")
        if cicd_pipe_exec:
            triggers.append("cicd.gha.remote_script_pipe_exec")
        if iac_priv_escape:
            triggers.append("iac.container.privileged_or_host_escape")
        if evm_delegatecall:
            triggers.append("evm.sol.delegatecall_untrusted_target")
            branches.append("smart_contract_evm")
        if ml_pickle_reduce:
            triggers.append("ml.pickle.reduce_or_build_gadget")
            branches.append("ml_model")
        corroborated.append(
            {
                "rule": "killchain.omni.supply_chain_backdoor_deploy",
                "severity": "high",
                "message": "CI/CD supply-chain injection corroborated by privileged container escape, untrusted EVM delegatecall, or ML pickle gadget",
                "evidence": {
                    "mitre": ["T1195.002", "T1611"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 47: killchain.email.spoofed_credential_phish (T1566.002)
    if (email_auth_fail or email_spoof) and (email_phish_link or web_phish_url):
        triggers = []
        branches = ["email_phishing"]
        if email_auth_fail:
            triggers.append("email.auth.spf_dkim_dmarc_fail")
        if email_spoof:
            triggers.append("email.header.display_name_or_replyto_spoof")
        if email_phish_link:
            triggers.append("email.body.phishing_link_or_homograph")
        if web_phish_url:
            triggers.append("web.url.phishing_or_homograph")
            branches.append("web_surface")
        corroborated.append(
            {
                "rule": "killchain.email.spoofed_credential_phish",
                "severity": "high",
                "message": "Spoofed/unauthenticated email corroborated by phishing or homograph link",
                "evidence": {
                    "mitre": ["T1566.002"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 48: killchain.email.malicious_attachment_dropper (T1566.001)
    if email_exec_attach and (email_auth_fail or email_spoof or email_phish_link):
        triggers = ["email.attachment.executable_or_double_ext"]
        if email_auth_fail:
            triggers.append("email.auth.spf_dkim_dmarc_fail")
        if email_spoof:
            triggers.append("email.header.display_name_or_replyto_spoof")
        if email_phish_link:
            triggers.append("email.body.phishing_link_or_homograph")
        corroborated.append(
            {
                "rule": "killchain.email.malicious_attachment_dropper",
                "severity": "high",
                "message": "Executable/double-extension email attachment corroborated by auth failure, header spoof, or phishing link",
                "evidence": {
                    "mitre": ["T1566.001"],
                    "corroborated_branches": ["email_phishing"],
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 49: killchain.container.trojanized_app_bundle (T1195.002, T1059)
    if (cont_asar or cont_ipa or cont_deb or cont_iso) and (
        secret_cred_leak or native_trampoline_or_hook or web_phish_url or iac_pipe_exec or crypto_priv_key
    ):
        triggers = []
        branches = ["recursive_container"]
        if cont_asar:
            triggers.append("container.asar.hidden_preload_or_exec")
        if cont_ipa:
            triggers.append("container.ipa.dangerous_entitlement_or_ats_bypass")
        if cont_deb:
            triggers.append("container.deb.maintainer_script_exec")
        if cont_iso:
            triggers.append("container.iso.executable_lure_dropper")
        if secret_cred_leak:
            triggers.append("secret.gitleaks.credential_leak")
            branches.append("secrets")
        if native_trampoline_or_hook:
            triggers.append("apk.native.trampoline_or_hook")
            branches.append("native_so")
        if web_phish_url:
            triggers.append("web.url.phishing_or_homograph")
            branches.append("web_surface")
        if iac_pipe_exec:
            triggers.append("iac.container.remote_script_pipe_exec")
            branches.append("iac_cicd")
        if crypto_priv_key:
            triggers.append("crypto.key.private_key_material")
            branches.append("declarative_text")
        corroborated.append(
            {
                "rule": "killchain.container.trojanized_app_bundle",
                "severity": "high",
                "message": "Recursive app bundle (ASAR/IPA/DEB/ISO) anomaly corroborated by secret, hook, phishing, pipe-exec, or private key",
                "evidence": {
                    "mitre": ["T1195.002", "T1059"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 50: killchain.markup.svg_or_har_credential_theft (T1059.007, T1528)
    if (markup_svg_xss or log_har_cred) and (
        crypto_priv_key or crypto_jwt_weak or web_phish_url or web_cred_harvest
    ):
        triggers = []
        branches = ["declarative_text"]
        if markup_svg_xss:
            triggers.append("markup.svg.script_or_event_xss")
        if log_har_cred:
            triggers.append("log.har.credential_or_bearer_leak")
        if crypto_priv_key:
            triggers.append("crypto.key.private_key_material")
        if crypto_jwt_weak:
            triggers.append("crypto.jwt.alg_none_or_weak_secret")
        if web_phish_url:
            triggers.append("web.url.phishing_or_homograph")
            branches.append("web_surface")
        if web_cred_harvest:
            triggers.append("web.http.credential_harvester_or_obf_js")
            if "web_surface" not in branches:
                branches.append("web_surface")
        corroborated.append(
            {
                "rule": "killchain.markup.svg_or_har_credential_theft",
                "severity": "high",
                "message": "SVG XSS or HAR bearer leak corroborated by private key, weak JWT, phishing URL, or credential harvester",
                "evidence": {
                    "mitre": ["T1059.007", "T1528"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 51: killchain.forensic.persistence_and_credential_dump (T1003.001, T1547.001)
    if (forensic_reg_persist or log_cloudtrail_iam) and (
        forensic_dmp_lsass or forensic_sqlite or log_sysmon_lsass
    ):
        triggers = []
        branches = []
        if forensic_reg_persist:
            triggers.append("forensic.reg.run_key_or_ifeo_persistence")
            branches.append("forensic_binary")
        if log_cloudtrail_iam:
            triggers.append("log.cloudtrail.root_or_iam_escalation")
            branches.append("declarative_text")
        if forensic_dmp_lsass:
            triggers.append("forensic.dmp.lsass_or_credential_dump")
            if "forensic_binary" not in branches:
                branches.append("forensic_binary")
        if forensic_sqlite:
            triggers.append("forensic.sqlite.credential_or_c2_table")
            if "forensic_binary" not in branches:
                branches.append("forensic_binary")
        if log_sysmon_lsass:
            triggers.append("log.sysmon.encoded_powershell_or_lsass")
            if "declarative_text" not in branches:
                branches.append("declarative_text")
        corroborated.append(
            {
                "rule": "killchain.forensic.persistence_and_credential_dump",
                "severity": "high",
                "message": "Registry persistence or CloudTrail IAM escalation corroborated by LSASS dump, SQLite credential store, or Sysmon alert",
                "evidence": {
                    "mitre": ["T1003.001", "T1547.001"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    # Rule 52: killchain.ref.supply_chain_typosquat_install (T1195.002)
    if (ref_purl_typo or ref_git_untrusted or ref_oci_unpinned) and (
        pkg_pth_exec or cicd_pipe_exec or cont_deb or secret_cred_leak
    ):
        triggers = []
        branches = ["live_ref"]
        if ref_purl_typo:
            triggers.append("ref.purl.typosquat_or_malicious_pattern")
        if ref_git_untrusted:
            triggers.append("ref.git.untrusted_hook_or_repo_ref")
        if ref_oci_unpinned:
            triggers.append("ref.oci.unpinned_latest_or_untrusted_registry")
        if pkg_pth_exec:
            triggers.append("pkg.whl.pth_code_exec")
            branches.append("package")
        if cicd_pipe_exec:
            triggers.append("cicd.gha.remote_script_pipe_exec")
            branches.append("iac_cicd")
        if cont_deb:
            triggers.append("container.deb.maintainer_script_exec")
            branches.append("recursive_container")
        if secret_cred_leak:
            triggers.append("secret.gitleaks.credential_leak")
            branches.append("secrets")
        corroborated.append(
            {
                "rule": "killchain.ref.supply_chain_typosquat_install",
                "severity": "high",
                "message": "Untrusted/typosquatted live package, Git, or OCI ref corroborated by install-hook exec or secret leak",
                "evidence": {
                    "mitre": ["T1195.002"],
                    "corroborated_branches": sorted(set(branches)),
                    "trigger_rules": sorted(triggers),
                },
            }
        )

    final_findings = _dedup_findings(upstream + corroborated)
    killchain_fired = [f["rule"] for f in corroborated]
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)

    return {
        "schema_version": SCHEMA_VERSION,
        "schema": SCHEMA_VERSION,
        "branches_active": sorted(branches_active),
        "branch_count": len(branches_active),
        "killchain_rules_fired": killchain_fired,
        "findings": final_findings,
        "elapsed_ms": elapsed_ms,
    }


def fuse_apk_findings_doc(
    findings: Sequence[Any] | Mapping[str, Any] | FindingsDoc | None = None,
    *,
    manifest: Any = None,
    dex: Any = None,
    native_so: Any = None,
    tampering: Any = None,
    signatures: Any = None,
) -> FindingsDoc:
    """Return fused APK findings as a format-authoritative `FindingsDoc` for `verdict.decide()`."""
    res = fuse_apk_branches(
        findings,
        manifest=manifest,
        dex=dex,
        native_so=native_so,
        tampering=tampering,
        signatures=signatures,
    )
    objs = [
        Finding(
            rule=f["rule"],
            severity=f["severity"],
            message=f["message"],
            evidence=f.get("evidence") or {},
        )
        for f in res["findings"]
    ]
    return FindingsDoc(findings=objs, authority="format")


def _self_check() -> dict[str, Any]:
    """Verify 0 FP on clean/single-branch APKs and 4/4 kill-chain corroboration on hooked APK."""
    clean = fuse_apk_branches([{"rule": "apk.info.package", "severity": "info", "message": "ok"}])
    if clean["killchain_rules_fired"]:
        raise AssertionError(f"clean APK fired killchain: {clean}")

    single = fuse_apk_branches([{"rule": "apk.native.trampoline_or_hook", "severity": "medium", "message": "hook"}])
    if single["killchain_rules_fired"]:
        raise AssertionError(f"single-branch APK fired killchain: {single}")

    hooked = fuse_apk_branches(
        [
            {"rule": "apk.permission.risky", "severity": "medium", "message": "perm"},
            {"rule": "apk.debuggable", "severity": "medium", "message": "dbg"},
            {"rule": "apk.dex.dynamic_code_loading", "severity": "medium", "message": "dex"},
            {"rule": "apk.dex.native_loader", "severity": "low", "message": "load"},
            {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "trampoline"},
            {"rule": "apk.native.rwx_segment", "severity": "high", "message": "rwx"},
            {"rule": "apk.native.yara_match", "severity": "high", "message": "yara"},
            {"rule": "apk.apkid.repackaged_compiler", "severity": "medium", "message": "apkid"},
            {"rule": "content.magika.executable_masquerade", "severity": "high", "message": "magika"},
            {"rule": "oci.config.root_user", "severity": "medium", "message": "root"},
            {"rule": "oci.layer.suid_binary", "severity": "high", "message": "suid"},
            {"rule": "pkg.whl.pth_code_exec", "severity": "high", "message": "pth"},
            {"rule": "sast.opengrep.code_exec", "severity": "high", "message": "eval"},
            {"rule": "sast.opengrep.dynamic_class_loading", "severity": "medium", "message": "dcl"},
            {"rule": "secret.gitleaks.credential_leak", "severity": "high", "message": "cred"},
            {"rule": "native.cfg.rwx_loader_chain", "severity": "high", "message": "rwx"},
            {"rule": "native.cfg.process_injection_chain", "severity": "high", "message": "inj"},
            {"rule": "native.cfg.anti_debug_trap", "severity": "medium", "message": "trap"},
            {"rule": "wasm.import.wasi_fs_or_net", "severity": "medium", "message": "wasi"},
            {"rule": "wasm.data.embedded_binary_payload", "severity": "high", "message": "payload"},
            {"rule": "fw.fs.squashfs_or_uboot_image", "severity": "low", "message": "fw"},
            {"rule": "fw.fs.backdoor_init_script", "severity": "high", "message": "init"},
            {"rule": "doc.ooxml.vba_macro_with_shell", "severity": "high", "message": "vba"},
            {"rule": "doc.pdf.js_or_launch_action", "severity": "medium", "message": "js"},
            {"rule": "doc.pdf.embedded_executable", "severity": "high", "message": "pdf_exe"},
            {"rule": "diff.apk.injected_native_library", "severity": "high", "message": "so_diff"},
            {"rule": "diff.binary.added_rwx_or_injection_api", "severity": "high", "message": "bin_diff"},
            {"rule": "apk.arm64.inline_hook_trampoline", "severity": "high", "message": "arm64"},
            {"rule": "apk.jni.hooked_native_bridge", "severity": "high", "message": "jni"},
            {"rule": "apk.cert.debug_or_resigned", "severity": "medium", "message": "cert"},
            {"rule": "apk.cert.suspicious_self_signed_repackage", "severity": "high", "message": "forged_cert"},
            {"rule": "apk.c2.hardcoded_endpoint_or_webhook", "severity": "high", "message": "c2"},
            {"rule": "runtime.frida.rwx_mprotect_or_unpack", "severity": "high", "message": "frida_rwx"},
            {"rule": "runtime.frida.c2_plaintext_endpoint", "severity": "high", "message": "frida_c2"},
            {"rule": "runtime.unpack.inmemory_dex_carved", "severity": "high", "message": "unpack_dex"},
            {"rule": "native.deobf.encrypted_string_recovered", "severity": "high", "message": "deobf_str"},
            {"rule": "native.deobf.opaque_predicate_detected", "severity": "medium", "message": "deobf_op"},
            {"rule": "kernel.syscall.raw_exec_or_ptrace", "severity": "high", "message": "kernel_sc"},
            {"rule": "network.pcap.c2_sni_or_beacon", "severity": "high", "message": "pcap_c2"},
            {"rule": "vm.devirt.dispatch_loop_detected", "severity": "high", "message": "vm_disp"},
            {"rule": "vm.devirt.symbolic_key_recovered", "severity": "high", "message": "vm_key"},
            {"rule": "concolic.trigger.hidden_branch_unlocked", "severity": "high", "message": "concolic_trig"},
            {"rule": "concolic.c2.protocol_schema_inferred", "severity": "medium", "message": "concolic_c2"},
            {"rule": "attribution.cfg.known_malware_function_reuse", "severity": "high", "message": "cfg_reuse"},
            {"rule": "web.url.phishing_or_homograph", "severity": "high", "message": "web_phish"},
            {"rule": "web.http.weak_security_headers", "severity": "medium", "message": "web_hdr"},
            {"rule": "web.http.credential_harvester_or_obf_js", "severity": "high", "message": "web_cred"},
            {"rule": "web.crawl.hidden_js_endpoint", "severity": "medium", "message": "web_js_ep"},
            {"rule": "net.dns.tunneling_or_dga", "severity": "high", "message": "net_dga"},
            {"rule": "net.dns.dangling_cname_or_takeover", "severity": "high", "message": "net_dangling"},
            {"rule": "net.tls.rogue_ja3_or_mismatched_sni", "severity": "high", "message": "net_ja3"},
            {"rule": "net.ip.untrusted_public_c2_endpoint", "severity": "medium", "message": "net_ip"},
            {"rule": "cicd.gha.pull_request_target_injection", "severity": "high", "message": "gha_pr"},
            {"rule": "cicd.gha.broad_write_all_permissions", "severity": "medium", "message": "gha_perm"},
            {"rule": "cicd.gha.remote_script_pipe_exec", "severity": "high", "message": "gha_pipe"},
            {"rule": "iac.container.privileged_or_host_escape", "severity": "high", "message": "iac_priv"},
            {"rule": "iac.container.root_user_or_latest_tag", "severity": "medium", "message": "iac_root"},
            {"rule": "iac.tf.public_wildcard_ingress_or_iam", "severity": "high", "message": "tf_wild"},
            {"rule": "iac.tf.unencrypted_storage_or_public_acl", "severity": "high", "message": "tf_unenc"},
            {"rule": "ml.pickle.dangerous_global_exec", "severity": "high", "message": "pkl_glob"},
            {"rule": "ml.pickle.reduce_or_build_gadget", "severity": "high", "message": "pkl_red"},
            {"rule": "ml.gguf.jinja_ssti_template", "severity": "high", "message": "gguf_ssti"},
            {"rule": "evm.sol.reentrancy_external_call_before_state", "severity": "high", "message": "evm_reent"},
            {"rule": "evm.sol.hidden_mint_or_owner_drain", "severity": "high", "message": "evm_drain"},
            {"rule": "evm.sol.tx_origin_auth_bypass", "severity": "medium", "message": "evm_txorig"},
            {"rule": "email.auth.spf_dkim_dmarc_fail", "severity": "medium", "message": "email_auth"},
            {"rule": "email.body.phishing_link_or_homograph", "severity": "high", "message": "email_link"},
            {"rule": "email.attachment.executable_or_double_ext", "severity": "high", "message": "email_att"},
            {"rule": "container.asar.hidden_preload_or_exec", "severity": "high", "message": "asar"},
            {"rule": "markup.svg.script_or_event_xss", "severity": "high", "message": "svg_xss"},
            {"rule": "crypto.key.private_key_material", "severity": "high", "message": "priv_key"},
            {"rule": "forensic.reg.run_key_or_ifeo_persistence", "severity": "high", "message": "reg_run"},
            {"rule": "forensic.dmp.lsass_or_credential_dump", "severity": "high", "message": "dmp_lsass"},
            {"rule": "ref.purl.typosquat_or_malicious_pattern", "severity": "high", "message": "purl_typo"},
        ]
    )
    expected = {
        "killchain.apk.native_hook_injector",
        "killchain.apk.dynamic_dex_dropper",
        "killchain.apk.tampered_hooked_mod",
        "killchain.apk.rwx_native_payload",
        "killchain.apk.repackaged_hooked_mod",
        "killchain.content.masqueraded_dropper",
        "killchain.oci.privileged_secret_layer",
        "killchain.pkg.supply_chain_backdoor",
        "killchain.sast.rce_with_secret_exfil",
        "killchain.apk.decompiled_rce_hook",
        "killchain.native.verified_cfg_injector",
        "killchain.wasm.wasi_payload_dropper",
        "killchain.firmware.backdoor_root_image",
        "killchain.native.packed_cfg_evasion",
        "killchain.doc.macro_stage2_dropper",
        "killchain.doc.pdf_active_exploit_dropper",
        "killchain.diff.trojanized_apk_mod",
        "killchain.diff.backdoored_binary_patch",
        "killchain.apk.arm64_inline_hook_jni",
        "killchain.apk.resigned_c2_dropper",
        "killchain.runtime.frida_unpacked_c2",
        "killchain.apk.forged_cert_hook_mod",
        "killchain.unpack.inmemory_payload_exec",
        "killchain.deobf.unicorn_hidden_c2",
        "killchain.kernel.syscall_c2_exfil",
        "killchain.vm.devirtualized_key_dropper",
        "killchain.concolic.unlocked_c2_trigger",
        "killchain.attribution.reused_malware_family",
        "killchain.apk.full_stack_runtime_compromise",
        "killchain.native.vmp_concolic_backdoor",
        "killchain.web.phishing_credential_harvester",
        "killchain.net.malicious_c2_infrastructure",
        "killchain.web.ssrf_or_open_redirect_chain",
        "killchain.net.subdomain_takeover_or_dangling_dns",
        "killchain.web.hidden_js_endpoint_exfil",
        "killchain.net.rogue_tls_ja3_c2_channel",
        "killchain.cicd.workflow_injection_secret_exfil",
        "killchain.iac.privileged_container_host_escape",
        "killchain.iac.public_cloud_data_exposure",
        "killchain.cicd.supply_chain_remote_dropper",
        "killchain.ml.pickle_deserialization_rce",
        "killchain.ml.model_template_or_path_escape",
        "killchain.evm.reentrancy_or_delegatecall_drain",
        "killchain.evm.owner_rugpull_or_tx_origin_hijack",
        "killchain.omni.cross_surface_c2_exfil",
        "killchain.omni.supply_chain_backdoor_deploy",
        "killchain.email.spoofed_credential_phish",
        "killchain.email.malicious_attachment_dropper",
        "killchain.container.trojanized_app_bundle",
        "killchain.markup.svg_or_har_credential_theft",
        "killchain.forensic.persistence_and_credential_dump",
        "killchain.ref.supply_chain_typosquat_install",
    }
    if set(hooked["killchain_rules_fired"]) != expected:
        raise AssertionError(f"expected 52 killchains, got {hooked['killchain_rules_fired']}")

    return {
        "pass": True,
        "clean_fired": len(clean["killchain_rules_fired"]),
        "single_branch_fired": len(single["killchain_rules_fired"]),
        "hooked_fired": sorted(hooked["killchain_rules_fired"]),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="convergent_apk_fusion",
        description="Zero-weight 5-branch Android APK kill-chain fusion.",
    )
    parser.add_argument("findings_json", nargs="?", help="Path to JSON findings or scan envelope.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in 5-branch fusion self-check.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.findings_json:
            parser.error("findings_json path is required unless --self-check is passed")
        raw = json.loads(Path(args.findings_json).read_text(encoding="utf-8"))
        out = fuse_apk_branches(raw)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
