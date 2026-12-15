"""supply_chain_diff.py -- differential behavioral kill-chain graph for v1 vs v2 artifacts.

Compares two versions of a binary, installer, or package across convergent
static, cryptographic, entropy, IOC, YARA-X, toolchain, and hardening branches
using pure Boolean set-algebra (zero hand-tuned weights) to detect supply-chain
backdoors such as stripped/tampered Authenticode signatures, newly introduced
injection APIs, C2 IOCs, encrypted payload caves, or hardening regressions.
"""
import json
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import binary_toolchain_fp
import consumers
import convergent_pe_fusion
import elf_dynamic_audit
import entropy_heatmap_simd
import fast_pe_mmap
import hashing
import ioc_extractor_simd
import macho_entitlements_audit
import pe_authenticode_audit
import pe_overlay_carver
import router
import signify_authenticode_verifier
import verdict
import yara_builtin_rules
from models import Finding, FindingsDoc

_SCHEMA = "rewb.supply_chain_diff.v1"

_SENSITIVE_PE_APIS = frozenset({
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtUnmapViewOfSection",
    "QueueUserAPC",
    "SetThreadContext",
    "ResumeThread",
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "AmsiScanBuffer",
    "EtwEventWrite",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
})

_C2_IOC_RULES = frozenset({
    "ioc.c2_url",
    "ioc.webhook_exfil",
    "ioc.tor_onion",
    "ioc.registry_persistence",
    "ioc.crypto_wallet",
})

_ENTROPY_OVERLAY_RULES = frozenset({
    "entropy.packed_image",
    "entropy.encrypted_payload_cave",
    "entropy.high_entropy_overlay",
    "pe.overlay.high_entropy_unattributed",
    "pe.overlay.embedded_pe",
})

_HARDENING_REGRESSION_RULES = frozenset({
    "elf.hardening.exec_stack",
    "elf.hardening.rwx_segment",
    "elf.hardening.no_pie",
    "elf.hardening.no_relro",
    "elf.dynamic.rpath_hijack",
    "macho.codesign.unsigned",
    "macho.entitlements.dangerous",
    "macho.dylib.rpath_hijack",
})

_SIGNED_OK_RULES = frozenset({"pe.x509.verified", "pe.authenticode.signed"})
_TAMPERED_SIG_RULES = frozenset({"pe.x509.tampered_digest", "pe.authenticode.corrupt_cert"})
_VERDICT_RANK = {"allow": 0, "inconclusive": 1, "warn": 2, "block": 3}


def _collect_findings_list(items: Any) -> list[Finding]:
    out: list[Finding] = []
    if isinstance(items, FindingsDoc):
        return list(items.findings)
    if isinstance(items, list):
        for entry in items:
            if isinstance(entry, Finding):
                out.append(entry)
            elif isinstance(entry, dict) and entry.get("rule"):
                out.append(Finding.model_validate(entry))
    return out


def _safe_call(fn: Callable[..., Any], *args: Any) -> Any:
    try:
        return fn(*args)
    except Exception:  # noqa: BLE001 -- isolated branch failure must not abort diff
        return None


def _extract_signer(findings: list[Finding]) -> str:
    for f in findings:
        if f.rule in ("pe.authenticode.signed", "pe.x509.verified"):
            cand = str(f.evidence.get("signer") or f.evidence.get("program_name") or "")
            if cand:
                return cand
    return ""


def _extract_toolchain_sig(findings: list[Finding]) -> tuple[str, ...]:
    tokens: set[str] = set()
    for f in findings:
        if f.rule == "toolchain.fingerprint":
            for key in ("compilers", "languages", "bundlers", "packers"):
                vals = f.evidence.get(key)
                if isinstance(vals, list):
                    for item in vals:
                        if item:
                            tokens.add(f"{key}:{item}")
    return tuple(sorted(tokens))


def _is_signed_valid(findings: list[Finding]) -> bool:
    rules = {f.rule for f in findings}
    if rules & _TAMPERED_SIG_RULES:
        return False
    return bool(rules & _SIGNED_OK_RULES)


def _profile_artifact(
    path: Path,
    *,
    autonomous: bool = True,
    analyze_fn: Callable[[Path], dict[str, Any]] | None = None,
    verify_x509: bool = True,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Collect a multi-branch behavioral envelope + metadata for one artifact."""
    if not path.is_file():
        raise FileNotFoundError(f"artifact not found: {path}")

    size_bytes = path.stat().st_size
    fp = hashing.fingerprint(path)
    domain = router.detect_domain(path)

    findings: list[Finding] = []
    imports_set: set[str] = set()
    base_verdict = "allow"

    if analyze_fn is not None:
        env = analyze_fn(path)
        findings.extend(_collect_findings_list(env.get("findings", [])))
        v_obj = env.get("verdict")
        if isinstance(v_obj, dict):
            base_verdict = str(v_obj.get("decision") or "allow")

    ioc_doc = _safe_call(ioc_extractor_simd.extract_network_iocs, str(path))
    if isinstance(ioc_doc, FindingsDoc):
        findings.extend(ioc_doc.findings)

    yara_doc = _safe_call(yara_builtin_rules.scan_builtin_yarax, str(path))
    if isinstance(yara_doc, FindingsDoc):
        findings.extend(yara_doc.findings)

    if domain in ("pe", "elf", "macho"):
        tc_doc = _safe_call(binary_toolchain_fp.audit_binary_toolchain, str(path))
        if isinstance(tc_doc, FindingsDoc):
            findings.extend(tc_doc.findings)

    if domain == "pe":
        imp_doc = _safe_call(fast_pe_mmap.mmap_pe_imports, str(path))
        imp_findings = FindingsDoc(findings=[])
        if imp_doc is not None:
            imports_set = {e.name for e in imp_doc.imports if e.name}
            det = _safe_call(consumers.detect_pe_injection_apis, imp_doc)
            if isinstance(det, FindingsDoc):
                imp_findings = det
                findings.extend(det.findings)

        auth_doc = _safe_call(pe_authenticode_audit.audit_pe_authenticode, str(path))
        if isinstance(auth_doc, FindingsDoc):
            findings.extend(auth_doc.findings)
        else:
            auth_doc = FindingsDoc(findings=[])

        if verify_x509:
            x509_doc = _safe_call(signify_authenticode_verifier.verify_pe_x509_chain, str(path))
            if isinstance(x509_doc, FindingsDoc):
                findings.extend(x509_doc.findings)

        ovl_doc = _safe_call(pe_overlay_carver.audit_pe_overlay, str(path))
        if isinstance(ovl_doc, FindingsDoc):
            findings.extend(ovl_doc.findings)
        else:
            ovl_doc = FindingsDoc(findings=[])

        ent_doc = _safe_call(entropy_heatmap_simd.profile_entropy_windows, str(path))
        if isinstance(ent_doc, FindingsDoc):
            findings.extend(ent_doc.findings)
        else:
            ent_doc = FindingsDoc(findings=[])

        stage1 = _safe_call(
            convergent_pe_fusion.converge_pe_threat,
            imp_findings,
            auth_doc,
            ovl_doc,
            ent_doc,
        )
        if isinstance(stage1, FindingsDoc):
            findings.extend(stage1.findings)

    elif domain == "elf":
        hard_doc = _safe_call(elf_dynamic_audit.audit_elf_hardening, str(path))
        if isinstance(hard_doc, FindingsDoc):
            findings.extend(hard_doc.findings)
        ent_doc = _safe_call(entropy_heatmap_simd.profile_entropy_windows, str(path))
        if isinstance(ent_doc, FindingsDoc):
            findings.extend(ent_doc.findings)

    elif domain == "macho":
        cs_doc = _safe_call(macho_entitlements_audit.audit_macho_codesign, str(path))
        if isinstance(cs_doc, FindingsDoc):
            findings.extend(cs_doc.findings)
        ent_doc = _safe_call(entropy_heatmap_simd.profile_entropy_windows, str(path))
        if isinstance(ent_doc, FindingsDoc):
            findings.extend(ent_doc.findings)

    seen: set[tuple[str, str, str]] = set()
    unique_findings: list[Finding] = []
    for f in findings:
        key = (f.rule, f.severity, f.message)
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    if analyze_fn is None:
        # Ground artifact verdict on format-authoritative & cryptographic-tamper findings
        verdict_basis = [
            f
            for f in unique_findings
            if f.rule.startswith((
                "pe.injection",
                "pe.dynamic_load",
                "pe.antidebug",
                "pe.x509.tampered",
                "killchain.",
                "elf.section",
                "macho.section",
            ))
        ]
        base_verdict = verdict.decide(FindingsDoc(findings=verdict_basis, authority="format"), "ok").decision

    envelope = {
        "route": {"domain": domain},
        "verdict": {"decision": base_verdict},
        "findings": [f.model_dump() for f in unique_findings],
        "imports": sorted(imports_set),
    }
    meta = {
        "basename": path.name,
        "domain": domain,
        "size_bytes": size_bytes,
        "fingerprint": fp,
        "verdict": base_verdict,
        "finding_count": len(unique_findings),
        "signer": _extract_signer(unique_findings),
    }
    return envelope, meta


def diff_envelopes(
    env_v1: dict[str, Any],
    env_v2: dict[str, Any],
    *,
    v1_meta: dict[str, Any] | None = None,
    v2_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure deterministic set-algebra diff between two scan envelopes (zero weights)."""
    started = time.perf_counter()
    f1 = _collect_findings_list(env_v1.get("findings", []))
    f2 = _collect_findings_list(env_v2.get("findings", []))

    rules1 = {f.rule for f in f1}
    rules2 = {f.rule for f in f2}
    high1 = {f.rule for f in f1 if f.severity == "high"}
    high2 = {f.rule for f in f2 if f.severity == "high"}
    yara1 = {f.rule for f in f1 if f.rule.startswith(("yarax.", "yaraforge."))}
    yara2 = {f.rule for f in f2 if f.rule.startswith(("yarax.", "yaraforge."))}

    imp1 = set(env_v1.get("imports") or ())
    imp2 = set(env_v2.get("imports") or ())

    added_rules = sorted(rules2 - rules1)
    removed_rules = sorted(rules1 - rules2)
    added_high = sorted(high2 - high1)
    added_imports = sorted(imp2 - imp1)
    removed_imports = sorted(imp1 - imp2)

    signed1 = _is_signed_valid(f1)
    signed2 = _is_signed_valid(f2)
    signer1 = _extract_signer(f1)
    signer2 = _extract_signer(f2)
    tc1 = _extract_toolchain_sig(f1)
    tc2 = _extract_toolchain_sig(f2)

    v1_dec = str((env_v1.get("verdict") or {}).get("decision") or "allow")
    v2_dec = str((env_v2.get("verdict") or {}).get("decision") or "allow")

    delta_findings: list[Finding] = []

    # 1. Authenticode signature tampered or stripped in v2
    new_tampered = sorted((rules2 - rules1) & _TAMPERED_SIG_RULES)
    if new_tampered:
        delta_findings.append(
            Finding(
                rule="supply_chain.signature_tampered",
                severity="high",
                message=f"v2 Authenticode signature is cryptographically tampered or corrupt: {', '.join(new_tampered)}",
                evidence={"mitre": ["T1553.002"], "rules": new_tampered},
            )
        )
    if signed1 and not signed2:
        delta_findings.append(
            Finding(
                rule="supply_chain.signature_stripped",
                severity="high",
                message=f"Authenticode signature lost between v1 ({signer1 or 'signed'}) and v2",
                evidence={"mitre": ["T1553.002"], "v1_signer": signer1},
            )
        )
    elif signed1 and signed2 and signer1 and signer2 and signer1 != signer2:
        delta_findings.append(
            Finding(
                rule="supply_chain.signer_changed",
                severity="high",
                message=f"Authenticode signer changed from {signer1!r} to {signer2!r}",
                evidence={"mitre": ["T1553.002"], "v1_signer": signer1, "v2_signer": signer2},
            )
        )

    # 2. Newly introduced high-severity findings
    if added_high:
        delta_findings.append(
            Finding(
                rule="supply_chain.new_high_findings",
                severity="high",
                message=f"v2 introduces {len(added_high)} new high-severity finding(s): {', '.join(added_high[:6])}",
                evidence={"added_high_rules": added_high},
            )
        )

    # 3. Newly introduced sensitive PE injection/loader/anti-debug APIs
    new_sens_apis = sorted(set(added_imports) & _SENSITIVE_PE_APIS)
    if new_sens_apis:
        delta_findings.append(
            Finding(
                rule="supply_chain.new_injection_apis",
                severity="high" if len(new_sens_apis) >= 2 else "medium",
                message=f"v2 introduces sensitive PE API import(s): {', '.join(new_sens_apis[:8])}",
                evidence={"mitre": ["T1055"], "apis": new_sens_apis},
            )
        )

    # 4. Newly introduced C2 / persistence / exfiltration IOCs
    new_c2 = sorted((rules2 - rules1) & _C2_IOC_RULES)
    if new_c2:
        delta_findings.append(
            Finding(
                rule="supply_chain.new_c2_iocs",
                severity="high",
                message=f"v2 introduces new network/persistence IOC category: {', '.join(new_c2)}",
                evidence={"mitre": ["T1071"], "rules": new_c2},
            )
        )

    # 5. Newly triggered YARA-X / YARA-Forge hits
    new_yara = sorted(yara2 - yara1)
    if new_yara:
        delta_findings.append(
            Finding(
                rule="supply_chain.new_yara_hits",
                severity="high",
                message=f"v2 triggers {len(new_yara)} new YARA signature(s): {', '.join(new_yara[:6])}",
                evidence={"mitre": ["T1027"], "rules": new_yara},
            )
        )

    # 6. Newly introduced packing / encrypted cave / unattributed overlay
    new_entropy = sorted((rules2 - rules1) & _ENTROPY_OVERLAY_RULES)
    if new_entropy:
        delta_findings.append(
            Finding(
                rule="supply_chain.entropy_or_overlay_regression",
                severity="medium",
                message=f"v2 introduces new packing or high-entropy overlay anomaly: {', '.join(new_entropy)}",
                evidence={"mitre": ["T1027.002"], "rules": new_entropy},
            )
        )

    # 7. Newly introduced ELF/Mach-O hardening regression
    new_hardening = sorted((rules2 - rules1) & _HARDENING_REGRESSION_RULES)
    if new_hardening:
        delta_findings.append(
            Finding(
                rule="supply_chain.hardening_stripped",
                severity="high" if any("exec_stack" in r or "rwx" in r or "hijack" in r for r in new_hardening) else "medium",
                message=f"v2 introduces binary security hardening regression: {', '.join(new_hardening)}",
                evidence={"rules": new_hardening},
            )
        )

    # 8. Compiler / bundler / packer toolchain change
    if tc1 and tc2 and tc1 != tc2:
        delta_findings.append(
            Finding(
                rule="supply_chain.toolchain_changed",
                severity="info",
                message="Compiler/bundler toolchain changed between v1 and v2",
                evidence={"v1_toolchain": list(tc1), "v2_toolchain": list(tc2)},
            )
        )

    # 9. Overall verdict degradation
    if _VERDICT_RANK.get(v2_dec, 0) > _VERDICT_RANK.get(v1_dec, 0):
        delta_findings.append(
            Finding(
                rule="supply_chain.verdict_regression",
                severity="high" if v2_dec == "block" else "medium",
                message=f"Artifact verdict regressed from {v1_dec} to {v2_dec}",
                evidence={"v1_verdict": v1_dec, "v2_verdict": v2_dec},
            )
        )

    diff_verdict = verdict.decide(FindingsDoc(findings=delta_findings, authority="format"), "ok")
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)

    m1 = v1_meta or {"domain": (env_v1.get("route") or {}).get("domain", "unknown"), "verdict": v1_dec, "finding_count": len(f1), "signer": signer1}
    m2 = v2_meta or {"domain": (env_v2.get("route") or {}).get("domain", "unknown"), "verdict": v2_dec, "finding_count": len(f2), "signer": signer2}
    sz1 = int(m1.get("size_bytes", 0) or 0)
    sz2 = int(m2.get("size_bytes", 0) or 0)

    return {
        "schema": _SCHEMA,
        "identical": False,
        "regressed": any(f.severity != "info" for f in delta_findings),
        "decision": diff_verdict.decision,
        "v1": m1,
        "v2": m2,
        "size_delta_bytes": sz2 - sz1,
        "added_rules": added_rules,
        "removed_rules": removed_rules,
        "added_imports": added_imports[:50],
        "removed_imports": removed_imports[:50],
        "delta_findings": [f.model_dump() for f in delta_findings],
        "elapsed_ms": elapsed_ms,
    }


def diff_artifacts(
    v1_path: str | Path,
    v2_path: str | Path,
    *,
    autonomous: bool = True,
    budget_s: float | None = None,
    analyze_fn: Callable[[Path], dict[str, Any]] | None = None,
    verify_x509: bool = True,
) -> dict[str, Any]:
    """Compare v1 vs v2 artifacts concurrently and compute exact behavioral supply-chain delta."""
    del budget_s  # reserved for caller parity
    started = time.perf_counter()
    p1 = Path(v1_path)
    p2 = Path(v2_path)

    if not p1.is_file():
        raise FileNotFoundError(f"v1 artifact not found: {p1}")
    if not p2.is_file():
        raise FileNotFoundError(f"v2 artifact not found: {p2}")

    fp1 = hashing.fingerprint(p1)
    fp2 = hashing.fingerprint(p2)
    if fp1 == fp2 and p1.stat().st_size == p2.stat().st_size:
        dom = router.detect_domain(p1)
        sz = p1.stat().st_size
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        m1 = {"basename": p1.name, "domain": dom, "size_bytes": sz, "fingerprint": fp1, "verdict": "allow", "finding_count": 0, "signer": ""}
        m2 = dict(m1, basename=p2.name)
        return {
            "schema": _SCHEMA,
            "identical": True,
            "regressed": False,
            "decision": "allow",
            "v1": m1,
            "v2": m2,
            "size_delta_bytes": 0,
            "added_rules": [],
            "removed_rules": [],
            "added_imports": [],
            "removed_imports": [],
            "delta_findings": [],
            "elapsed_ms": elapsed_ms,
        }

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut1 = pool.submit(_profile_artifact, p1, autonomous=autonomous, analyze_fn=analyze_fn, verify_x509=verify_x509)
        fut2 = pool.submit(_profile_artifact, p2, autonomous=autonomous, analyze_fn=analyze_fn, verify_x509=verify_x509)
        env1, m1 = fut1.result()
        env2, m2 = fut2.result()

    result = diff_envelopes(env1, env2, v1_meta=m1, v2_meta=m2)
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
    return result


def _main(argv: list[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write("usage: python supply_chain_diff.py <v1_artifact> <v2_artifact>\n")
        return 2
    report = diff_artifacts(argv[1], argv[2])
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
