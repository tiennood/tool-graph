"""convergent_meta_fusion.py -- Stage-3 Supreme PE Convergent Fusion Stack.

Converges 9 independent PE analysis branches across 3 stacked fusion layers:
  Stage 1 (`converge_pe_threat`):
    imports + pe_authenticode + pe_overlay + entropy_profile -> converged:pe
  Stage 2 (`converge_pe_attribution`):
    converged:pe + toolchain + iocs + yarax_builtin -> converged:pe_full
  Stage 3 (`converge_pe_supreme`):
    converged:pe_full + enrich:findings:yaraforge + enrich:findings:pe_x509_chain
    -> FindingsDoc@converged:pe_supreme (authority="format")

Uses exact Boolean/set-algebra MITRE ATT&CK kill-chain corroboration across
independent branches (zero hand-tuned weights, zero EMA, zero hardcoded TOOL_P90).
"""
from collections.abc import Sequence
from typing import Annotated, Any

import tools_re
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

__all__ = [
    "converge_pe_supreme",
    "corroborate_pe_stage3",
]

# Ensure the disjoint `converged` lane exists under `artifact` even before core wiring.
tools_re.SEMANTIC_DOMAINS.setdefault("converged", "artifact")

# Never hardcode p90 floats: empirical ledger measurements populate TOOL_P90.
tools_re.TOOL_P90.setdefault("converge_pe_supreme", None)

_HIGH_SEVERITIES = frozenset({"high", "critical"})
_HIGH_MED_SEVERITIES = frozenset({"high", "critical", "medium"})
_UNTRUSTED_X509_RULES = frozenset({
    "pe.x509.tampered_digest",
    "pe.x509.untrusted_chain",
    "pe.x509.expired",
    "pe.x509.unsigned",
})


def _coerce_doc(doc: FindingsDoc | dict[str, Any]) -> FindingsDoc:
    if isinstance(doc, FindingsDoc):
        return doc
    return FindingsDoc.model_validate(doc)


def _dedup_findings(items: Sequence[Finding]) -> list[Finding]:
    seen: set[tuple[str, str]] = set()
    out: list[Finding] = []
    for f in items:
        key = (f.rule, f.message)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def corroborate_pe_stage3(
    *,
    pe_full: FindingsDoc,
    yaraforge: FindingsDoc,
    x509_chain: FindingsDoc,
) -> FindingsDoc:
    """Pure Boolean/set-algebra Stage-3 corroboration across 9 stacked PE branches."""
    stage2_kc_high = sorted({
        f.rule for f in pe_full.findings
        if f.rule.startswith("killchain.pe.") and f.severity.lower() in _HIGH_SEVERITIES
    })
    stage2_kc_hm = sorted({
        f.rule for f in pe_full.findings
        if f.rule.startswith("killchain.pe.") and f.severity.lower() in _HIGH_MED_SEVERITIES
    })
    stage2_non_info = sorted({
        f.rule for f in pe_full.findings
        if f.severity.lower() != "info"
    })

    yf_high = sorted({
        f.rule for f in yaraforge.findings
        if f.severity.lower() in _HIGH_SEVERITIES
    })
    yf_hm = sorted({
        f.rule for f in yaraforge.findings
        if f.severity.lower() in _HIGH_MED_SEVERITIES
    })
    yf_all = sorted({f.rule for f in yaraforge.findings})

    x509_rules = {f.rule for f in x509_chain.findings}
    is_tampered = "pe.x509.tampered_digest" in x509_rules
    is_verified = "pe.x509.verified" in x509_rules and not is_tampered
    is_untrusted = bool(x509_rules & _UNTRUSTED_X509_RULES) and not is_verified

    supreme: list[Finding] = []
    mitre: set[str] = set()

    # 1. Supreme verified malware: tampered X.509 + (Stage-2 killchain or YARA-Forge),
    #    OR unverified/unsigned + Stage-2 killchain + high/medium YARA-Forge hit.
    if (is_tampered and (stage2_kc_hm or yf_hm)) or (
        not is_verified and stage2_kc_hm and yf_hm
    ):
        mitre.update(("T1553.002", "T1027"))
        branches = ["converged:pe_full", "yaraforge", "pe_x509_chain"]
        triggers = sorted(
            set(stage2_kc_hm)
            | set(yf_hm)
            | (x509_rules & _UNTRUSTED_X509_RULES)
        )
        supreme.append(
            Finding(
                rule="killchain.pe.supreme_verified_malware",
                severity="high",
                message=(
                    "Stage-3 9-branch PE convergence corroborated Stage-2 kill-chain, "
                    "YARA-Forge threat signatures, and unverified/tampered X.509 chain"
                ),
                evidence={
                    "stage": 3,
                    "converged_branches": 9,
                    "corroborated_branches": branches,
                    "trigger_rules": triggers,
                    "mitre": ["T1553.002", "T1027"],
                },
            )
        )

    # 2. Abused valid Microsoft-trusted code-signing cert / supply-chain compromise
    if is_verified and stage2_kc_high and yf_high:
        mitre.update(("T1195.002", "T1553.002"))
        supreme.append(
            Finding(
                rule="killchain.pe.signed_supply_chain_compromise",
                severity="high",
                message=(
                    "Valid Microsoft-trusted X.509 signature contradicted by both Stage-2 "
                    "high-severity PE kill-chain and high-severity YARA-Forge match"
                ),
                evidence={
                    "stage": 3,
                    "converged_branches": 9,
                    "corroborated_branches": ["converged:pe_full", "yaraforge", "pe_x509_chain"],
                    "trigger_rules": sorted(set(stage2_kc_high) | set(yf_high) | {"pe.x509.verified"}),
                    "mitre": ["T1195.002", "T1553.002"],
                },
            )
        )

    # 3. Post-signing binary tampering corroborated by static or YARA-Forge signals
    if is_tampered and (stage2_non_info or yf_all) and not any(
        f.rule == "killchain.pe.supreme_verified_malware" for f in supreme
    ):
        mitre.add("T1553.002")
        supreme.append(
            Finding(
                rule="killchain.pe.tampered_signed_binary",
                severity="high",
                message=(
                    "Cryptographic Authenticode digest mismatch (post-signing tampering) "
                    "corroborated by PE static or YARA-Forge findings"
                ),
                evidence={
                    "stage": 3,
                    "converged_branches": 9,
                    "corroborated_branches": ["converged:pe_full", "yaraforge", "pe_x509_chain"],
                    "trigger_rules": sorted(
                        {"pe.x509.tampered_digest"} | set(stage2_non_info[:8]) | set(yf_all[:8])
                    ),
                    "mitre": ["T1553.002"],
                },
            )
        )

    # 4. Untrusted/unsigned binary with high-severity YARA-Forge + static non-info corroboration
    if is_untrusted and yf_high and stage2_non_info and not any(
        f.rule == "killchain.pe.supreme_verified_malware" for f in supreme
    ):
        mitre.add("T1027")
        supreme.append(
            Finding(
                rule="killchain.pe.untrusted_yaraforge_threat",
                severity="high",
                message=(
                    "Untrusted/unsigned PE corroborated by high-severity YARA-Forge "
                    "signature and static PE anomalies"
                ),
                evidence={
                    "stage": 3,
                    "converged_branches": 9,
                    "corroborated_branches": ["converged:pe_full", "yaraforge", "pe_x509_chain"],
                    "trigger_rules": sorted(
                        set(yf_high) | (x509_rules & _UNTRUSTED_X509_RULES) | set(stage2_non_info[:8])
                    ),
                    "mitre": ["T1027"],
                },
            )
        )

    # 5. Medium YARA-Forge + Stage-2 kill-chain corroboration (when verified or no higher rule fired)
    if yf_hm and stage2_kc_hm and not supreme:
        mitre.add("T1027")
        supreme.append(
            Finding(
                rule="killchain.pe.corroborated_yaraforge_stage2",
                severity="medium",
                message="Stage-2 PE kill-chain corroborated by YARA-Forge signature match",
                evidence={
                    "stage": 3,
                    "converged_branches": 9,
                    "corroborated_branches": ["converged:pe_full", "yaraforge"],
                    "trigger_rules": sorted(set(stage2_kc_hm) | set(yf_hm)),
                    "mitre": ["T1027"],
                },
            )
        )

    merged = _dedup_findings([
        *supreme,
        *pe_full.findings,
        *yaraforge.findings,
        *x509_chain.findings,
    ])
    return FindingsDoc(
        findings=merged,
        authority="format",
        stage=3,
        converged_branches=9,
        mitre=sorted(mitre),
    )


@REG.tool
def converge_pe_supreme(
    pe_full: Annotated[FindingsDoc, Domain("converged:pe_full")],
    yaraforge: Annotated[FindingsDoc, Domain("enrich:findings:yaraforge")],
    x509_chain: Annotated[FindingsDoc, Domain("enrich:findings:pe_x509_chain")],
) -> Annotated[FindingsDoc, Domain("converged:pe_supreme")]:
    """Stage-3 supreme PE fusion converging 9 independent PE branches via Boolean set-algebra."""
    return corroborate_pe_stage3(
        pe_full=_coerce_doc(pe_full),
        yaraforge=_coerce_doc(yaraforge),
        x509_chain=_coerce_doc(x509_chain),
    )


if __name__ == "__main__":
    import statistics
    import time

    from verdict import decide

    # 1. Clean signed PE -> 0 Stage-3 kill-chain findings -> allow
    clean_pe_full = FindingsDoc(findings=[], authority="format")
    clean_yf = FindingsDoc(findings=[], authority="signature")
    clean_x509 = FindingsDoc(
        findings=[Finding(rule="pe.x509.verified", severity="info", message="Microsoft-trusted")],
        authority="enrichment",
    )
    out_clean = converge_pe_supreme(clean_pe_full, clean_yf, clean_x509)
    v_clean = decide(out_clean, "ok", 0.01, 10.0)
    clean_ok = (
        getattr(out_clean, "authority", None) == "format"
        and not any(f.rule.startswith("killchain.pe.") for f in out_clean.findings)
        and v_clean.decision == "allow"
    )

    # 2. Tampered X.509 + YARA-Forge + Stage-2 kill-chain -> supreme_verified_malware -> block
    mal_pe_full = FindingsDoc(
        findings=[
            Finding(rule="killchain.pe.packed_injector", severity="high", message="Stage-1+2 killchain"),
        ],
        authority="format",
    )
    mal_yf = FindingsDoc(
        findings=[
            Finding(rule="yaraforge.APT_CobaltStrike_Beacon", severity="high", message="YARA-Forge hit"),
        ],
        authority="signature",
    )
    mal_x509 = FindingsDoc(
        findings=[
            Finding(rule="pe.x509.tampered_digest", severity="high", message="Authenticode digest mismatch"),
        ],
        authority="enrichment",
    )
    out_mal = converge_pe_supreme(mal_pe_full, mal_yf, mal_x509)
    v_mal = decide(out_mal, "ok", 0.01, 10.0)
    mal_ok = (
        any(f.rule == "killchain.pe.supreme_verified_malware" and f.severity == "high" for f in out_mal.findings)
        and v_mal.decision == "block"
    )

    # 3. Signed supply-chain compromise (valid Microsoft-trusted cert + high Stage-2 + high YARA-Forge)
    out_sc = converge_pe_supreme(mal_pe_full, mal_yf, clean_x509)
    sc_ok = any(
        f.rule == "killchain.pe.signed_supply_chain_compromise" and f.severity == "high"
        for f in out_sc.findings
    )

    # 4. Single-branch unsigned PE -> 0 FP
    unsigned_x509 = FindingsDoc(
        findings=[Finding(rule="pe.x509.unsigned", severity="info", message="No Authenticode")],
        authority="enrichment",
    )
    out_single = converge_pe_supreme(clean_pe_full, clean_yf, unsigned_x509)
    single_ok = not any(f.rule.startswith("killchain.pe.") for f in out_single.findings)

    # 5. Latency micro-benchmark (500 reps)
    times_us = []
    for _ in range(500):
        t0 = time.perf_counter()
        _ = converge_pe_supreme(mal_pe_full, mal_yf, mal_x509)
        times_us.append((time.perf_counter() - t0) * 1e6)

    ok = (
        "converge_pe_supreme" in REG.nodes
        and tools_re.TOOL_P90.get("converge_pe_supreme") is None
        and clean_ok
        and mal_ok
        and sc_ok
        and single_ok
    )
    print(
        f"converge_pe_supreme: med={statistics.median(times_us):.1f}us "
        f"min={min(times_us):.1f}us | clean={v_clean.decision} mal={v_mal.decision} PASS={ok}"
    )
    if not ok:
        raise SystemExit(1)
