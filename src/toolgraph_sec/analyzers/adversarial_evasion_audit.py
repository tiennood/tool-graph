"""adversarial_evasion_audit.py -- exact zero-weight adversarial perturbation & ablation auditor.

Simulates deterministic adversarial perturbations over any deep scan / verdict
report using exact `fractions.Fraction` accounting (zero magic weights, zero
randomness, zero PII):
  1. Single-layer ablation across every active detection layer (drops all
     findings from layer L and re-evaluates `verdict.decide()`),
  2. Extension-spoofing masquerade resilience (verifies `block` survives when
     declared extension is spoofed while binary/Magika/native signals remain),
  3. Overlay-padding invariance (verifies `block` is strictly invariant to
     appended benign `info`-level padding/noise findings).

Cross-checks ablation survival against `deep_verdict_explainer.explain_deep_verdict()`
confirming `all_single_ablations_survived == (evasion_k >= 2)`.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from fractions import Fraction
from pathlib import Path
from typing import Any

import config
import deep_verdict_explainer as dve
import verdict
from models import Finding, FindingsDoc

__all__ = [
    "SCHEMA_VERSION",
    "audit_adversarial_evasion",
    "main",
]

SCHEMA_VERSION = "rewb.adversarial_evasion.v1"


def _decide_findings(findings: list[dict[str, Any]]) -> str:
    objs = [
        Finding(
            rule=str(f.get("rule") or "unknown"),
            severity=str(f.get("severity") or "info").lower(),
            message=str(f.get("message") or ""),
        )
        for f in findings
        if f.get("rule")
    ]
    return verdict.decide(FindingsDoc(findings=objs, authority="format"), "ok", predicted_p90=0.0).decision


def audit_adversarial_evasion(
    report_or_findings: Any,
    *,
    block_high: int | None = None,
    warn_medium: int | None = None,
) -> dict[str, Any]:
    """Run deterministic ablation, extension-spoof & overlay-padding resilience checks."""
    started = time.perf_counter()
    eff_bh = config.SETTINGS.verdict.block_high if block_high is None else int(block_high)
    eff_wm = config.SETTINGS.verdict.warn_medium if warn_medium is None else int(warn_medium)

    findings = dve._extract_findings(report_or_findings)
    base_decision = _decide_findings(findings)
    explainer = dve.explain_deep_verdict(findings, block_high=eff_bh, warn_medium=eff_wm)
    evasion_k = int(explainer["resilience"]["evasion_k"])

    # Partition findings by independent detection layer.
    by_layer: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        rule = str(f.get("rule") or "")
        if not rule:
            continue
        ly = dve.classify_detection_layer(rule)
        by_layer.setdefault(ly, []).append(f)

    mutations: list[dict[str, Any]] = []

    # (a) Single-layer ablation across every active layer present in the report.
    single_ablation_survived: list[bool] = []
    for ly in sorted(by_layer):
        ablated = [f for f in findings if dve.classify_detection_layer(str(f.get("rule") or "")) != ly]
        dec = _decide_findings(ablated)
        survived = dec == "block" if base_decision == "block" else dec == base_decision
        single_ablation_survived.append(survived)
        mutations.append(
            {
                "kind": "single_layer_ablation",
                "target": ly,
                "decision_after": dec,
                "survived": survived,
            }
        )

    # (b) Extension-spoofing masquerade resilience (simulate renaming to benign .pdf/.txt + Magika masquerade).
    spoofed_findings = [
        *findings,
        {
            "rule": "content.magika.executable_masquerade",
            "severity": "high",
            "message": "simulated extension spoof masquerade",
        },
    ]
    spoof_dec = _decide_findings(spoofed_findings)
    spoof_survived = spoof_dec == "block"
    mutations.append(
        {
            "kind": "extension_spoof_masquerade",
            "target": "spoofed_extension",
            "decision_after": spoof_dec,
            "survived": spoof_survived,
        }
    )

    # (c) Overlay-padding invariance (append benign info-level padding findings; block must remain invariant).
    padded_findings = [
        *findings,
        {"rule": "pe.overlay.benign_padding", "severity": "info", "message": "simulated overlay pad"},
        {"rule": "entropy.padding_region", "severity": "info", "message": "simulated null pad"},
    ]
    pad_dec = _decide_findings(padded_findings)
    pad_survived = pad_dec == base_decision
    mutations.append(
        {
            "kind": "overlay_padding_invariance",
            "target": "benign_overlay_pad",
            "decision_after": pad_dec,
            "survived": pad_survived,
        }
    )

    total_mutations = len(mutations)
    survived_count = sum(1 for m in mutations if m["survived"])
    rate = Fraction(survived_count, total_mutations) if total_mutations > 0 else Fraction(0)

    all_single_survived = all(single_ablation_survived) if single_ablation_survived else False
    evasion_k_consistent = (all_single_survived == (evasion_k >= 2)) if base_decision == "block" else True

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)
    return {
        "schema_version": SCHEMA_VERSION,
        "schema": SCHEMA_VERSION,
        "base_decision": base_decision,
        "total_mutations": total_mutations,
        "survived_count": survived_count,
        "survival_rate_exact": f"{rate.numerator}/{rate.denominator}",
        "survival_rate": float(rate),
        "evasion_k": evasion_k,
        "evasion_layers": explainer["resilience"]["evasion_layers"],
        "evasion_k_consistent": evasion_k_consistent,
        "mutations": mutations,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Verify 100% survival on a 3-layer blocked report and partial survival on a 1-layer report."""
    robust = {
        "findings": [
            {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "hook"},
            {"rule": "apk.apkid.packer_or_protector", "severity": "high", "message": "packer"},
            {"rule": "content.magika.executable_masquerade", "severity": "high", "message": "masq"},
        ]
    }
    r_rob = audit_adversarial_evasion(robust, block_high=1, warn_medium=2)
    if (
        r_rob["survival_rate_exact"] != "1/1"
        or r_rob["evasion_k"] != 3
        or not r_rob["evasion_k_consistent"]
    ):
        raise AssertionError(f"expected 1/1 survival on 3-layer robust report, got {r_rob}")

    fragile = {
        "findings": [
            {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "hook"},
        ]
    }
    r_frag = audit_adversarial_evasion(fragile, block_high=1, warn_medium=2)
    if r_frag["evasion_k"] != 1 or not r_frag["evasion_k_consistent"] or r_frag["survived_count"] != 2:
        raise AssertionError(f"unexpected fragile report audit: {r_frag}")

    return {
        "pass": True,
        "robust_survival": r_rob["survival_rate_exact"],
        "robust_evasion_k": r_rob["evasion_k"],
        "fragile_survival": r_frag["survival_rate_exact"],
        "fragile_evasion_k": r_frag["evasion_k"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="adversarial_evasion_audit",
        description="Run deterministic zero-weight adversarial evasion & ablation checks.",
    )
    parser.add_argument("report", nargs="?", help="Path to a JSON scan/deep report file.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in robust vs fragile self-check.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.report:
            parser.error("report path is required unless --self-check is passed")
        raw = json.loads(Path(args.report).read_text(encoding="utf-8"))
        out = audit_adversarial_evasion(raw)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
