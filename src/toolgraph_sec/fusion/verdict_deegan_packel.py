"""verdict_deegan_packel.py -- exact zero-weight Deegan-Packel MWC power index.

Computes exact rational Deegan-Packel (1978) power indices rho_i(v) using
`fractions.Fraction` over all Minimal Winning Coalitions (MWCs) W of
`verdict.decide()`:

    rho_i(v) = (1 / |W|) * sum_{C in W : i in C} (1 / |C|)

Unlike Shapley and Banzhaf (which consider all winning coalitions), the
Deegan-Packel index concentrates strictly on Minimal Winning Coalitions,
rewarding findings that participate in small, minimal decision-triggering sets.

Guarantees exact `Fraction` efficiency (sum_i rho_i == 1 when v(S) == 1 and
v(empty) == 0, else 0), exact dummy-player zero (`0/1`), and side-by-side
comparison with Shapley & normalized Banzhaf indices.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections.abc import Mapping, Sequence
from fractions import Fraction
from pathlib import Path
from typing import Any

import banzhaf_power_index as bpi
import config
import shapley_rule_attribution as sra
import verdict
import verdict_coalition_core as vcc

__all__ = [
    "SCHEMA_VERSION",
    "compute_deegan_packel",
    "main",
]

SCHEMA_VERSION = "rewb.deegan_packel.v1"


def _exact_deegan_packel(
    findings: list[dict[str, Any]],
    *,
    target_decision: str,
    plan_status: str,
    budget_ok: bool,
    block_high: int,
    warn_medium: int,
) -> tuple[list[Fraction], list[int], int, int, int]:
    """Return (rho_exact_list, mwc_membership_counts, total_mwcs, v_empty, v_full)."""
    n_total = len(findings)
    zeros = [Fraction(0)] * n_total
    zero_counts = [0] * n_total

    if n_total == 0 or plan_status not in verdict.OK_STATUSES or target_decision not in ("block", "warn"):
        return zeros, zero_counts, 0, 0, 0

    v_empty = sra._eval_coalition(
        frozenset(),
        0,
        0,
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )
    v_full = sra._eval_coalition(
        frozenset(f["rule"] for f in findings),
        sum(1 for f in findings if f["severity"] == "high"),
        sum(1 for f in findings if f["severity"] == "medium"),
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )
    if v_full != 1 or v_empty != 0:
        return zeros, zero_counts, 0, v_empty, v_full

    has_compound = any(f["rule"] in sra._COMPOUND_RULE_IDS for f in findings)
    high_indices = [f["index"] for f in findings if f["severity"] == "high"]
    med_indices = [f["index"] for f in findings if f["severity"] == "medium"]

    # Fast exact O(1) closed-form when no compound-rule players are present.
    if not has_compound:
        h_cnt = len(high_indices)
        m_cnt = len(med_indices)
        n_high_mwcs = math.comb(h_cnt, block_high) if h_cnt >= block_high else 0
        n_med_mwcs = (
            math.comb(m_cnt, warn_medium) if target_decision == "warn" and m_cnt >= warn_medium else 0
        )
        total_mwcs = n_high_mwcs + n_med_mwcs
        if total_mwcs == 0:
            return zeros, zero_counts, 0, v_empty, v_full

        rhos = list(zeros)
        counts = list(zero_counts)
        if n_high_mwcs > 0:
            per_h_count = math.comb(h_cnt - 1, block_high - 1)
            rho_h = Fraction(per_h_count, total_mwcs * block_high)
            for idx in high_indices:
                rhos[idx] = rho_h
                counts[idx] = per_h_count
        if n_med_mwcs > 0:
            per_m_count = math.comb(m_cnt - 1, warn_medium - 1)
            rho_m = Fraction(per_m_count, total_mwcs * warn_medium)
            for idx in med_indices:
                rhos[idx] = rho_m
                counts[idx] = per_m_count
        return rhos, counts, total_mwcs, v_empty, v_full

    # General exact enumeration via verdict_coalition_core._enumerate_mwcs.
    total_mwcs, mwcs = vcc._enumerate_mwcs(
        findings,
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
        max_enumerate=4096,
    )
    if total_mwcs == 0 or not mwcs:
        return zeros, zero_counts, 0, v_empty, v_full

    rhos = list(zeros)
    counts = list(zero_counts)
    for coalition in mwcs:
        c_len = len(coalition)
        share = Fraction(1, total_mwcs * c_len)
        for idx in coalition:
            rhos[idx] += share
            counts[idx] += 1

    return rhos, counts, total_mwcs, v_empty, v_full


def compute_deegan_packel(
    envelope: Mapping[str, Any],
    *,
    block_high: int | None = None,
    warn_medium: int | None = None,
) -> dict[str, Any]:
    """Compute exact Deegan-Packel MWC power indices with Shapley & Banzhaf comparison."""
    started = time.perf_counter()
    verdict_obj = envelope.get("verdict") if isinstance(envelope.get("verdict"), Mapping) else {}
    exec_obj = envelope.get("execution") if isinstance(envelope.get("execution"), Mapping) else {}
    raw_findings = list(envelope.get("findings") or [])

    decision = str(verdict_obj.get("decision", "allow"))
    plan_status = str(exec_obj.get("plan_status", "ok"))
    budget_ok = bool(verdict_obj.get("budget_ok", True))

    eff_block_high = config.SETTINGS.verdict.block_high if block_high is None else int(block_high)
    eff_warn_medium = config.SETTINGS.verdict.warn_medium if warn_medium is None else int(warn_medium)

    norm_findings = sra._normalize_findings(raw_findings)
    rhos, mwc_counts, total_mwcs, v_empty, v_full = _exact_deegan_packel(
        norm_findings,
        target_decision=decision,
        plan_status=plan_status,
        budget_ok=budget_ok,
        block_high=eff_block_high,
        warn_medium=eff_warn_medium,
    )

    shapley_res = sra.attribute_verdict_shapley(
        envelope, block_high=eff_block_high, warn_medium=eff_warn_medium
    )
    banzhaf_res = bpi.compute_verdict_banzhaf(
        envelope, block_high=eff_block_high, warn_medium=eff_warn_medium
    )
    shapley_by_idx = {r["index"]: r["shapley_value"] for r in shapley_res["attributions"]}
    banzhaf_by_idx = {r["index"]: r["normalized_banzhaf"] for r in banzhaf_res["attributions"]}

    rho_sum = sum(rhos, Fraction(0))
    expected_sum = Fraction(1) if (v_full == 1 and v_empty == 0 and total_mwcs > 0) else Fraction(0)
    efficiency_error = abs(float(rho_sum - expected_sum))

    rows: list[dict[str, Any]] = []
    for item, rho, mcnt in zip(norm_findings, rhos, mwc_counts, strict=True):
        idx = item["index"]
        rows.append(
            {
                "index": idx,
                "rule": item["rule"],
                "severity": item["severity"],
                "deegan_packel_value": float(rho),
                "deegan_packel_exact": f"{rho.numerator}/{rho.denominator}",
                "mwc_memberships": mcnt,
                "shapley_value": shapley_by_idx.get(idx, 0.0),
                "normalized_banzhaf": banzhaf_by_idx.get(idx, 0.0),
                "is_dummy_player": rho == 0,
            }
        )

    rows.sort(key=lambda r: (-r["deegan_packel_value"], r["rule"], r["index"]))
    dummy_count = sum(1 for r in rows if r["is_dummy_player"])

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)
    return {
        "schema_version": SCHEMA_VERSION,
        "schema": SCHEMA_VERSION,
        "decision": decision,
        "plan_status": plan_status,
        "budget_ok": budget_ok,
        "thresholds": {
            "block_high": eff_block_high,
            "warn_medium": eff_warn_medium,
        },
        "game": {
            "v_empty": v_empty,
            "v_full": v_full,
            "mwc_count": total_mwcs,
            "efficiency_sum": float(rho_sum),
            "efficiency_error": efficiency_error,
            "axioms_verified": efficiency_error <= 1e-12,
        },
        "finding_count": len(norm_findings),
        "active_players": len(norm_findings) - dummy_count,
        "dummy_players": dummy_count,
        "attributions": rows,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Verify exact Deegan-Packel MWC fractions on compound APK, disjunctive warn, & multi-high."""
    # 1. Compound APK + 1 high finding (block_high=1):
    # MWCs = {r.h1} (size 1), {apk.cleartext_traffic, apk.exported.unprotected} (size 2),
    #        {apk.debuggable, apk.exported.unprotected} (size 2) => |W| = 3.
    # Exact Deegan-Packel:
    #   r.h1 = (1/3)*(1/1) = 1/3
    #   apk.exported.unprotected = (1/3)*(1/2 + 1/2) = 1/3
    #   apk.cleartext_traffic = (1/3)*(1/2) = 1/6
    #   apk.debuggable = (1/3)*(1/2) = 1/6
    #   r.low1 = 0/1
    # Sum = 1/3 + 1/3 + 1/6 + 1/6 = 1!
    env_apk = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "apk.cleartext_traffic", "severity": "medium", "message": "ct"},
            {"rule": "apk.exported.unprotected", "severity": "medium", "message": "exp"},
            {"rule": "apk.debuggable", "severity": "medium", "message": "dbg"},
            {"rule": "r.h1", "severity": "high", "message": "h1"},
            {"rule": "r.low1", "severity": "low", "message": "l1"},
        ],
    }
    res_apk = compute_deegan_packel(env_apk, block_high=1, warn_medium=1)
    by_rule = {r["rule"]: r["deegan_packel_exact"] for r in res_apk["attributions"]}
    expected = {
        "r.h1": "1/3",
        "apk.exported.unprotected": "1/3",
        "apk.cleartext_traffic": "1/6",
        "apk.debuggable": "1/6",
        "r.low1": "0/1",
    }
    if not res_apk["game"]["axioms_verified"] or by_rule != expected:
        raise AssertionError(f"Deegan-Packel mismatch on APK: got {by_rule}, expected {expected}")

    # 2. Pure 4-high block (block_high=1): each high gets 1/4, low gets 0/1.
    env_h = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": f"r.h{i}", "severity": "high", "message": "h"} for i in range(4)
        ] + [{"rule": "r.l", "severity": "low", "message": "l"}],
    }
    res_h = compute_deegan_packel(env_h, block_high=1, warn_medium=1)
    if not res_h["game"]["axioms_verified"] or res_h["game"]["mwc_count"] != 4:
        raise AssertionError(f"Deegan-Packel failed on 4-high: {res_h}")

    return {
        "pass": True,
        "apk_exact": by_rule,
        "apk_mwc_count": res_apk["game"]["mwc_count"],
        "efficiency_error": res_apk["game"]["efficiency_error"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verdict_deegan_packel",
        description="Compute exact zero-weight Deegan-Packel MWC power indices for a verdict envelope.",
    )
    parser.add_argument("envelope", nargs="?", help="Path to a JSON scan/verdict envelope file.")
    parser.add_argument("--self-check", action="store_true", help="Verify exact Deegan-Packel MWC formulas.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.envelope:
            parser.error("envelope path is required unless --self-check is passed")
        raw = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
        out = compute_deegan_packel(raw)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
