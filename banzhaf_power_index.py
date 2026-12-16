"""banzhaf_power_index.py -- exact zero-weight Banzhaf power index & veto-player analyzer.

Computes exact Penrose-Banzhaf power indices beta_i(v), normalized Banzhaf
indices, raw swing counts, and veto/dummy player classifications for every
finding in a tool-graph verdict envelope under the characteristic function:

    v(T) = 1  iff  verdict.decide(T) reaches the envelope's target decision
                   ("block" for block envelopes, "warn" for warn envelopes),
         = 0  otherwise.

Uses exact binomial combinatorics with `fractions.Fraction` (zero Monte Carlo
approximation, zero magic weights), reusing the coalition model from
`shapley_rule_attribution.py`.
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

import config
import shapley_rule_attribution as sra
import verdict
from models import Finding, FindingsDoc

__all__ = [
    "SCHEMA_VERSION",
    "compute_verdict_banzhaf",
    "exact_banzhaf_bruteforce",
    "main",
]

SCHEMA_VERSION = "rewb.banzhaf_verdict.v1"


def _exact_analytical_banzhaf(
    findings: list[dict[str, Any]],
    *,
    target_decision: str,
    plan_status: str,
    budget_ok: bool,
    block_high: int,
    warn_medium: int,
) -> tuple[list[int], list[Fraction], list[bool], int, int]:
    """Compute exact (swings_all, beta_exact, is_veto, v_empty, v_full) for all findings."""
    n_total = len(findings)
    zero_swings = [0] * n_total
    zero_betas = [Fraction(0)] * n_total
    no_vetos = [False] * n_total

    if n_total == 0 or plan_status not in verdict.OK_STATUSES or target_decision not in ("block", "warn"):
        return zero_swings, zero_betas, no_vetos, 0, 0

    v_empty = sra._eval_coalition(
        frozenset(),
        0,
        0,
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )
    all_rules = frozenset(f["rule"] for f in findings)
    all_high = sum(1 for f in findings if f["severity"] == "high")
    all_med = sum(1 for f in findings if f["severity"] == "medium")
    v_full = sra._eval_coalition(
        all_rules,
        all_high,
        all_med,
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )
    if v_full == v_empty:
        return zero_swings, zero_betas, no_vetos, v_empty, v_full

    # Exact veto check: player i is a veto player iff v(S \ {i}) == 0 while v(S) == 1.
    rule_counts: dict[str, int] = {}
    for item in findings:
        r = item["rule"]
        rule_counts[r] = rule_counts.get(r, 0) + 1

    is_veto: list[bool] = [False] * n_total
    if v_full == 1:
        for idx, item in enumerate(findings):
            r = item["rule"]
            rem_rules = all_rules - {r} if rule_counts[r] == 1 else all_rules
            rem_high = all_high - (1 if item["severity"] == "high" else 0)
            rem_med = all_med - (1 if item["severity"] == "medium" else 0)
            v_without = sra._eval_coalition(
                rem_rules,
                rem_high,
                rem_med,
                target_decision=target_decision,
                block_high=block_high,
                warn_medium=warn_medium,
                budget_ok=budget_ok,
            )
            is_veto[idx] = v_without == 0

    # Partition into compound players C, non-C high H0, non-C medium M0, and strict dummy players.
    comp_indices: list[int] = []
    high_indices: list[int] = []
    med_indices: list[int] = []

    for idx, item in enumerate(findings):
        rule = item["rule"]
        sev = item["severity"]
        if rule in sra._COMPOUND_RULE_IDS:
            comp_indices.append(idx)
        elif sev == "high":
            high_indices.append(idx)
        elif sev == "medium" and target_decision == "warn":
            med_indices.append(idx)

    n_active = len(comp_indices) + len(high_indices) + len(med_indices)
    if n_active == 0:
        return zero_swings, zero_betas, is_veto, v_empty, v_full

    n_dummy = n_total - n_active
    dummy_mult = 1 << n_dummy
    denom_active = 1 << (n_active - 1)

    swings_all = list(zero_swings)
    betas = list(zero_betas)

    # Fast closed-form path: no compound-rule players present.
    if not comp_indices:
        h_cnt = len(high_indices)
        m_cnt = len(med_indices)

        if target_decision == "block":
            sw_h = math.comb(h_cnt - 1, block_high - 1) if h_cnt >= block_high else 0
            beta_h = Fraction(sw_h, denom_active)
            for idx in high_indices:
                swings_all[idx] = sw_h * dummy_mult
                betas[idx] = beta_h
            return swings_all, betas, is_veto, v_empty, v_full

        # Disjunctive 2-class threshold game for "warn".
        sw_h = 0
        if h_cnt >= block_high:
            max_b = min(m_cnt, warn_medium - 1)
            sw_h = math.comb(h_cnt - 1, block_high - 1) * sum(math.comb(m_cnt, b) for b in range(max_b + 1))
        sw_m = 0
        if m_cnt >= warn_medium:
            max_a = min(h_cnt, block_high - 1)
            sw_m = math.comb(m_cnt - 1, warn_medium - 1) * sum(math.comb(h_cnt, a) for a in range(max_a + 1))

        beta_h = Fraction(sw_h, denom_active)
        beta_m = Fraction(sw_m, denom_active)
        for idx in high_indices:
            swings_all[idx] = sw_h * dummy_mult
            betas[idx] = beta_h
        for idx in med_indices:
            swings_all[idx] = sw_m * dummy_mult
            betas[idx] = beta_m
        return swings_all, betas, is_veto, v_empty, v_full

    # General exact path with compound-rule players C + symmetric H0 / M0 classes.
    h0 = len(high_indices)
    m0 = len(med_indices)
    c_cnt = len(comp_indices)

    comp_rules = [findings[idx]["rule"] for idx in comp_indices]
    comp_is_high = [1 if findings[idx]["severity"] == "high" else 0 for idx in comp_indices]
    comp_is_med = [1 if findings[idx]["severity"] == "medium" else 0 for idx in comp_indices]

    subset_info: list[tuple[frozenset[str], int, int]] = []
    for mask in range(1 << c_cnt):
        rset: set[str] = set()
        ch = 0
        cm = 0
        for bit in range(c_cnt):
            if mask & (1 << bit):
                rset.add(comp_rules[bit])
                ch += comp_is_high[bit]
                cm += comp_is_med[bit]
        subset_info.append((frozenset(rset), ch, cm))

    # 1. Exact Banzhaf swings for each compound player i in C.
    for bit, idx in enumerate(comp_indices):
        bit_mask = 1 << bit
        sw_i = 0
        for mask in range(1 << c_cnt):
            if mask & bit_mask:
                continue
            r_before, ch_before, cm_before = subset_info[mask]
            r_after, ch_after, cm_after = subset_info[mask | bit_mask]
            for a in range(h0 + 1):
                comb_a = math.comb(h0, a)
                for b in range(m0 + 1):
                    v_before = sra._eval_coalition(
                        r_before,
                        ch_before + a,
                        cm_before + b,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    v_after = sra._eval_coalition(
                        r_after,
                        ch_after + a,
                        cm_after + b,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    diff = v_after - v_before
                    if diff:
                        sw_i += diff * comb_a * math.comb(m0, b)
        swings_all[idx] = sw_i * dummy_mult
        betas[idx] = Fraction(sw_i, denom_active)

    # 2. Exact Banzhaf swings for representative non-compound high player (symmetric across H0).
    if h0 > 0:
        sw_h = 0
        for mask in range(1 << c_cnt):
            r_sub, ch, cm = subset_info[mask]
            for a in range(h0):
                comb_a = math.comb(h0 - 1, a)
                for b in range(m0 + 1):
                    v_before = sra._eval_coalition(
                        r_sub,
                        ch + a,
                        cm + b,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    v_after = sra._eval_coalition(
                        r_sub,
                        ch + a + 1,
                        cm + b,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    diff = v_after - v_before
                    if diff:
                        sw_h += diff * comb_a * math.comb(m0, b)
        beta_h = Fraction(sw_h, denom_active)
        for idx in high_indices:
            swings_all[idx] = sw_h * dummy_mult
            betas[idx] = beta_h

    # 3. Exact Banzhaf swings for representative non-compound medium player (symmetric across M0).
    if m0 > 0:
        sw_m = 0
        for mask in range(1 << c_cnt):
            r_sub, ch, cm = subset_info[mask]
            for a in range(h0 + 1):
                comb_a = math.comb(h0, a)
                for b in range(m0):
                    v_before = sra._eval_coalition(
                        r_sub,
                        ch + a,
                        cm + b,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    v_after = sra._eval_coalition(
                        r_sub,
                        ch + a,
                        cm + b + 1,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    diff = v_after - v_before
                    if diff:
                        sw_m += diff * comb_a * math.comb(m0 - 1, b)
        beta_m = Fraction(sw_m, denom_active)
        for idx in med_indices:
            swings_all[idx] = sw_m * dummy_mult
            betas[idx] = beta_m

    return swings_all, betas, is_veto, v_empty, v_full


def exact_banzhaf_bruteforce(
    findings: Sequence[Any],
    *,
    target_decision: str,
    plan_status: str = "ok",
    predicted_p90: float = 0.0,
    budget_s: float | None = None,
) -> list[float]:
    """Reference 2^n brute-force Banzhaf enumeration calling verdict.decide() directly (n <= 14)."""
    norm = sra._normalize_findings(findings)
    n = len(norm)
    if n == 0:
        return []
    if n > 14:
        raise ValueError(f"brute-force Banzhaf enumeration requires n <= 14, got {n}")

    finding_objs = [
        Finding(rule=item["rule"], severity=item["severity"], message=item["message"])
        for item in norm
    ]
    v_cache: list[int] = [0] * (1 << n)
    for mask in range(1 << n):
        subset = [finding_objs[i] for i in range(n) if mask & (1 << i)]
        dec = verdict.decide(
            FindingsDoc(findings=subset, authority="format"),
            plan_status,
            predicted_p90=predicted_p90,
            budget_s=budget_s,
        ).decision
        v_cache[mask] = sra._target_reached(dec, target_decision)

    denom = 1 << (n - 1)
    betas: list[float] = []
    for i in range(n):
        bit = 1 << i
        swings = 0
        for mask in range(1 << n):
            if mask & bit:
                continue
            swings += v_cache[mask | bit] - v_cache[mask]
        betas.append(float(Fraction(swings, denom)))
    return betas


def compute_verdict_banzhaf(
    envelope: Mapping[str, Any],
    *,
    block_high: int | None = None,
    warn_medium: int | None = None,
) -> dict[str, Any]:
    """Compute exact Banzhaf power indices & veto-player sensitivity for a verdict envelope."""
    started = time.perf_counter()
    verdict_obj = envelope.get("verdict") if isinstance(envelope.get("verdict"), Mapping) else {}
    exec_obj = envelope.get("execution") if isinstance(envelope.get("execution"), Mapping) else {}
    raw_findings = envelope.get("findings") or []

    decision = str(verdict_obj.get("decision", "allow"))
    plan_status = str(exec_obj.get("plan_status", "ok"))
    budget_ok = bool(verdict_obj.get("budget_ok", True))

    eff_block_high = config.SETTINGS.verdict.block_high if block_high is None else int(block_high)
    eff_warn_medium = config.SETTINGS.verdict.warn_medium if warn_medium is None else int(warn_medium)

    norm_findings = sra._normalize_findings(raw_findings)
    swings_all, betas, is_veto, v_empty, v_full = _exact_analytical_banzhaf(
        norm_findings,
        target_decision=decision,
        plan_status=plan_status,
        budget_ok=budget_ok,
        block_high=eff_block_high,
        warn_medium=eff_warn_medium,
    )

    total_beta = sum(betas, Fraction(0))
    rows: list[dict[str, Any]] = []
    for item, sw, beta, veto in zip(norm_findings, swings_all, betas, is_veto, strict=True):
        norm_idx = (beta / total_beta) if total_beta > 0 else Fraction(0)
        rows.append(
            {
                "index": item["index"],
                "rule": item["rule"],
                "severity": item["severity"],
                "swings": sw,
                "banzhaf_value": float(beta),
                "banzhaf_exact": f"{beta.numerator}/{beta.denominator}",
                "normalized_banzhaf": float(norm_idx),
                "normalized_exact": f"{norm_idx.numerator}/{norm_idx.denominator}",
                "is_veto_player": veto,
                "is_dummy_player": sw == 0,
            }
        )

    rows.sort(key=lambda row: (-row["banzhaf_value"], row["rule"], row["index"]))
    veto_rules = [row["rule"] for row in rows if row["is_veto_player"]]
    dummy_count = sum(1 for row in rows if row["is_dummy_player"])

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 4)
    return {
        "schema_version": SCHEMA_VERSION,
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
            "total_banzhaf": float(total_beta),
            "normalized_sum": 1.0 if total_beta > 0 else 0.0,
            "veto_players": veto_rules,
            "veto_count": len(veto_rules),
        },
        "finding_count": len(norm_findings),
        "active_players": len(norm_findings) - dummy_count,
        "dummy_players": dummy_count,
        "attributions": rows,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Cross-verify exact analytical Banzhaf indices against 2^n brute-force enumeration."""
    cfg_bh = config.SETTINGS.verdict.block_high
    cfg_wm = config.SETTINGS.verdict.warn_medium
    cases: list[tuple[str, dict[str, Any], int, int]] = [
        (
            "block_single_veto",
            {
                "verdict": {"decision": "block", "budget_ok": True},
                "execution": {"plan_status": "ok"},
                "findings": [
                    {"rule": "r.high1", "severity": "high", "message": "h1"},
                    {"rule": "r.med1", "severity": "medium", "message": "m1"},
                    {"rule": "r.low1", "severity": "low", "message": "l1"},
                ],
            },
            cfg_bh,
            cfg_wm,
        ),
        (
            "block_multi_high",
            {
                "verdict": {"decision": "block", "budget_ok": True},
                "execution": {"plan_status": "ok"},
                "findings": [
                    {"rule": "r.high1", "severity": "high", "message": "h1"},
                    {"rule": "r.high2", "severity": "high", "message": "h2"},
                    {"rule": "r.high3", "severity": "high", "message": "h3"},
                    {"rule": "r.low1", "severity": "low", "message": "l1"},
                ],
            },
            cfg_bh,
            cfg_wm,
        ),
        (
            "warn_pure_medium",
            {
                "verdict": {"decision": "warn", "budget_ok": True},
                "execution": {"plan_status": "ok"},
                "findings": [
                    {"rule": "r.med1", "severity": "medium", "message": "m1"},
                    {"rule": "r.med2", "severity": "medium", "message": "m2"},
                    {"rule": "r.med3", "severity": "medium", "message": "m3"},
                    {"rule": "r.info1", "severity": "info", "message": "i1"},
                ],
            },
            cfg_bh,
            cfg_wm,
        ),
        (
            "block_compound_apk",
            {
                "verdict": {"decision": "block", "budget_ok": True},
                "execution": {"plan_status": "ok"},
                "findings": [
                    {"rule": "apk.cleartext_traffic", "severity": "medium", "message": "ct"},
                    {"rule": "apk.exported.unprotected", "severity": "medium", "message": "exp"},
                    {"rule": "apk.debuggable", "severity": "medium", "message": "dbg"},
                    {"rule": "r.high1", "severity": "high", "message": "h1"},
                    {"rule": "r.low1", "severity": "low", "message": "l1"},
                ],
            },
            cfg_bh,
            cfg_wm,
        ),
        (
            "warn_disjunctive_2_2",
            {
                "verdict": {"decision": "warn", "budget_ok": True},
                "execution": {"plan_status": "ok"},
                "findings": [
                    {"rule": "r.h1", "severity": "high", "message": "h1"},
                    {"rule": "r.h2", "severity": "high", "message": "h2"},
                    {"rule": "r.m1", "severity": "medium", "message": "m1"},
                    {"rule": "r.m2", "severity": "medium", "message": "m2"},
                    {"rule": "r.m3", "severity": "medium", "message": "m3"},
                ],
            },
            2,
            2,
        ),
    ]

    max_diff = 0.0
    checked = 0
    for name, env, bh, wm in cases:
        res = compute_verdict_banzhaf(env, block_high=bh, warn_medium=wm)
        if name == "block_single_veto" and bh == 1 and res["game"]["veto_players"] != ["r.high1"]:
            raise AssertionError(f"expected veto player ['r.high1'], got {res['game']['veto_players']}")
        if bh == cfg_bh and wm == cfg_wm:
            bf = exact_banzhaf_bruteforce(
                env["findings"],
                target_decision=env["verdict"]["decision"],
                plan_status=env["execution"]["plan_status"],
            )
            by_idx = {row["index"]: row["banzhaf_value"] for row in res["attributions"]}
            for idx, bf_val in enumerate(bf):
                diff = abs(by_idx[idx] - bf_val)
                max_diff = max(max_diff, diff)
                if diff > 1e-12:
                    raise AssertionError(f"mismatch on {name}[{idx}]: analytical={by_idx[idx]} bf={bf_val}")
            checked += 1

    return {"pass": True, "bruteforce_cases_verified": checked, "max_abs_diff": max_diff}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="banzhaf_power_index",
        description="Compute exact zero-weight Banzhaf power indices & veto players for a verdict envelope.",
    )
    parser.add_argument("envelope", nargs="?", help="Path to a JSON scan/verdict envelope file.")
    parser.add_argument("--self-check", action="store_true", help="Cross-verify analytical vs 2^n brute-force.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.envelope:
            parser.error("envelope path is required unless --self-check is passed")
        raw = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
        out = compute_verdict_banzhaf(raw)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
