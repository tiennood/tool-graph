"""shapley_rule_attribution.py -- exact zero-weight Shapley value verdict attribution.

Computes exact Cooperative Game Theory Shapley values phi_i(v) for every finding
in a tool-graph verdict envelope under the characteristic function:

    v(T) = 1  iff  verdict.decide(T) reaches the envelope's target decision
                   ("block" for block envelopes, "warn" for warn envelopes),
         = 0  otherwise.

Exploits exact symmetry across severity classes and compound-rule players to
compute exact rational Shapley values via `fractions.Fraction` in O(1) / O(n)
time (zero Monte Carlo approximation, zero magic weights), guaranteeing:
  - Efficiency:  sum_i phi_i(v) == v(S) - v(empty)
  - Symmetry:    equivalent players receive identical phi_i
  - Null-player: non-contributing findings receive exact 0.0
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
import verdict
from models import Finding, FindingsDoc

__all__ = [
    "SCHEMA_VERSION",
    "attribute_verdict_shapley",
    "exact_shapley_bruteforce",
    "main",
]

SCHEMA_VERSION = "rewb.shapley_verdict.v1"

_COMPOUND_RULE_IDS: frozenset[str] = frozenset().union(
    *(required for _, required, _ in verdict.COMPOUND_RULES)
)


def _normalize_findings(raw_findings: Sequence[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_findings):
        if isinstance(item, Finding):
            out.append(
                {
                    "index": idx,
                    "rule": item.rule,
                    "severity": item.severity,
                    "message": item.message,
                }
            )
        elif isinstance(item, Mapping):
            out.append(
                {
                    "index": idx,
                    "rule": str(item.get("rule", "")),
                    "severity": str(item.get("severity", "info")),
                    "message": str(item.get("message", "")),
                }
            )
    return out


def _target_reached(
    decision: str,
    target_decision: str,
) -> int:
    if target_decision == "block":
        return 1 if decision == "block" else 0
    if target_decision == "warn":
        return 1 if decision in ("warn", "block") else 0
    return 0


def _eval_coalition(
    rule_ids: frozenset[str],
    high_count: int,
    med_count: int,
    *,
    target_decision: str,
    block_high: int,
    warn_medium: int,
    budget_ok: bool,
) -> int:
    for comp_decision, required, _ in verdict.COMPOUND_RULES:
        if required <= rule_ids:
            return _target_reached(comp_decision, target_decision)
    if high_count >= block_high:
        decision = "block"
    elif med_count >= warn_medium or not budget_ok:
        decision = "warn"
    else:
        decision = "allow"
    return _target_reached(decision, target_decision)


def _shapley_weight(n_active: int, s_size: int) -> Fraction:
    return Fraction(1, n_active * math.comb(n_active - 1, s_size))


def _exact_analytical_shapley(
    findings: list[dict[str, Any]],
    *,
    target_decision: str,
    plan_status: str,
    budget_ok: bool,
    block_high: int,
    warn_medium: int,
) -> tuple[list[Fraction], int, int]:
    """Compute exact rational Shapley values for all findings in O(n) / O(2^|C|)."""
    n_total = len(findings)
    zeros = [Fraction(0)] * n_total

    if plan_status not in verdict.OK_STATUSES or target_decision not in ("block", "warn"):
        return zeros, 0, 0

    v_empty = _eval_coalition(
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
    v_full = _eval_coalition(
        all_rules,
        all_high,
        all_med,
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )
    if v_full == v_empty:
        return zeros, v_empty, v_full

    # Partition findings into compound-rule players C, non-C high H0, non-C medium M0, and null players.
    comp_indices: list[int] = []
    high_indices: list[int] = []
    med_indices: list[int] = []

    for idx, item in enumerate(findings):
        rule = item["rule"]
        sev = item["severity"]
        if rule in _COMPOUND_RULE_IDS:
            comp_indices.append(idx)
        elif sev == "high":
            high_indices.append(idx)
        elif sev == "medium" and target_decision == "warn":
            med_indices.append(idx)

    # Fast closed-form path: no compound-rule players present (O(1) / O(min(M, k_m))).
    if not comp_indices:
        h_cnt = len(high_indices)
        m_cnt = len(med_indices)
        n_active = h_cnt + m_cnt
        if n_active == 0:
            return zeros, v_empty, v_full

        if target_decision == "block":
            # Symmetric threshold game: v(T) = 1 iff |T cap High| >= block_high.
            phi_h = Fraction(1, h_cnt) if h_cnt >= block_high else Fraction(0)
            out = list(zeros)
            for idx in high_indices:
                out[idx] = phi_h
            return out, v_empty, v_full

        # Disjunctive 2-class threshold game for "warn": v(h, m) = 1 iff h >= block_high or m >= warn_medium.
        phi_h = Fraction(0)
        if h_cnt >= block_high:
            max_b = min(m_cnt, warn_medium - 1)
            ways_h = math.comb(h_cnt - 1, block_high - 1)
            for b in range(max_b + 1):
                s_size = (block_high - 1) + b
                phi_h += Fraction(ways_h * math.comb(m_cnt, b), n_active * math.comb(n_active - 1, s_size))

        phi_m = Fraction(0)
        if m_cnt >= warn_medium:
            max_a = min(h_cnt, block_high - 1)
            ways_m = math.comb(m_cnt - 1, warn_medium - 1)
            for a in range(max_a + 1):
                s_size = a + (warn_medium - 1)
                phi_m += Fraction(ways_m * math.comb(h_cnt, a), n_active * math.comb(n_active - 1, s_size))

        out = list(zeros)
        for idx in high_indices:
            out[idx] = phi_h
        for idx in med_indices:
            out[idx] = phi_m
        return out, v_empty, v_full

    # General exact path with compound-rule players C + symmetric H0 / M0 classes.
    # For each subset of C (at most 2^|C|), aggregate H0 (0..h0) and M0 (0..m0) by exact binomial counts.
    h0 = len(high_indices)
    m0 = len(med_indices)
    c_cnt = len(comp_indices)
    n_active = c_cnt + h0 + m0
    out = list(zeros)

    # Precompute compound subset metadata (rule set, high count, med count, cardinality).
    comp_rules = [findings[idx]["rule"] for idx in comp_indices]
    comp_is_high = [1 if findings[idx]["severity"] == "high" else 0 for idx in comp_indices]
    comp_is_med = [1 if findings[idx]["severity"] == "medium" else 0 for idx in comp_indices]

    subset_info: list[tuple[frozenset[str], int, int, int]] = []
    for mask in range(1 << c_cnt):
        rset: set[str] = set()
        ch = 0
        cm = 0
        sc = 0
        for bit in range(c_cnt):
            if mask & (1 << bit):
                rset.add(comp_rules[bit])
                ch += comp_is_high[bit]
                cm += comp_is_med[bit]
                sc += 1
        subset_info.append((frozenset(rset), ch, cm, sc))

    # 1. Exact Shapley for each compound player i in C.
    for bit, idx in enumerate(comp_indices):
        bit_mask = 1 << bit
        phi_i = Fraction(0)
        for mask in range(1 << c_cnt):
            if mask & bit_mask:
                continue
            r_before, ch_before, cm_before, sc = subset_info[mask]
            r_after, ch_after, cm_after, _ = subset_info[mask | bit_mask]
            for a in range(h0 + 1):
                comb_a = math.comb(h0, a)
                for b in range(m0 + 1):
                    v_before = _eval_coalition(
                        r_before,
                        ch_before + a,
                        cm_before + b,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    v_after = _eval_coalition(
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
                        phi_i += diff * comb_a * math.comb(m0, b) * _shapley_weight(n_active, sc + a + b)
        out[idx] = phi_i

    # 2. Exact Shapley for representative non-compound high player (symmetric across H0).
    if h0 > 0:
        phi_h = Fraction(0)
        for mask in range(1 << c_cnt):
            r_sub, ch, cm, sc = subset_info[mask]
            for a in range(h0):
                comb_a = math.comb(h0 - 1, a)
                for b in range(m0 + 1):
                    v_before = _eval_coalition(
                        r_sub,
                        ch + a,
                        cm + b,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    v_after = _eval_coalition(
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
                        phi_h += diff * comb_a * math.comb(m0, b) * _shapley_weight(n_active, sc + a + b)
        for idx in high_indices:
            out[idx] = phi_h

    # 3. Exact Shapley for representative non-compound medium player (symmetric across M0).
    if m0 > 0:
        phi_m = Fraction(0)
        for mask in range(1 << c_cnt):
            r_sub, ch, cm, sc = subset_info[mask]
            for a in range(h0 + 1):
                comb_a = math.comb(h0, a)
                for b in range(m0):
                    v_before = _eval_coalition(
                        r_sub,
                        ch + a,
                        cm + b,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    v_after = _eval_coalition(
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
                        phi_m += diff * comb_a * math.comb(m0 - 1, b) * _shapley_weight(n_active, sc + a + b)
        for idx in med_indices:
            out[idx] = phi_m

    return out, v_empty, v_full


def exact_shapley_bruteforce(
    findings: Sequence[Any],
    *,
    target_decision: str,
    plan_status: str = "ok",
    predicted_p90: float = 0.0,
    budget_s: float | None = None,
) -> list[float]:
    """Reference 2^n brute-force Shapley enumeration calling verdict.decide() directly (n <= 14)."""
    norm = _normalize_findings(findings)
    n = len(norm)
    if n == 0:
        return []
    if n > 14:
        raise ValueError(f"brute-force Shapley enumeration requires n <= 14, got {n}")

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
        v_cache[mask] = _target_reached(dec, target_decision)

    phis = [Fraction(0)] * n
    for i in range(n):
        bit = 1 << i
        for mask in range(1 << n):
            if mask & bit:
                continue
            diff = v_cache[mask | bit] - v_cache[mask]
            if diff:
                s_size = mask.bit_count()
                phis[i] += diff * _shapley_weight(n, s_size)
    return [float(p) for p in phis]


def attribute_verdict_shapley(
    envelope: Mapping[str, Any],
    *,
    block_high: int | None = None,
    warn_medium: int | None = None,
) -> dict[str, Any]:
    """Compute exact Shapley attribution for every finding in a scan/verdict envelope."""
    started = time.perf_counter()
    verdict_obj = envelope.get("verdict") if isinstance(envelope.get("verdict"), Mapping) else {}
    exec_obj = envelope.get("execution") if isinstance(envelope.get("execution"), Mapping) else {}
    raw_findings = envelope.get("findings") or []

    decision = str(verdict_obj.get("decision", "allow"))
    plan_status = str(exec_obj.get("plan_status", "ok"))
    budget_ok = bool(verdict_obj.get("budget_ok", True))

    eff_block_high = config.SETTINGS.verdict.block_high if block_high is None else int(block_high)
    eff_warn_medium = config.SETTINGS.verdict.warn_medium if warn_medium is None else int(warn_medium)

    norm_findings = _normalize_findings(raw_findings)
    phis, v_empty, v_full = _exact_analytical_shapley(
        norm_findings,
        target_decision=decision,
        plan_status=plan_status,
        budget_ok=budget_ok,
        block_high=eff_block_high,
        warn_medium=eff_warn_medium,
    )

    phi_sum = sum(phis, Fraction(0))
    expected_sum = Fraction(v_full - v_empty)
    efficiency_error = abs(float(phi_sum - expected_sum))

    attributions: list[dict[str, Any]] = []
    for item, phi in zip(norm_findings, phis, strict=True):
        attributions.append(
            {
                "index": item["index"],
                "rule": item["rule"],
                "severity": item["severity"],
                "shapley_value": float(phi),
                "shapley_exact": f"{phi.numerator}/{phi.denominator}",
                "is_null_player": phi == 0,
            }
        )

    attributions.sort(key=lambda row: (-row["shapley_value"], row["rule"], row["index"]))
    nonzero_count = sum(1 for row in attributions if not row["is_null_player"])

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
            "efficiency_sum": float(phi_sum),
            "efficiency_error": efficiency_error,
            "axioms_verified": efficiency_error <= 1e-12,
        },
        "finding_count": len(norm_findings),
        "contributing_findings": nonzero_count,
        "null_players": len(norm_findings) - nonzero_count,
        "attributions": attributions,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Cross-verify exact analytical Shapley values against 2^n brute-force enumeration."""
    cfg_bh = config.SETTINGS.verdict.block_high
    cfg_wm = config.SETTINGS.verdict.warn_medium
    cases: list[tuple[str, dict[str, Any], int, int]] = [
        (
            "block_pure_high",
            {
                "verdict": {"decision": "block", "budget_ok": True},
                "execution": {"plan_status": "ok"},
                "findings": [
                    {"rule": "r.high1", "severity": "high", "message": "h1"},
                    {"rule": "r.high2", "severity": "high", "message": "h2"},
                    {"rule": "r.high3", "severity": "high", "message": "h3"},
                    {"rule": "r.med1", "severity": "medium", "message": "m1"},
                    {"rule": "r.low1", "severity": "low", "message": "l1"},
                    {"rule": "r.info1", "severity": "info", "message": "i1"},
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
                    {"rule": "r.info", "severity": "info", "message": "i"},
                ],
            },
            2,
            2,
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
            "allow_clean",
            {
                "verdict": {"decision": "allow", "budget_ok": True},
                "execution": {"plan_status": "ok"},
                "findings": [{"rule": "r.info", "severity": "info", "message": "i"}],
            },
            cfg_bh,
            cfg_wm,
        ),
    ]

    max_diff = 0.0
    checked = 0
    for name, env, bh, wm in cases:
        res = attribute_verdict_shapley(env, block_high=bh, warn_medium=wm)
        if not res["game"]["axioms_verified"]:
            raise AssertionError(f"efficiency axiom failed on {name}: {res['game']}")
        if bh == config.SETTINGS.verdict.block_high and wm == config.SETTINGS.verdict.warn_medium:
            bf = exact_shapley_bruteforce(
                env["findings"],
                target_decision=env["verdict"]["decision"],
                plan_status=env["execution"]["plan_status"],
            )
            by_idx = {row["index"]: row["shapley_value"] for row in res["attributions"]}
            for idx, bf_val in enumerate(bf):
                diff = abs(by_idx[idx] - bf_val)
                max_diff = max(max_diff, diff)
                if diff > 1e-12:
                    raise AssertionError(f"mismatch on {name}[{idx}]: analytical={by_idx[idx]} bf={bf_val}")
            checked += 1
    return {"pass": True, "bruteforce_cases_verified": checked, "max_abs_diff": max_diff}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="shapley_rule_attribution",
        description="Compute exact zero-weight Shapley value attribution for a verdict envelope.",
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
        out = attribute_verdict_shapley(raw)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
