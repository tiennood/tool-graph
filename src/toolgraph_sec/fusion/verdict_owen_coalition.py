"""verdict_owen_coalition.py -- exact Cooperative Game Theory Owen value (a priori unions).

Computes exact rational Owen values Owen_i(v, B) using `fractions.Fraction` for
findings partitioned into tool-family unions B = {B_1, ..., B_m}:
  - Two-level coalition bargaining: unions arrive in random order, and findings
    within each union arrive in contiguous random order.
  - Prevents multi-finding inflation: a noisy tool emitting 4 redundant high
    findings shares its union's quotient-game Shapley credit instead of taking
    4/5 of the verdict attribution away from a single-finding tool.
  - Guarantees exact axioms in `Fraction`:
      1. Efficiency:    sum_i Owen_i(v, B) == v(S) - v(empty)
      2. Quotient-Game: sum_{i in B_k} Owen_i(v, B) == Shapley_k(v / B)
      3. Singleton Reduction: Owen_i(v, {{1},...,{n}}) == Shapley_i(v)

Zero magic weights, exact DP over capped coalition states (O(m^2) exact rational),
reuses `shapley_rule_attribution` coalition semantics.
"""

from __future__ import annotations

import argparse
import itertools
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
    "attribute_verdict_owen",
    "exact_owen_bruteforce",
    "main",
]

SCHEMA_VERSION = "rewb.owen_verdict.v1"

_COMPOUND_LIST: tuple[str, ...] = tuple(sorted(sra._COMPOUND_RULE_IDS))
_COMPOUND_BIT: dict[str, int] = {rule: (1 << idx) for idx, rule in enumerate(_COMPOUND_LIST)}


def _union_key_for_finding(
    raw_item: Any,
    norm_item: dict[str, Any],
    union_map: Mapping[str, str] | None,
) -> str:
    rule = norm_item["rule"]
    if union_map is not None and rule in union_map:
        return str(union_map[rule])
    if isinstance(raw_item, Mapping):
        for key in ("tool", "source", "union"):
            val = raw_item.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    if "." in rule:
        return rule.split(".", 1)[0]
    return rule or "unknown"


def _mask_to_rules(comp_mask: int) -> frozenset[str]:
    if comp_mask == 0:
        return frozenset()
    return frozenset(rule for idx, rule in enumerate(_COMPOUND_LIST) if comp_mask & (1 << idx))


def _eval_state(
    comp_mask: int,
    h_cap: int,
    m_cap: int,
    *,
    target_decision: str,
    block_high: int,
    warn_medium: int,
    budget_ok: bool,
) -> int:
    return sra._eval_coalition(
        _mask_to_rules(comp_mask),
        h_cap,
        m_cap,
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )


def _player_state(item: dict[str, Any], *, target_decision: str) -> tuple[int, int, int]:
    cm = _COMPOUND_BIT.get(item["rule"], 0)
    h = 1 if item["severity"] == "high" else 0
    m = 1 if (item["severity"] == "medium" and target_decision == "warn") else 0
    return cm, h, m


def _subset_dp(
    states: list[tuple[int, int, int]],
    *,
    block_high: int,
    warn_medium: int,
) -> dict[tuple[int, int, int, int], int]:
    """Exact subset-count DP: returns {(size, comp_mask, h_cap, m_cap): count}."""
    dp: dict[tuple[int, int, int, int], int] = {(0, 0, 0, 0): 1}
    for cm, dh, dm in states:
        next_dp = dict(dp)
        for (sz, cur_cm, cur_h, cur_m), cnt in dp.items():
            key = (
                sz + 1,
                cur_cm | cm,
                min(block_high, cur_h + dh),
                min(warn_medium, cur_m + dm),
            )
            next_dp[key] = next_dp.get(key, 0) + cnt
        dp = next_dp
    return dp


def _shapley_w(n: int, s: int) -> Fraction:
    return Fraction(1, n * math.comb(n - 1, s))


def _exact_analytical_owen(
    findings: list[dict[str, Any]],
    union_keys: list[str],
    *,
    target_decision: str,
    plan_status: str,
    budget_ok: bool,
    block_high: int,
    warn_medium: int,
) -> tuple[list[Fraction], dict[str, Fraction], dict[str, Fraction], int, int]:
    """Compute exact rational (owen_values, union_owen_totals, quotient_shapley, v_empty, v_full)."""
    n_total = len(findings)
    zeros = [Fraction(0)] * n_total
    unique_unions = sorted(set(union_keys))
    zero_unions = {u: Fraction(0) for u in unique_unions}

    if n_total == 0 or plan_status not in verdict.OK_STATUSES or target_decision not in ("block", "warn"):
        return zeros, dict(zero_unions), dict(zero_unions), 0, 0

    v_empty = _eval_state(
        0,
        0,
        0,
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )
    full_cm = 0
    full_h = 0
    full_m = 0
    p_states: list[tuple[int, int, int]] = []
    for item in findings:
        cm, h, m = _player_state(item, target_decision=target_decision)
        p_states.append((cm, h, m))
        full_cm |= cm
        full_h = min(block_high, full_h + h)
        full_m = min(warn_medium, full_m + m)

    v_full = _eval_state(
        full_cm,
        full_h,
        full_m,
        target_decision=target_decision,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )
    if v_full == v_empty:
        return zeros, dict(zero_unions), dict(zero_unions), v_empty, v_full

    # Group active players into active unions (dropping strict null players & null unions
    # preserves exact Owen values identically by the binomial absorption identity).
    union_active_indices: dict[str, list[int]] = {}
    for idx, (ukey, st) in enumerate(zip(union_keys, p_states, strict=True)):
        if st != (0, 0, 0):
            union_active_indices.setdefault(ukey, []).append(idx)

    active_unions = sorted(union_active_indices)
    m_act = len(active_unions)
    if m_act == 0:
        return zeros, dict(zero_unions), dict(zero_unions), v_empty, v_full

    # Aggregate state per active union (whole union as a single player in the quotient game v / B).
    union_agg_state: dict[str, tuple[int, int, int]] = {}
    for ukey in active_unions:
        u_cm = 0
        u_h = 0
        u_m = 0
        for idx in union_active_indices[ukey]:
            cm, h, m = p_states[idx]
            u_cm |= cm
            u_h = min(block_high, u_h + h)
            u_m = min(warn_medium, u_m + m)
        union_agg_state[ukey] = (u_cm, u_h, u_m)

    owen_vals = list(zeros)
    union_totals = dict(zero_unions)
    quotient_shapley = dict(zero_unions)

    for k_pos, ukey in enumerate(active_unions):
        other_union_states = [union_agg_state[u] for pos, u in enumerate(active_unions) if pos != k_pos]
        outer_dp = _subset_dp(other_union_states, block_high=block_high, warn_medium=warn_medium)

        # Quotient-game Shapley value for union B_k
        u_cm, u_h, u_m = union_agg_state[ukey]
        q_phi = Fraction(0)
        for (s_out, o_cm, o_h, o_m), cnt_out in outer_dp.items():
            v_before = _eval_state(
                o_cm,
                o_h,
                o_m,
                target_decision=target_decision,
                block_high=block_high,
                warn_medium=warn_medium,
                budget_ok=budget_ok,
            )
            v_after = _eval_state(
                o_cm | u_cm,
                min(block_high, o_h + u_h),
                min(warn_medium, o_m + u_m),
                target_decision=target_decision,
                block_high=block_high,
                warn_medium=warn_medium,
                budget_ok=budget_ok,
            )
            diff = v_after - v_before
            if diff:
                q_phi += diff * cnt_out * _shapley_w(m_act, s_out)
        quotient_shapley[ukey] = q_phi

        # Compress outer_dp by weighted probability per (o_cm, o_h, o_m) state!
        outer_state_weights: dict[tuple[int, int, int], Fraction] = {}
        for (s_out, o_cm, o_h, o_m), cnt_out in outer_dp.items():
            w = cnt_out * _shapley_w(m_act, s_out)
            sk = (o_cm, o_h, o_m)
            outer_state_weights[sk] = outer_state_weights.get(sk, Fraction(0)) + w

        # Exact Owen value for each active player i in union B_k (group identical player states inside B_k).
        bk_indices = union_active_indices[ukey]
        bk_act = len(bk_indices)
        computed_by_state: dict[tuple[int, int, int], Fraction] = {}

        for p_pos, idx in enumerate(bk_indices):
            i_state = p_states[idx]
            if i_state in computed_by_state:
                owen_vals[idx] = computed_by_state[i_state]
                continue

            other_in_states = [p_states[j] for pos, j in enumerate(bk_indices) if pos != p_pos]
            inner_dp = _subset_dp(other_in_states, block_high=block_high, warn_medium=warn_medium)
            inner_state_weights: dict[tuple[int, int, int], Fraction] = {}
            for (s_in, i_cm, i_h, i_m), cnt_in in inner_dp.items():
                w = cnt_in * _shapley_w(bk_act, s_in)
                sk = (i_cm, i_h, i_m)
                inner_state_weights[sk] = inner_state_weights.get(sk, Fraction(0)) + w

            add_cm, add_h, add_m = i_state
            phi_i = Fraction(0)
            for (o_cm, o_h, o_m), w_out in outer_state_weights.items():
                for (i_cm, i_h, i_m), w_in in inner_state_weights.items():
                    pre_cm = o_cm | i_cm
                    pre_h = min(block_high, o_h + i_h)
                    pre_m = min(warn_medium, o_m + i_m)
                    v_before = _eval_state(
                        pre_cm,
                        pre_h,
                        pre_m,
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    v_after = _eval_state(
                        pre_cm | add_cm,
                        min(block_high, pre_h + add_h),
                        min(warn_medium, pre_m + add_m),
                        target_decision=target_decision,
                        block_high=block_high,
                        warn_medium=warn_medium,
                        budget_ok=budget_ok,
                    )
                    diff = v_after - v_before
                    if diff:
                        phi_i += diff * w_out * w_in

            computed_by_state[i_state] = phi_i
            owen_vals[idx] = phi_i

        union_totals[ukey] = sum((owen_vals[i] for i in bk_indices), Fraction(0))

    return owen_vals, union_totals, quotient_shapley, v_empty, v_full


def exact_owen_bruteforce(
    findings: Sequence[Any],
    *,
    target_decision: str,
    union_map: Mapping[str, str] | None = None,
    plan_status: str = "ok",
    predicted_p90: float = 0.0,
    budget_s: float | None = None,
) -> list[float]:
    """Reference brute-force Owen value over all union-respecting permutations calling verdict.decide()."""
    norm = sra._normalize_findings(findings)
    n = len(norm)
    if n == 0:
        return []
    if n > 8:
        raise ValueError(f"brute-force Owen permutation check requires n <= 8, got {n}")

    union_keys = [_union_key_for_finding(raw, nm, union_map) for raw, nm in zip(findings, norm, strict=True)]
    finding_objs = [
        Finding(rule=item["rule"], severity=item["severity"], message=item["message"])
        for item in norm
    ]

    groups: dict[str, list[int]] = {}
    for idx, uk in enumerate(union_keys):
        groups.setdefault(uk, []).append(idx)
    group_names = sorted(groups)

    # Cache v(mask) via verdict.decide()
    v_cache: dict[int, int] = {}

    def _v(mask: int) -> int:
        if mask not in v_cache:
            subset = [finding_objs[i] for i in range(n) if mask & (1 << i)]
            dec = verdict.decide(
                FindingsDoc(findings=subset, authority="format"),
                plan_status,
                predicted_p90=predicted_p90,
                budget_s=budget_s,
            ).decision
            v_cache[mask] = sra._target_reached(dec, target_decision)
        return v_cache[mask]

    totals = [0] * n
    perm_count = 0
    for u_order in itertools.permutations(group_names):
        inner_perms = [list(itertools.permutations(groups[u])) for u in u_order]
        for combo in itertools.product(*inner_perms):
            perm_count += 1
            mask = 0
            prev_v = _v(0)
            for grp_perm in combo:
                for idx in grp_perm:
                    mask |= 1 << idx
                    cur_v = _v(mask)
                    totals[idx] += cur_v - prev_v
                    prev_v = cur_v

    return [float(Fraction(t, perm_count)) for t in totals]


def attribute_verdict_owen(
    envelope: Mapping[str, Any],
    *,
    block_high: int | None = None,
    warn_medium: int | None = None,
    union_map: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compute exact Owen value attribution grouped by tool-family unions."""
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
    union_keys = [
        _union_key_for_finding(raw, nm, union_map)
        for raw, nm in zip(raw_findings, norm_findings, strict=True)
    ]

    owen_vals, union_totals, quotient_shapley, v_empty, v_full = _exact_analytical_owen(
        norm_findings,
        union_keys,
        target_decision=decision,
        plan_status=plan_status,
        budget_ok=budget_ok,
        block_high=eff_block_high,
        warn_medium=eff_warn_medium,
    )

    # Compare against flat Shapley to highlight multi-finding inflation correction.
    shapley_res = sra.attribute_verdict_shapley(
        envelope, block_high=eff_block_high, warn_medium=eff_warn_medium
    )
    shapley_by_idx = {row["index"]: row["shapley_value"] for row in shapley_res["attributions"]}

    owen_sum = sum(owen_vals, Fraction(0))
    expected_sum = Fraction(v_full - v_empty)
    efficiency_error = abs(float(owen_sum - expected_sum))
    quotient_verified = all(
        union_totals[u] == quotient_shapley[u] for u in union_totals
    )

    attributions: list[dict[str, Any]] = []
    for item, ukey, ow in zip(norm_findings, union_keys, owen_vals, strict=True):
        sh_val = shapley_by_idx.get(item["index"], 0.0)
        attributions.append(
            {
                "index": item["index"],
                "rule": item["rule"],
                "severity": item["severity"],
                "union": ukey,
                "owen_value": float(ow),
                "owen_exact": f"{ow.numerator}/{ow.denominator}",
                "shapley_value": sh_val,
                "delta_vs_shapley": round(float(ow) - sh_val, 12),
                "is_null_player": ow == 0,
            }
        )
    attributions.sort(key=lambda r: (-r["owen_value"], r["union"], r["rule"], r["index"]))

    union_summary = [
        {
            "union": u,
            "owen_total": float(union_totals[u]),
            "owen_total_exact": f"{union_totals[u].numerator}/{union_totals[u].denominator}",
            "quotient_shapley": float(quotient_shapley[u]),
            "quotient_shapley_exact": f"{quotient_shapley[u].numerator}/{quotient_shapley[u].denominator}",
            "member_count": sum(1 for uk in union_keys if uk == u),
        }
        for u in sorted(union_totals, key=lambda k: (-float(union_totals[k]), k))
    ]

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
            "union_count": len(union_totals),
            "efficiency_sum": float(owen_sum),
            "efficiency_error": efficiency_error,
            "quotient_game_verified": quotient_verified,
            "axioms_verified": efficiency_error <= 1e-12 and quotient_verified,
        },
        "union_totals": union_summary,
        "attributions": attributions,
        "shapley_comparison": {
            "shapley_efficiency_sum": shapley_res["game"]["efficiency_sum"],
            "max_abs_shift": round(max((abs(r["delta_vs_shapley"]) for r in attributions), default=0.0), 12),
        },
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Cross-verify exact analytical Owen values against union-respecting brute-force permutations."""
    cfg_bh = config.SETTINGS.verdict.block_high
    cfg_wm = config.SETTINGS.verdict.warn_medium

    # 1. Multi-finding inflation test: tool_a emits 3 high findings, tool_b emits 1 high finding.
    # Flat Shapley gives tool_a 3/4 and tool_b 1/4; Owen gives tool_a 1/2 (1/6 each) and tool_b 1/2!
    env_unions = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "yara.rule1", "severity": "high", "message": "y1"},
            {"rule": "yara.rule2", "severity": "high", "message": "y2"},
            {"rule": "yara.rule3", "severity": "high", "message": "y3"},
            {"rule": "pe.inject", "severity": "high", "message": "p1"},
            {"rule": "info.tag", "severity": "info", "message": "i1"},
        ],
    }
    res_u = attribute_verdict_owen(env_unions, block_high=cfg_bh, warn_medium=cfg_wm)
    bf_u = exact_owen_bruteforce(env_unions["findings"], target_decision="block")

    # 2. Compound APK game with grouped unions.
    env_apk = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "apk.cleartext_traffic", "severity": "medium", "message": "ct"},
            {"rule": "apk.exported.unprotected", "severity": "medium", "message": "exp"},
            {"rule": "apk.debuggable", "severity": "medium", "message": "dbg"},
            {"rule": "pe.high1", "severity": "high", "message": "h1"},
            {"rule": "info.low", "severity": "low", "message": "l1"},
        ],
    }
    res_apk = attribute_verdict_owen(env_apk, block_high=cfg_bh, warn_medium=cfg_wm)
    bf_apk = exact_owen_bruteforce(env_apk["findings"], target_decision="block")

    # 3. Singleton reduction: every finding in its own union => exact Shapley match.
    singleton_map = {f["rule"]: f"solo_{i}" for i, f in enumerate(env_apk["findings"])}
    res_solo = attribute_verdict_owen(env_apk, block_high=cfg_bh, warn_medium=cfg_wm, union_map=singleton_map)
    sh_solo = sra.attribute_verdict_shapley(env_apk, block_high=cfg_bh, warn_medium=cfg_wm)

    max_diff = 0.0
    for name, res, bf in (("unions", res_u, bf_u), ("apk", res_apk, bf_apk)):
        if not res["game"]["axioms_verified"]:
            raise AssertionError(f"Owen axioms failed on {name}: {res['game']}")
        by_idx = {r["index"]: r["owen_value"] for r in res["attributions"]}
        for idx, bf_val in enumerate(bf):
            diff = abs(by_idx[idx] - bf_val)
            max_diff = max(max_diff, diff)
            if diff > 1e-12:
                raise AssertionError(f"Owen mismatch on {name}[{idx}]: analytical={by_idx[idx]} bf={bf_val}")

    solo_owen = {r["index"]: r["owen_value"] for r in res_solo["attributions"]}
    solo_shap = {r["index"]: r["shapley_value"] for r in sh_solo["attributions"]}
    for idx in solo_owen:
        diff = abs(solo_owen[idx] - solo_shap[idx])
        max_diff = max(max_diff, diff)
        if diff > 1e-12:
            raise AssertionError(f"Singleton Owen != Shapley at {idx}: {solo_owen[idx]} vs {solo_shap[idx]}")

    return {
        "pass": True,
        "bruteforce_cases_verified": 2,
        "singleton_reduction_verified": True,
        "max_abs_diff": max_diff,
        "union_totals_sample": {u["union"]: u["owen_total_exact"] for u in res_u["union_totals"]},
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verdict_owen_coalition",
        description="Compute exact zero-weight Owen value attribution grouped by tool-family unions.",
    )
    parser.add_argument("envelope", nargs="?", help="Path to a JSON scan/verdict envelope file.")
    parser.add_argument("--self-check", action="store_true", help="Cross-verify analytical vs brute-force Owen.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.envelope:
            parser.error("envelope path is required unless --self-check is passed")
        raw = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
        out = attribute_verdict_owen(raw)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
