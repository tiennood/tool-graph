"""verdict_coalition_core.py -- exact Cooperative Game Theory Core, MWCs & blocking sets.

Analyzes any tool-graph verdict envelope as a monotone simple game v: 2^S -> {0, 1}
where v(T) = 1 iff `verdict.decide(T)` reaches the envelope's target decision:
  - Minimal Winning Coalitions (MWCs): smallest subsets W <= S with v(W) = 1,
  - Veto Players: exact intersection of all MWCs (i in S with v(S \\ {i}) = 0),
  - Bondareva-Shapley Core Theorem: Core(v) != empty iff veto_players != empty,
    emitting the canonical exact rational Core imputation x_i = 1 / |V| for
    veto players and 0 for all others (`fractions.Fraction`),
  - Minimum Blocking Set: exact minimum-cardinality finding removal set B <= S
    such that v(S \\ B) = 0 (exact Minimum Hitting Set over all MWCs).

Zero magic weights, pure Python stdlib + `shapley_rule_attribution`/`verdict`/`config`.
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
    "analyze_verdict_core",
    "verify_core_rationality_bruteforce",
    "main",
]

SCHEMA_VERSION = "rewb.coalition_core.v1"


def _compute_veto_indices(
    findings: list[dict[str, Any]],
    *,
    target_decision: str,
    block_high: int,
    warn_medium: int,
    budget_ok: bool,
    v_full: int,
) -> list[int]:
    if v_full != 1:
        return []
    all_rules = frozenset(f["rule"] for f in findings)
    all_high = sum(1 for f in findings if f["severity"] == "high")
    all_med = sum(1 for f in findings if f["severity"] == "medium")
    rule_counts: dict[str, int] = {}
    for item in findings:
        r = item["rule"]
        rule_counts[r] = rule_counts.get(r, 0) + 1

    vetos: list[int] = []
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
        if v_without == 0:
            vetos.append(idx)
    return vetos


def _enumerate_mwcs(
    findings: list[dict[str, Any]],
    *,
    target_decision: str,
    block_high: int,
    warn_medium: int,
    budget_ok: bool,
    max_enumerate: int,
) -> tuple[int, list[list[int]]]:
    """Return (exact_total_mwc_count, sorted_enumerated_mwcs[:max_enumerate])."""
    high_indices = [f["index"] for f in findings if f["severity"] == "high"]
    med_indices = [f["index"] for f in findings if f["severity"] == "medium"]

    # Collect compound-rule candidate coalitions first (tiny: <= 3 distinct rule IDs).
    by_rule: dict[str, list[int]] = {}
    for item in findings:
        by_rule.setdefault(item["rule"], []).append(item["index"])

    by_idx = {item["index"]: item for item in findings}

    def _is_minimal_winning(indices: tuple[int, ...]) -> bool:
        rset = frozenset(by_idx[i]["rule"] for i in indices)
        h_c = sum(1 for i in indices if by_idx[i]["severity"] == "high")
        m_c = sum(1 for i in indices if by_idx[i]["severity"] == "medium")
        if (
            sra._eval_coalition(
                rset,
                h_c,
                m_c,
                target_decision=target_decision,
                block_high=block_high,
                warn_medium=warn_medium,
                budget_ok=budget_ok,
            )
            != 1
        ):
            return False
        for drop_pos in range(len(indices)):
            sub = indices[:drop_pos] + indices[drop_pos + 1 :]
            sub_rset = frozenset(by_idx[i]["rule"] for i in sub)
            sub_h = sum(1 for i in sub if by_idx[i]["severity"] == "high")
            sub_m = sum(1 for i in sub if by_idx[i]["severity"] == "medium")
            if (
                sra._eval_coalition(
                    sub_rset,
                    sub_h,
                    sub_m,
                    target_decision=target_decision,
                    block_high=block_high,
                    warn_medium=warn_medium,
                    budget_ok=budget_ok,
                )
                == 1
            ):
                return False
        return True

    # 1. Compound-rule MWCs
    comp_mwcs: set[tuple[int, ...]] = set()
    for comp_dec, required, _ in verdict.COMPOUND_RULES:
        if sra._target_reached(comp_dec, target_decision) != 1:
            continue
        if not all(r in by_rule for r in required):
            continue
        req_lists = [by_rule[r] for r in sorted(required)]
        for combo in itertools.product(*req_lists):
            cand = tuple(sorted(set(combo)))
            if _is_minimal_winning(cand):
                comp_mwcs.add(cand)

    # 2. High-threshold MWCs (exclude any high combo that already contains a strictly smaller compound MWC)
    total_high_mwcs = math.comb(len(high_indices), block_high) if len(high_indices) >= block_high else 0
    total_med_mwcs = (
        math.comb(len(med_indices), warn_medium)
        if target_decision == "warn" and len(med_indices) >= warn_medium
        else 0
    )

    enumerated: list[tuple[int, ...]] = sorted(comp_mwcs, key=lambda c: (len(c), c))
    seen: set[tuple[int, ...]] = set(enumerated)

    # Exact total count adjusts only if a compound MWC overlaps high/med threshold sets.
    overlap_adjust = 0
    if len(high_indices) >= block_high:
        # When no compound MWC is a subset of high_indices, all comb(|H|, block_high) are exact MWCs.
        comp_in_high = [c for c in comp_mwcs if set(c) <= set(high_indices) and len(c) <= block_high]
        if not comp_in_high:
            for combo in itertools.combinations(high_indices, block_high):
                if len(enumerated) >= max_enumerate:
                    break
                if combo not in seen:
                    seen.add(combo)
                    enumerated.append(combo)
        else:
            valid_h = 0
            for combo in itertools.combinations(high_indices, block_high):
                if _is_minimal_winning(combo):
                    valid_h += 1
                    if combo not in seen and len(enumerated) < max_enumerate:
                        seen.add(combo)
                        enumerated.append(combo)
            overlap_adjust += valid_h - total_high_mwcs

    if target_decision == "warn" and len(med_indices) >= warn_medium:
        comp_in_med = [c for c in comp_mwcs if set(c) <= set(med_indices) and len(c) <= warn_medium]
        if not comp_in_med:
            for combo in itertools.combinations(med_indices, warn_medium):
                if len(enumerated) >= max_enumerate:
                    break
                if combo not in seen:
                    seen.add(combo)
                    enumerated.append(combo)
        else:
            valid_m = 0
            for combo in itertools.combinations(med_indices, warn_medium):
                if _is_minimal_winning(combo):
                    valid_m += 1
                    if combo not in seen and len(enumerated) < max_enumerate:
                        seen.add(combo)
                        enumerated.append(combo)
            overlap_adjust += valid_m - total_med_mwcs

    total_count = len(comp_mwcs) + total_high_mwcs + total_med_mwcs + overlap_adjust
    enumerated.sort(key=lambda c: (len(c), c))
    return total_count, [list(c) for c in enumerated[:max_enumerate]]


def _compute_min_blocking_set(
    findings: list[dict[str, Any]],
    *,
    target_decision: str,
    block_high: int,
    warn_medium: int,
    budget_ok: bool,
    v_empty: int,
    v_full: int,
) -> list[int] | None:
    """Compute exact minimum-cardinality blocking set B <= S with v(S \\ B) = 0."""
    if v_full == 0:
        return []
    if v_empty == 1:
        # Even removing all findings leaves v(empty) == 1 (e.g., budget exceeded on warn).
        return None

    # Group indices by compound rule ID (at most 3 distinct rule IDs in verdict.COMPOUND_RULES).
    comp_rule_groups: dict[str, list[int]] = {}
    for item in findings:
        r = item["rule"]
        if r in sra._COMPOUND_RULE_IDS:
            comp_rule_groups.setdefault(r, []).append(item["index"])

    active_comp_rules = [
        required
        for comp_dec, required, _ in verdict.COMPOUND_RULES
        if sra._target_reached(comp_dec, target_decision) == 1 and all(r in comp_rule_groups for r in required)
    ]
    comp_keys = sorted(comp_rule_groups)
    non_comp_high = [f["index"] for f in findings if f["severity"] == "high" and f["rule"] not in comp_rule_groups]
    non_comp_med = [f["index"] for f in findings if f["severity"] == "medium" and f["rule"] not in comp_rule_groups]

    best: list[int] | None = None
    # Enumerate subsets of compound rule IDs to remove completely (<= 2^3 = 8 choices).
    for mask in range(1 << len(comp_keys)):
        removed_comp_rules = {comp_keys[bit] for bit in range(len(comp_keys)) if mask & (1 << bit)}
        # Check that all active compound rules are broken.
        if any(not (req & removed_comp_rules) for req in active_comp_rules):
            continue

        chosen: list[int] = []
        for r in sorted(removed_comp_rules):
            chosen.extend(comp_rule_groups[r])
        chosen_set = set(chosen)

        # Remaining high findings (both non-compound and unremoved compound high findings).
        rem_high = [f["index"] for f in findings if f["severity"] == "high" and f["index"] not in chosen_set]
        need_drop_h = max(0, len(rem_high) - (block_high - 1))
        if need_drop_h > 0:
            # Prefer non-compound high findings first (order is deterministic by index).
            ordered_h = [i for i in non_comp_high if i not in chosen_set] + [
                i for i in rem_high if i not in non_comp_high
            ]
            chosen.extend(ordered_h[:need_drop_h])
            chosen_set.update(ordered_h[:need_drop_h])

        if target_decision == "warn":
            rem_med = [f["index"] for f in findings if f["severity"] == "medium" and f["index"] not in chosen_set]
            need_drop_m = max(0, len(rem_med) - (warn_medium - 1))
            if need_drop_m > 0:
                ordered_m = [i for i in non_comp_med if i not in chosen_set] + [
                    i for i in rem_med if i not in non_comp_med
                ]
                chosen.extend(ordered_m[:need_drop_m])

        chosen_sorted = sorted(set(chosen))
        if best is None or (len(chosen_sorted), chosen_sorted) < (len(best), best):
            best = chosen_sorted

    return best


def verify_core_rationality_bruteforce(
    findings: Sequence[Any],
    imputation: Sequence[float | Fraction],
    *,
    target_decision: str,
    plan_status: str = "ok",
    predicted_p90: float = 0.0,
    budget_s: float | None = None,
) -> dict[str, Any]:
    """Verify Coalitional Rationality sum_{i in T} x_i >= v(T) across all 2^n subsets (n <= 12)."""
    norm = sra._normalize_findings(findings)
    n = len(norm)
    if n > 12:
        raise ValueError(f"brute-force Core rationality check requires n <= 12, got {n}")
    if len(imputation) != n:
        raise ValueError(f"imputation length {len(imputation)} != findings length {n}")

    finding_objs = [
        Finding(rule=item["rule"], severity=item["severity"], message=item["message"])
        for item in norm
    ]
    xs = [Fraction(x).limit_denominator(10**9) if isinstance(x, float) else x for x in imputation]

    violations = 0
    coalitions_checked = 1 << n
    for mask in range(coalitions_checked):
        subset = [finding_objs[i] for i in range(n) if mask & (1 << i)]
        dec = verdict.decide(
            FindingsDoc(findings=subset, authority="format"),
            plan_status,
            predicted_p90=predicted_p90,
            budget_s=budget_s,
        ).decision
        v_t = sra._target_reached(dec, target_decision)
        alloc = sum((xs[i] for i in range(n) if mask & (1 << i)), Fraction(0))
        if alloc < v_t:
            violations += 1

    return {
        "coalitions_checked": coalitions_checked,
        "violations": violations,
        "core_rational": violations == 0,
    }


def analyze_verdict_core(
    envelope: Mapping[str, Any],
    *,
    block_high: int | None = None,
    warn_medium: int | None = None,
    max_enumerate: int = 64,
) -> dict[str, Any]:
    """Compute MWCs, veto players, Bondareva-Shapley Core imputation & min blocking set."""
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
    n_total = len(norm_findings)

    if plan_status not in verdict.OK_STATUSES or decision not in ("block", "warn"):
        v_empty, v_full = 0, 0
    else:
        v_empty = sra._eval_coalition(
            frozenset(),
            0,
            0,
            target_decision=decision,
            block_high=eff_block_high,
            warn_medium=eff_warn_medium,
            budget_ok=budget_ok,
        )
        v_full = sra._eval_coalition(
            frozenset(f["rule"] for f in norm_findings),
            sum(1 for f in norm_findings if f["severity"] == "high"),
            sum(1 for f in norm_findings if f["severity"] == "medium"),
            target_decision=decision,
            block_high=eff_block_high,
            warn_medium=eff_warn_medium,
            budget_ok=budget_ok,
        )

    veto_indices = _compute_veto_indices(
        norm_findings,
        target_decision=decision,
        block_high=eff_block_high,
        warn_medium=eff_warn_medium,
        budget_ok=budget_ok,
        v_full=v_full,
    )

    if v_full == 1 and v_empty == 0:
        mwc_total, mwc_lists = _enumerate_mwcs(
            norm_findings,
            target_decision=decision,
            block_high=eff_block_high,
            warn_medium=eff_warn_medium,
            budget_ok=budget_ok,
            max_enumerate=max(1, int(max_enumerate)),
        )
    else:
        mwc_total, mwc_lists = 0, []

    # Bondareva-Shapley Simple-Game Core Theorem: Core(v) != empty iff veto_players != empty (when v(S)=1, v(empty)=0).
    core_nonempty = (v_full == 1 and v_empty == 0 and len(veto_indices) > 0) or (v_full == 0 and v_empty == 0)
    veto_set = set(veto_indices)

    imputation_rows: list[dict[str, Any]] = []
    if v_full == 1 and v_empty == 0 and veto_indices:
        share = Fraction(1, len(veto_indices))
        for item in norm_findings:
            alloc = share if item["index"] in veto_set else Fraction(0)
            imputation_rows.append(
                {
                    "index": item["index"],
                    "rule": item["rule"],
                    "severity": item["severity"],
                    "core_allocation": float(alloc),
                    "core_exact": f"{alloc.numerator}/{alloc.denominator}",
                    "is_veto_player": item["index"] in veto_set,
                }
            )
    elif v_full == 0 and v_empty == 0:
        for item in norm_findings:
            imputation_rows.append(
                {
                    "index": item["index"],
                    "rule": item["rule"],
                    "severity": item["severity"],
                    "core_allocation": 0.0,
                    "core_exact": "0/1",
                    "is_veto_player": False,
                }
            )

    min_blocking = _compute_min_blocking_set(
        norm_findings,
        target_decision=decision,
        block_high=eff_block_high,
        warn_medium=eff_warn_medium,
        budget_ok=budget_ok,
        v_empty=v_empty,
        v_full=v_full,
    )

    by_idx = {f["index"]: f["rule"] for f in norm_findings}
    mwc_named = [[by_idx[i] for i in mwc] for mwc in mwc_lists]
    veto_rules = [by_idx[i] for i in veto_indices]
    blocking_rules = [by_idx[i] for i in min_blocking] if min_blocking is not None else None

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
            "finding_count": n_total,
            "mwc_count": mwc_total,
            "mwcs_enumerated": mwc_named,
            "veto_players": veto_rules,
            "veto_count": len(veto_rules),
            "core_nonempty": core_nonempty,
            "min_blocking_set_size": len(min_blocking) if min_blocking is not None else None,
            "min_blocking_set": blocking_rules,
        },
        "core_imputation": imputation_rows,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Verify MWCs, Bondareva-Shapley Core rationality on all 2^n subsets, & min blocking sets."""
    cfg_bh = config.SETTINGS.verdict.block_high
    cfg_wm = config.SETTINGS.verdict.warn_medium

    # 1. APK compound pair: 2 veto players -> Core nonempty, x = (1/2, 1/2, 0), min_blocking_set_size = 1.
    env_veto = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "apk.cleartext_traffic", "severity": "medium", "message": "ct"},
            {"rule": "apk.exported.unprotected", "severity": "medium", "message": "exp"},
            {"rule": "r.low1", "severity": "low", "message": "l1"},
        ],
    }
    res_veto = analyze_verdict_core(env_veto, block_high=cfg_bh, warn_medium=cfg_wm)
    if (
        not res_veto["game"]["core_nonempty"]
        or res_veto["game"]["veto_players"] != ["apk.cleartext_traffic", "apk.exported.unprotected"]
        or res_veto["game"]["min_blocking_set_size"] != 1
    ):
        raise AssertionError(f"unexpected APK veto core: {res_veto}")

    imp_veto = [Fraction(r["core_exact"]) for r in res_veto["core_imputation"]]
    rat_veto = verify_core_rationality_bruteforce(
        env_veto["findings"], imp_veto, target_decision="block"
    )
    if not rat_veto["core_rational"]:
        raise AssertionError(f"Core rationality failed on env_veto: {rat_veto}")

    # 2. Multi-high block (3 high findings, block_high=1): 0 veto players -> Core EMPTY, min_blocking_set_size = 3.
    env_empty_core = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "r.h1", "severity": "high", "message": "h1"},
            {"rule": "r.h2", "severity": "high", "message": "h2"},
            {"rule": "r.h3", "severity": "high", "message": "h3"},
            {"rule": "r.low1", "severity": "low", "message": "l1"},
        ],
    }
    res_empty = analyze_verdict_core(env_empty_core, block_high=1, warn_medium=1)
    if (
        res_empty["game"]["core_nonempty"]
        or res_empty["game"]["veto_count"] != 0
        or res_empty["game"]["mwc_count"] != 3
        or res_empty["game"]["min_blocking_set_size"] != 3
    ):
        raise AssertionError(f"unexpected empty-core multi-high: {res_empty}")

    # 3. Single high finding (block_high=1): 1 veto player -> Core nonempty, x = (1/1, 0/1).
    env_single = {
        "verdict": {"decision": "block", "budget_ok": True},
        "execution": {"plan_status": "ok"},
        "findings": [
            {"rule": "r.h1", "severity": "high", "message": "h1"},
            {"rule": "r.info1", "severity": "info", "message": "i1"},
        ],
    }
    res_single = analyze_verdict_core(env_single, block_high=cfg_bh, warn_medium=cfg_wm)
    imp_single = [Fraction(r["core_exact"]) for r in res_single["core_imputation"]]
    rat_single = verify_core_rationality_bruteforce(
        env_single["findings"], imp_single, target_decision="block"
    )
    if not res_single["game"]["core_nonempty"] or not rat_single["core_rational"]:
        raise AssertionError(f"single-veto core failed: {res_single} {rat_single}")

    return {
        "pass": True,
        "core_rationality_coalitions_checked": rat_veto["coalitions_checked"] + rat_single["coalitions_checked"],
        "apk_vetos": res_veto["game"]["veto_players"],
        "multi_high_core_empty": not res_empty["game"]["core_nonempty"],
        "multi_high_min_blocking_size": res_empty["game"]["min_blocking_set_size"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verdict_coalition_core",
        description="Compute exact MWCs, veto players, Bondareva-Shapley Core & min blocking set.",
    )
    parser.add_argument("envelope", nargs="?", help="Path to a JSON scan/verdict envelope file.")
    parser.add_argument("--max-enumerate", type=int, default=64, help="Maximum MWCs to enumerate.")
    parser.add_argument("--self-check", action="store_true", help="Verify Core rationality across all 2^n subsets.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.envelope:
            parser.error("envelope path is required unless --self-check is passed")
        raw = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
        out = analyze_verdict_core(raw, max_enumerate=args.max_enumerate)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
