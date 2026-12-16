"""policy_z3_equivalence.py -- formal Z3 SMT Policy-as-Code equivalence & subsumption prover.

Encodes two declarative `policy_engine.py` policies into exact Z3 Boolean/Real
SMT constraints (including prefix-glob subsumption, MITRE ATT&CK parent/child
hierarchy, cryptographic X.509 allowlist gating, and latency SLA bounds) and
proves whether Policy A and Policy B are formally equivalent, strictly ordered
(`a_stricter` / `b_stricter`), or `incomparable` -- emitting concrete Z3
counterexample witnesses whenever they diverge.

Zero magic weights, lazy `z3` import, isolated per-call `z3.Context()`.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import policy_engine

__all__ = [
    "SCHEMA_VERSION",
    "prove_policy_equivalence",
    "main",
]

SCHEMA_VERSION = "rewb.policy_equiv.v1"


def _rule_subsumes(broad: str, narrow: str) -> bool:
    if broad == narrow:
        return True
    if broad.endswith("*"):
        prefix = broad[:-1]
        return narrow.startswith(prefix)
    return False


def _mitre_subsumes(parent: str, child: str) -> bool:
    p = parent.upper()
    c = child.upper()
    return p == c or c.startswith(f"{p}.")


def _extract_witness(
    model: Any,
    *,
    verdict_block: Any,
    verdict_warn: Any,
    high_count: Any,
    medium_count: Any,
    is_pe: Any,
    x509_verified: Any,
    tampered: Any,
    has_p90: Any,
    predicted_p90: Any,
    rule_vars: dict[str, Any],
    mitre_vars: dict[str, Any],
    signer_vars: dict[str, Any],
) -> dict[str, Any]:
    def _b(v: Any) -> bool:
        val = model.eval(v, model_completion=True)
        return str(val) == "True"

    def _i(v: Any) -> int:
        val = model.eval(v, model_completion=True)
        return int(val.as_long())

    p90_val: float | None = None
    if _b(has_p90):
        raw_p90 = model.eval(predicted_p90, model_completion=True)
        if hasattr(raw_p90, "as_fraction"):
            frac = raw_p90.as_fraction()
            p90_val = round(float(frac.numerator) / float(frac.denominator), 6)
        else:
            p90_val = float(str(raw_p90))

    return {
        "verdict_block": _b(verdict_block),
        "verdict_warn": _b(verdict_warn),
        "high_count": _i(high_count),
        "medium_count": _i(medium_count),
        "is_pe": _b(is_pe),
        "x509_verified": _b(x509_verified),
        "tampered": _b(tampered),
        "predicted_p90_s": p90_val,
        "matched_block_rules": sorted(pat for pat, var in rule_vars.items() if _b(var)),
        "matched_mitre_techniques": sorted(tech for tech, var in mitre_vars.items() if _b(var)),
        "matched_allowlist_signers": sorted(sig for sig, var in signer_vars.items() if _b(var)),
    }


def prove_policy_equivalence(
    policy_a: str | Path | Mapping[str, Any],
    policy_b: str | Path | Mapping[str, Any],
) -> dict[str, Any]:
    """Formally prove equivalence or subsumption between two declarative policies via Z3 SMT."""
    started = time.perf_counter()
    pol_a = policy_engine.load_policy(dict(policy_a) if isinstance(policy_a, Mapping) else policy_a)
    pol_b = policy_engine.load_policy(dict(policy_b) if isinstance(policy_b, Mapping) else policy_b)

    z3 = importlib.import_module("z3")
    ctx = z3.Context()

    # Core symbolic scan-envelope state variables.
    verdict_block = z3.Bool("verdict_block", ctx)
    verdict_warn = z3.Bool("verdict_warn", ctx)
    verdict_inconclusive = z3.Bool("verdict_inconclusive", ctx)
    high_count = z3.Int("high_count", ctx)
    medium_count = z3.Int("medium_count", ctx)
    is_pe = z3.Bool("is_pe", ctx)
    x509_verified = z3.Bool("x509_verified", ctx)
    tampered = z3.Bool("tampered", ctx)
    has_p90 = z3.Bool("has_p90", ctx)
    predicted_p90 = z3.Real("predicted_p90_s", ctx)

    base_constraints: list[Any] = [
        high_count >= 0,
        medium_count >= 0,
        predicted_p90 >= 0,
        z3.Implies(verdict_block, z3.Not(verdict_warn)),
        z3.Implies(verdict_block, z3.Not(verdict_inconclusive)),
        z3.Implies(verdict_warn, z3.Not(verdict_inconclusive)),
        z3.Implies(verdict_block, high_count >= 1),
        z3.Implies(verdict_warn, z3.And(high_count == 0, medium_count >= 1)),
    ]

    # Rule-pattern universe with exact prefix-glob subsumption axioms.
    all_rule_pats = sorted(set(pol_a["block_rules"]) | set(pol_b["block_rules"]))
    rule_vars = {pat: z3.Bool(f"rule_{idx}", ctx) for idx, pat in enumerate(all_rule_pats)}
    for broad in all_rule_pats:
        for narrow in all_rule_pats:
            if broad != narrow and _rule_subsumes(broad, narrow):
                base_constraints.append(z3.Implies(rule_vars[narrow], rule_vars[broad]))

    # MITRE ATT&CK universe with exact parent/child hierarchy axioms.
    all_mitre = sorted(set(pol_a["block_mitre_techniques"]) | set(pol_b["block_mitre_techniques"]))
    mitre_vars = {tech: z3.Bool(f"mitre_{idx}", ctx) for idx, tech in enumerate(all_mitre)}
    for parent in all_mitre:
        for child in all_mitre:
            if parent != child and _mitre_subsumes(parent, child):
                base_constraints.append(z3.Implies(mitre_vars[child], mitre_vars[parent]))

    # Cryptographically gated allowlist signer universe with substring subsumption.
    all_signers = sorted(
        {s.lower() for s in pol_a["allowlist_signers"]} | {s.lower() for s in pol_b["allowlist_signers"]}
    )
    signer_vars = {sig: z3.Bool(f"signer_{idx}", ctx) for idx, sig in enumerate(all_signers)}
    for sig, var in signer_vars.items():
        base_constraints.append(z3.Implies(var, z3.And(x509_verified, z3.Not(tampered))))
        for other in all_signers:
            if sig != other and sig in other:
                base_constraints.append(z3.Implies(signer_vars[other], var))

    def _encode_blocks(pol: dict[str, Any]) -> Any:
        override = pol["override_action"]
        if override == "block":
            return z3.BoolVal(True, ctx)
        if override is not None:
            return z3.BoolVal(False, ctx)

        block_terms: list[Any] = [tampered]
        if pol["block_rules"]:
            block_terms.append(z3.Or([rule_vars[p] for p in pol["block_rules"]]))
        if pol["block_mitre_techniques"]:
            block_terms.append(z3.Or([mitre_vars[t] for t in pol["block_mitre_techniques"]]))
        if pol["require_x509_verified_for_pe"]:
            block_terms.append(z3.And(is_pe, z3.Or(z3.Not(x509_verified), tampered)))
        if pol["max_predicted_p90_s"] is not None and pol["sla_exceeded_action"] == "block":
            block_terms.append(z3.And(has_p90, predicted_p90 > z3.RealVal(str(pol["max_predicted_p90_s"]), ctx)))

        policy_block = z3.Or(block_terms)

        if pol["allowlist_signers"]:
            any_signer = z3.Or([signer_vars[s.lower()] for s in pol["allowlist_signers"]])
            allowlist_applied = z3.And(any_signer, x509_verified, z3.Not(tampered), z3.Not(policy_block))
        else:
            allowlist_applied = z3.BoolVal(False, ctx)

        return z3.Or(policy_block, z3.And(verdict_block, z3.Not(allowlist_applied)))

    blocks_a = _encode_blocks(pol_a)
    blocks_b = _encode_blocks(pol_b)

    # Query 1: blocks(A) AND NOT blocks(B)  (UNSAT => B subsumes A, i.e., B is at least as strict as A).
    solver_ab = z3.Solver(ctx=ctx)
    solver_ab.add(*base_constraints, blocks_a, z3.Not(blocks_b))
    res_ab = solver_ab.check()
    a_only_sat = res_ab == z3.sat
    b_subsumes_a = res_ab == z3.unsat
    witness_a_only = (
        _extract_witness(
            solver_ab.model(),
            verdict_block=verdict_block,
            verdict_warn=verdict_warn,
            high_count=high_count,
            medium_count=medium_count,
            is_pe=is_pe,
            x509_verified=x509_verified,
            tampered=tampered,
            has_p90=has_p90,
            predicted_p90=predicted_p90,
            rule_vars=rule_vars,
            mitre_vars=mitre_vars,
            signer_vars=signer_vars,
        )
        if a_only_sat
        else None
    )

    # Query 2: blocks(B) AND NOT blocks(A)  (UNSAT => A subsumes B, i.e., A is at least as strict as B).
    solver_ba = z3.Solver(ctx=ctx)
    solver_ba.add(*base_constraints, blocks_b, z3.Not(blocks_a))
    res_ba = solver_ba.check()
    b_only_sat = res_ba == z3.sat
    a_subsumes_b = res_ba == z3.unsat
    witness_b_only = (
        _extract_witness(
            solver_ba.model(),
            verdict_block=verdict_block,
            verdict_warn=verdict_warn,
            high_count=high_count,
            medium_count=medium_count,
            is_pe=is_pe,
            x509_verified=x509_verified,
            tampered=tampered,
            has_p90=has_p90,
            predicted_p90=predicted_p90,
            rule_vars=rule_vars,
            mitre_vars=mitre_vars,
            signer_vars=signer_vars,
        )
        if b_only_sat
        else None
    )

    equivalent = a_subsumes_b and b_subsumes_a
    if equivalent:
        relation = "equivalent"
    elif a_subsumes_b and not b_subsumes_a:
        relation = "a_stricter"
    elif b_subsumes_a and not a_subsumes_b:
        relation = "b_stricter"
    else:
        relation = "incomparable"

    z3_ver = z3.get_version_string() if hasattr(z3, "get_version_string") else "unknown"
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return {
        "schema_version": SCHEMA_VERSION,
        "solver": f"z3-{z3_ver}",
        "policy_a": pol_a["name"],
        "policy_b": pol_b["name"],
        "equivalent": equivalent,
        "a_subsumes_b": a_subsumes_b,
        "b_subsumes_a": b_subsumes_a,
        "relation": relation,
        "a_only_sat": a_only_sat,
        "b_only_sat": b_only_sat,
        "counterexample_a_blocks_b_allows": witness_a_only,
        "counterexample_b_blocks_a_allows": witness_b_only,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Verify all 4 formal relations: equivalent, a_stricter, b_stricter, incomparable."""
    # 1. Equivalent via MITRE hierarchy & prefix-glob subsumption
    r_eq = prove_policy_equivalence(
        {"name": "p_compact", "block_rules": ["killchain.*"], "block_mitre_techniques": ["T1055"]},
        {
            "name": "p_expanded",
            "block_rules": ["killchain.*", "killchain.pe.packed_injector"],
            "block_mitre_techniques": ["T1055", "T1055.001"],
        },
    )
    if not r_eq["equivalent"] or r_eq["relation"] != "equivalent":
        raise AssertionError(f"expected equivalent, got {r_eq}")

    # 2. A strictly stricter than B (tighter SLA + require_x509_verified_for_pe)
    r_a = prove_policy_equivalence(
        {"name": "p_strict", "require_x509_verified_for_pe": True, "block_mitre_techniques": ["T1055"]},
        {"name": "p_base", "require_x509_verified_for_pe": False, "block_mitre_techniques": ["T1055.001"]},
    )
    if r_a["relation"] != "a_stricter" or r_a["counterexample_a_blocks_b_allows"] is None:
        raise AssertionError(f"expected a_stricter, got {r_a}")

    # 3. B strictly stricter than A (tighter block SLA)
    r_b = prove_policy_equivalence(
        {"name": "p_sla_5s", "max_predicted_p90_s": 5.0, "sla_exceeded_action": "block"},
        {"name": "p_sla_1s", "max_predicted_p90_s": 1.0, "sla_exceeded_action": "block"},
    )
    if r_b["relation"] != "b_stricter" or r_b["counterexample_b_blocks_a_allows"] is None:
        raise AssertionError(f"expected b_stricter, got {r_b}")

    # 4. Incomparable (disjoint MITRE techniques -> concrete counterexamples in both directions)
    r_inc = prove_policy_equivalence(
        {"name": "p_t1055", "block_mitre_techniques": ["T1055"]},
        {"name": "p_t1071", "block_mitre_techniques": ["T1071"]},
    )
    if (
        r_inc["relation"] != "incomparable"
        or r_inc["counterexample_a_blocks_b_allows"] is None
        or r_inc["counterexample_b_blocks_a_allows"] is None
    ):
        raise AssertionError(f"expected incomparable, got {r_inc}")

    return {
        "pass": True,
        "relations_verified": ["equivalent", "a_stricter", "b_stricter", "incomparable"],
        "solver": r_eq["solver"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="policy_z3_equivalence",
        description="Formally prove equivalence or subsumption between two policy files via Z3 SMT.",
    )
    parser.add_argument("policy_a", nargs="?", help="Path to Policy A (.toml or .json).")
    parser.add_argument("policy_b", nargs="?", help="Path to Policy B (.toml or .json).")
    parser.add_argument("--self-check", action="store_true", help="Run built-in 4-relation Z3 self-check.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.policy_a or not args.policy_b:
            parser.error("policy_a and policy_b are required unless --self-check is passed")
        out = prove_policy_equivalence(args.policy_a, args.policy_b)

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
