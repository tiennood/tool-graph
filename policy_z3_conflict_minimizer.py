"""policy_z3_conflict_minimizer.py -- formal Z3 SMT redundant-clause policy minimizer.

Minimizes any declarative `policy_engine.py` policy by iteratively pruning
clauses from `block_rules` and `block_mitre_techniques` while formally proving
via `policy_z3_equivalence.prove_policy_equivalence()` that the pruned policy
remains 100% semantically equivalent to the original.

Zero magic weights, lazy `z3` (via `policy_z3_equivalence`), zero PII.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import policy_engine
import policy_z3_equivalence
import policy_z3_synthesizer

__all__ = [
    "SCHEMA_VERSION",
    "minimize_policy_z3",
    "main",
]

SCHEMA_VERSION = "rewb.policy_minimize.v1"


def minimize_policy_z3(policy_or_path: str | Path | Mapping[str, Any]) -> dict[str, Any]:
    """Prune redundant block_rules & block_mitre_techniques with formal Z3 equivalence proofs."""
    started = time.perf_counter()
    original = policy_engine.load_policy(
        dict(policy_or_path) if isinstance(policy_or_path, Mapping) else policy_or_path
    )

    orig_rules = list(original["block_rules"])
    orig_mitre = list(original["block_mitre_techniques"])

    # Start from deterministically deduplicated lists; test most-specific clauses first so
    # redundant children/narrow rules are pruned while concise parent globs/techniques remain.
    cur_rules = sorted(set(orig_rules))
    cur_mitre = sorted(set(orig_mitre))

    removed_rules: list[str] = []
    removed_mitre: list[str] = []

    # Record exact duplicates dropped upfront.
    seen_r: set[str] = set()
    for r in orig_rules:
        if r in seen_r:
            removed_rules.append(r)
        else:
            seen_r.add(r)

    seen_m: set[str] = set()
    for m in orig_mitre:
        if m in seen_m:
            removed_mitre.append(m)
        else:
            seen_m.add(m)

    def _make_candidate(rules: list[str], mitre: list[str]) -> dict[str, Any]:
        cand = dict(original)
        cand["block_rules"] = list(rules)
        cand["block_mitre_techniques"] = list(mitre)
        return cand

    # 1. Prune redundant block_rules (longest / non-wildcard rules tested first).
    rule_order = sorted(cur_rules, key=lambda r: (r.endswith("*"), -len(r), r))
    for clause in rule_order:
        trial_rules = [r for r in cur_rules if r != clause]
        proof = policy_z3_equivalence.prove_policy_equivalence(
            original, _make_candidate(trial_rules, cur_mitre)
        )
        if proof["equivalent"]:
            cur_rules = trial_rules
            removed_rules.append(clause)

    # 2. Prune redundant block_mitre_techniques (sub-techniques tested before parent IDs).
    mitre_order = sorted(cur_mitre, key=lambda t: ("." not in t, -len(t), t))
    for tech in mitre_order:
        trial_mitre = [t for t in cur_mitre if t != tech]
        proof = policy_z3_equivalence.prove_policy_equivalence(
            original, _make_candidate(cur_rules, trial_mitre)
        )
        if proof["equivalent"]:
            cur_mitre = trial_mitre
            removed_mitre.append(tech)

    minimized = policy_engine.load_policy(_make_candidate(cur_rules, cur_mitre))
    final_proof = policy_z3_equivalence.prove_policy_equivalence(original, minimized)
    toml_text = policy_z3_synthesizer.format_policy_toml(minimized)

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return {
        "schema_version": SCHEMA_VERSION,
        "schema": SCHEMA_VERSION,
        "policy_name": original["name"],
        "solver": final_proof["solver"],
        "original_clause_count": len(orig_rules) + len(orig_mitre),
        "minimized_clause_count": len(cur_rules) + len(cur_mitre),
        "removed_rules": sorted(removed_rules),
        "removed_mitre": sorted(removed_mitre),
        "equivalence_verified": bool(final_proof["equivalent"]),
        "relation": final_proof["relation"],
        "minimized_policy": minimized,
        "toml": toml_text,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Verify redundant glob/MITRE/duplicate pruning + preservation of irreducible clauses."""
    bloated = {
        "name": "bloated_policy",
        "block_rules": [
            "killchain.*",
            "killchain.pe.packed_injector",
            "killchain.pe.c2_implant",
            "pe.custom.rule",
            "pe.custom.rule",
        ],
        "block_mitre_techniques": [
            "T1055",
            "T1055.001",
            "T1055.002",
            "T1071",
        ],
        "require_x509_verified_for_pe": True,
    }
    res = minimize_policy_z3(bloated)
    if (
        not res["equivalence_verified"]
        or res["relation"] != "equivalent"
        or res["original_clause_count"] != 9
        or res["minimized_clause_count"] != 4
        or res["minimized_policy"]["block_rules"] != ["killchain.*", "pe.custom.rule"]
        or res["minimized_policy"]["block_mitre_techniques"] != ["T1055", "T1071"]
    ):
        raise AssertionError(f"unexpected minimization result: {res}")

    # Irreducible policy must remain untouched.
    tight = {
        "name": "tight_policy",
        "block_rules": ["pe.unique.rule"],
        "block_mitre_techniques": ["T1566"],
    }
    res_tight = minimize_policy_z3(tight)
    if (
        not res_tight["equivalence_verified"]
        or res_tight["minimized_clause_count"] != 2
        or res_tight["removed_rules"]
        or res_tight["removed_mitre"]
    ):
        raise AssertionError(f"irreducible policy was altered: {res_tight}")

    return {
        "pass": True,
        "bloated_reduced": f"{res['original_clause_count']}->{res['minimized_clause_count']}",
        "removed_rules": res["removed_rules"],
        "removed_mitre": res["removed_mitre"],
        "solver": res["solver"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="policy_z3_conflict_minimizer",
        description="Minimize a Policy-as-Code TOML/JSON file via formal Z3 SMT equivalence proofs.",
    )
    parser.add_argument("policy", nargs="?", help="Path to input policy (.toml or .json).")
    parser.add_argument("--out", help="Optional path to write minimized TOML policy.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in Z3 minimization self-check.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.policy:
            parser.error("policy path is required unless --self-check is passed")
        out = minimize_policy_z3(args.policy)
        if args.out and out.get("toml"):
            Path(args.out).write_text(out["toml"], encoding="utf-8")

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
