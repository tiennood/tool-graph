"""policy_z3_synthesizer.py -- formal Z3 Optimize minimal-clause Policy-as-Code synthesizer.

Given sets of `must_block` and `must_allow` scan envelopes, synthesizes the
exact minimum-cardinality `policy_engine.py` policy (`block_rules` +
`block_mitre_techniques`) via `z3.Optimize()` such that:
  - Every `must_block` envelope is covered by >= 1 selected predicate (100% recall),
  - No `must_allow` envelope is covered by any selected predicate (0% false positives),
  - Total clause count `|block_rules| + |block_mitre_techniques|` is strictly minimized.

When no zero-FP policy exists (`UNSAT`), extracts the exact Z3 `unsat_core`
identifying the conflicting `must_block` / `must_allow` examples.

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
    "format_policy_toml",
    "synthesize_minimal_policy",
    "main",
]

SCHEMA_VERSION = "rewb.policy_synth.v1"


def _envelope_features(envelope: Mapping[str, Any]) -> tuple[set[str], set[str]]:
    raw_findings = envelope.get("findings")
    findings = [f for f in (raw_findings if isinstance(raw_findings, list) else []) if isinstance(f, dict)]
    rules = {str(f.get("rule") or "").strip() for f in findings if f.get("rule")}
    mitre = policy_engine._extract_mitre_set(findings)
    return rules, mitre


def format_policy_toml(policy: Mapping[str, Any]) -> str:
    """Serialize a synthesized policy dict to valid, deterministic TOML."""
    lines = ["[policy]"]
    lines.append(f"name = {json.dumps(str(policy.get('name', 'synthesized')))}")
    for key in ("block_rules", "block_mitre_techniques", "warn_rules", "allowlist_signers"):
        vals = list(policy.get(key) or [])
        formatted = ", ".join(json.dumps(str(v)) for v in vals)
        lines.append(f"{key} = [{formatted}]")
    req_x509 = "true" if policy.get("require_x509_verified_for_pe") else "false"
    lines.append(f"require_x509_verified_for_pe = {req_x509}")
    return "\n".join(lines) + "\n"


def synthesize_minimal_policy(
    must_block: Sequence[Mapping[str, Any]],
    must_allow: Sequence[Mapping[str, Any]],
    *,
    policy_name: str = "synthesized",
) -> dict[str, Any]:
    """Synthesize the exact minimum-clause policy separating must_block from must_allow via Z3."""
    started = time.perf_counter()
    block_list = [dict(e) for e in must_block]
    allow_list = [dict(e) for e in must_allow]

    z3 = importlib.import_module("z3")
    z3_ver = z3.get_version_string() if hasattr(z3, "get_version_string") else "unknown"
    ctx = z3.Context()

    block_feats = [_envelope_features(e) for e in block_list]
    allow_feats = [_envelope_features(e) for e in allow_list]

    # Candidate predicates: all exact rule IDs and MITRE techniques (including parent IDs) from must_block.
    cand_rules: set[str] = set()
    cand_mitre: set[str] = set()
    for rules, mitre in block_feats:
        cand_rules.update(rules)
        for tech in mitre:
            cand_mitre.add(tech)
            if "." in tech:
                cand_mitre.add(tech.split(".", 1)[0])

    sorted_rules = sorted(cand_rules)
    sorted_mitre = sorted(cand_mitre)

    x_rule = {r: z3.Bool(f"rule_{i}", ctx) for i, r in enumerate(sorted_rules)}
    y_mitre = {t: z3.Bool(f"mitre_{i}", ctx) for i, t in enumerate(sorted_mitre)}
    all_vars = [*x_rule.values(), *y_mitre.values()]

    tracked_constraints: list[tuple[str, Any]] = []

    # Hard constraint 1: every must_block envelope must be covered by >= 1 selected predicate.
    for idx, (rules, mitre) in enumerate(block_feats):
        covering: list[Any] = [x_rule[r] for r in sorted(rules) if r in x_rule]
        for tech in sorted_mitre:
            if any(policy_engine._mitre_matches(obs, tech) for obs in mitre):
                covering.append(y_mitre[tech])
        clause = z3.Or(covering) if covering else z3.BoolVal(False, ctx)
        tracked_constraints.append((f"must_block[{idx}]", clause))

    # Hard constraint 2: no must_allow envelope may be covered by any selected predicate.
    for idx, (rules, mitre) in enumerate(allow_feats):
        forbidden: list[Any] = [z3.Not(x_rule[r]) for r in sorted(rules) if r in x_rule]
        for tech in sorted_mitre:
            if any(policy_engine._mitre_matches(obs, tech) for obs in mitre):
                forbidden.append(z3.Not(y_mitre[tech]))
        if forbidden:
            tracked_constraints.append((f"must_allow[{idx}]", z3.And(forbidden)))

    opt = z3.Optimize(ctx=ctx)
    for _, expr in tracked_constraints:
        opt.add(expr)
    if all_vars:
        opt.minimize(z3.Sum([z3.If(v, 1, 0) for v in all_vars]))

    status = opt.check()
    if status == z3.sat:
        model = opt.model()
        sel_rules = [r for r in sorted_rules if str(model.eval(x_rule[r], model_completion=True)) == "True"]
        sel_mitre = [t for t in sorted_mitre if str(model.eval(y_mitre[t], model_completion=True)) == "True"]

        policy = policy_engine.load_policy(
            {
                "name": policy_name,
                "block_rules": sel_rules,
                "block_mitre_techniques": sel_mitre,
                "warn_rules": [],
                "allowlist_signers": [],
                "require_x509_verified_for_pe": False,
            }
        )
        toml_text = format_policy_toml(policy)

        # Cross-verify 100% of must_block and must_allow via policy_engine.evaluate_policy.
        block_ok = all(
            policy_engine.evaluate_policy(env, policy)["policy_decision"] == "block" for env in block_list
        )
        allow_ok = all(
            policy_engine.evaluate_policy(env, policy)["policy_decision"] != "block" for env in allow_list
        )

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return {
            "schema_version": SCHEMA_VERSION,
            "solver": f"z3-{z3_ver}",
            "satisfiable": True,
            "clause_count": len(sel_rules) + len(sel_mitre),
            "policy": policy,
            "toml": toml_text,
            "verification": {
                "must_block_count": len(block_list),
                "must_allow_count": len(allow_list),
                "must_block_all_blocked": block_ok,
                "must_allow_zero_fp": allow_ok,
                "verified_by_policy_engine": block_ok and allow_ok,
            },
            "unsat_core": [],
            "elapsed_ms": elapsed_ms,
        }

    # UNSAT: extract exact minimal conflicting examples via tracked assertions.
    core_solver = z3.Solver(ctx=ctx)
    for label, expr in tracked_constraints:
        core_solver.assert_and_track(expr, label)
    core_solver.check()
    unsat_core = sorted(str(item) for item in core_solver.unsat_core())

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return {
        "schema_version": SCHEMA_VERSION,
        "solver": f"z3-{z3_ver}",
        "satisfiable": False,
        "clause_count": 0,
        "policy": None,
        "toml": None,
        "verification": {
            "must_block_count": len(block_list),
            "must_allow_count": len(allow_list),
            "must_block_all_blocked": False,
            "must_allow_zero_fp": False,
            "verified_by_policy_engine": False,
        },
        "unsat_core": unsat_core,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Verify exact minimal synthesis (SAT) + conflicting unsat_core (UNSAT)."""
    # 1. SAT case: 2 must_block samples sharing T1055.001 / T1055.002 -> minimal 1-clause policy ["T1055"]!
    must_block = [
        {
            "verdict": {"decision": "warn"},
            "findings": [
                {"rule": "pe.inject.a", "severity": "medium", "evidence": {"mitre": ["T1055.001"]}},
                {"rule": "common.benign", "severity": "info"},
            ],
        },
        {
            "verdict": {"decision": "warn"},
            "findings": [
                {"rule": "pe.inject.b", "severity": "medium", "evidence": {"mitre": ["T1055.002"]}},
                {"rule": "common.benign", "severity": "info"},
            ],
        },
    ]
    must_allow = [
        {
            "verdict": {"decision": "allow"},
            "findings": [{"rule": "common.benign", "severity": "info"}],
        }
    ]
    sat_res = synthesize_minimal_policy(must_block, must_allow, policy_name="minimal_t1055")
    if (
        not sat_res["satisfiable"]
        or sat_res["clause_count"] != 1
        or sat_res["policy"]["block_mitre_techniques"] != ["T1055"]
        or not sat_res["verification"]["verified_by_policy_engine"]
    ):
        raise AssertionError(f"unexpected SAT synthesis result: {sat_res}")

    # 2. UNSAT case: must_block[0] and must_allow[0] have identical sole rule -> exact unsat_core.
    conflict_env = {
        "verdict": {"decision": "allow"},
        "findings": [{"rule": "shared.only.rule", "severity": "info"}],
    }
    unsat_res = synthesize_minimal_policy([conflict_env], [conflict_env])
    if unsat_res["satisfiable"] or "must_block[0]" not in unsat_res["unsat_core"]:
        raise AssertionError(f"unexpected UNSAT synthesis result: {unsat_res}")

    return {
        "pass": True,
        "sat_clause_count": sat_res["clause_count"],
        "sat_mitre": sat_res["policy"]["block_mitre_techniques"],
        "unsat_core": unsat_res["unsat_core"],
        "solver": sat_res["solver"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="policy_z3_synthesizer",
        description="Synthesize an exact minimum-clause Policy-as-Code TOML from examples via Z3 Optimize.",
    )
    parser.add_argument("examples", nargs="?", help="JSON file with {'must_block': [...], 'must_allow': [...]}.")
    parser.add_argument("--out", help="Optional path to write synthesized TOML policy.")
    parser.add_argument("--name", default="synthesized", help="Policy name.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in SAT + UNSAT self-check.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.self_check:
        out = _self_check()
    else:
        if not args.examples:
            parser.error("examples JSON path is required unless --self-check is passed")
        raw = json.loads(Path(args.examples).read_text(encoding="utf-8"))
        out = synthesize_minimal_policy(
            raw.get("must_block") or [],
            raw.get("must_allow") or [],
            policy_name=args.name,
        )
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
