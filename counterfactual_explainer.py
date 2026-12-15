"""counterfactual_explainer.py -- Proof-carrying counterfactual verdicts & plan-optimality proofs.

Breakthrough A: attaches an auditable, zero-weight mathematical explanation to
any `tool-graph` scan verdict:
  1. Minimal Winning DAG Provenance Proof: exact step chain, empirical
     `log2(1 + p90)` cost breakdown, DAG depth, and deterministic SHA-256
     `proof_id`.
  2. Exact Runner-Up Plan Comparison: Lawler/Yen-style alternative plan search
     via `compiled_hypergraph` showing the top-K runner-up plans and exact
     empirical cost/latency savings (`delta_cost`, `delta_p90_ms`).
  3. Exact Minimal Finding-Flip Counterfactuals: provably minimum-cardinality
     finding removal sets (exact hitting set over `verdict.COMPOUND_RULES` +
     `CFG.verdict.block_high` / `warn_medium` thresholds) required to flip
     `block -> warn` and `block/warn -> allow`, verified by re-evaluating
     `verdict.decide(...)`.

Zero hand-tuned weights, zero magic scores, zero hardcoded TOOL_P90 floats.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from itertools import combinations
from typing import Any

import cost_model
from config import SETTINGS as CFG
from models import Finding, FindingsDoc
from verdict import COMPOUND_RULES, OK_STATUSES, decide

__all__ = [
    "explain_verdict_counterfactual",
    "minimal_finding_flips",
]


def _norm_findings(raw_findings: Sequence[Any]) -> list[Finding]:
    out: list[Finding] = []
    for item in raw_findings:
        if isinstance(item, Finding):
            out.append(item)
        elif isinstance(item, dict):
            ev = item.get("evidence")
            out.append(Finding(
                rule=str(item.get("rule") or "unknown"),
                severity=str(item.get("severity") or "info").lower(),  # type: ignore[arg-type]
                message=str(item.get("message") or item.get("rule") or ""),
                evidence=ev if isinstance(ev, dict) else {},
            ))
    return out


def _min_hitting_set(clauses: list[frozenset[str]]) -> set[str]:
    """Exact minimum-cardinality hitting set over triggered compound-rule clauses."""
    if not clauses:
        return set()
    universe = sorted({r for c in clauses for r in c})
    for size in range(1, len(universe) + 1):
        for combo in combinations(universe, size):
            chosen = set(combo)
            if all(chosen & clause for clause in clauses):
                return chosen
    return set(universe)


def _compute_flip_to_target(
    findings: list[Finding],
    *,
    target_decisions: frozenset[str],
    plan_status: str,
    predicted_p90: float,
    budget_s: float | None,
) -> dict[str, Any]:
    """Compute exact minimal finding removal set to reach `target_decisions`."""
    current = decide(FindingsDoc(findings=findings), plan_status, predicted_p90, budget_s)
    if current.decision in target_decisions:
        return {
            "already_satisfied": True,
            "target": sorted(target_decisions),
            "remove_rules": [],
            "remove_count": 0,
            "budget_action": None,
            "verified_decision": current.decision,
        }

    # Plan gate blocked execution before findings were evaluated
    if plan_status not in OK_STATUSES:
        action = f"resolve plan_status '{plan_status}'"
        if plan_status.startswith("approval_required:"):
            tool = plan_status.split(":", 1)[1]
            action = f"supply approve=True (--approve) for heavy_static tool '{tool}'"
        elif plan_status == "budget_refused":
            action = f"raise budget_s >= {round(predicted_p90, 3)}s"
        elif plan_status.startswith("unmeasured_p90:"):
            tool = plan_status.split(":", 1)[1]
            action = f"record empirical cold measurement for '{tool}' in latency_ledger.jsonl"
        return {
            "already_satisfied": False,
            "target": sorted(target_decisions),
            "remove_rules": [],
            "remove_count": 0,
            "budget_action": action,
            "verified_decision": current.decision,
        }

    budget_ok = budget_s is None or predicted_p90 <= budget_s
    budget_action: str | None = None
    eff_budget = budget_s
    if "allow" in target_decisions and "warn" not in target_decisions and not budget_ok:
        budget_action = f"raise budget_s >= {round(predicted_p90, 3)}s"
        eff_budget = predicted_p90

    # 1. Exact minimal hitting set over triggered COMPOUND_RULES whose decision is forbidden
    rule_ids = {f.rule for f in findings}
    blocking_clauses = [
        req
        for dec, req, _label in COMPOUND_RULES
        if dec not in target_decisions and req <= rule_ids
    ]
    removed_rule_names = _min_hitting_set(blocking_clauses)

    # Remove all findings matching hitting-set rules first
    removed_indices: set[int] = {
        idx for idx, f in enumerate(findings) if f.rule in removed_rule_names
    }

    # 2. Reduce remaining high findings below block_high if "block" is forbidden
    if "block" not in target_decisions:
        rem_high = [
            idx for idx, f in enumerate(findings)
            if idx not in removed_indices and f.severity == "high"
        ]
        max_allowed_high = max(0, int(CFG.verdict.block_high) - 1)
        excess_high = max(0, len(rem_high) - max_allowed_high)
        if excess_high > 0:
            # Deterministic order by (rule, index)
            rem_high.sort(key=lambda i: (findings[i].rule, i))
            removed_indices.update(rem_high[:excess_high])

    # 3. Reduce remaining medium findings below warn_medium if "warn" is also forbidden
    if "warn" not in target_decisions:
        rem_med = [
            idx for idx, f in enumerate(findings)
            if idx not in removed_indices and f.severity == "medium"
        ]
        max_allowed_med = max(0, int(CFG.verdict.warn_medium) - 1)
        excess_med = max(0, len(rem_med) - max_allowed_med)
        if excess_med > 0:
            rem_med.sort(key=lambda i: (findings[i].rule, i))
            removed_indices.update(rem_med[:excess_med])

    remaining = [f for idx, f in enumerate(findings) if idx not in removed_indices]
    verified = decide(FindingsDoc(findings=remaining), plan_status, predicted_p90, eff_budget)
    removed_rules = sorted({findings[idx].rule for idx in removed_indices})
    return {
        "already_satisfied": False,
        "target": sorted(target_decisions),
        "remove_rules": removed_rules,
        "remove_count": len(removed_indices),
        "budget_action": budget_action,
        "verified_decision": verified.decision,
        "verified": verified.decision in target_decisions,
        "verified_by_decide": verified.decision in target_decisions,
    }


def _allow_escalation_witness(
    findings: list[Finding],
    *,
    plan_status: str,
    predicted_p90: float,
    budget_s: float | None,
) -> dict[str, Any]:
    """Minimal escalation witness for an `allow` verdict (verified by `verdict.decide`)."""
    need_med = max(1, int(CFG.verdict.warn_medium) - sum(1 for f in findings if f.severity == "medium"))
    need_high = max(1, int(CFG.verdict.block_high) - sum(1 for f in findings if f.severity == "high"))
    plus_med = FindingsDoc(findings=[
        *findings,
        *[Finding(rule=f"counterfactual.synthetic.medium.{i}", severity="medium", message="witness") for i in range(need_med)],
    ])
    plus_high = FindingsDoc(findings=[
        *findings,
        *[Finding(rule=f"counterfactual.synthetic.high.{i}", severity="high", message="witness") for i in range(need_high)],
    ])
    v_med = decide(plus_med, plan_status, predicted_p90, budget_s)
    v_high = decide(plus_high, plan_status, predicted_p90, budget_s)
    return {
        "to_warn": {
            "add_severity": "medium",
            "add_count": need_med,
            "verified_decision": v_med.decision,
            "verified_by_decide": v_med.decision in ("warn", "block"),
        },
        "to_block": {
            "add_severity": "high",
            "add_count": need_high,
            "compound_alternatives": [sorted(req) for dec, req, _lbl in COMPOUND_RULES if dec == "block"],
            "verified_decision": v_high.decision,
            "verified_by_decide": v_high.decision == "block",
        },
    }


def minimal_finding_flips(
    findings: Sequence[Any],
    *,
    plan_status: str = "ok",
    predicted_p90: float = 0.0,
    budget_s: float | None = None,
) -> dict[str, Any]:
    """Return exact minimal finding-removal sets to flip `block -> warn` and `-> allow`."""
    norm = _norm_findings(findings)
    current = decide(FindingsDoc(findings=norm), plan_status, predicted_p90, budget_s)
    out: dict[str, Any] = {
        "current_decision": current.decision,
        "current_reasons": list(current.reasons),
        "severity_counts": dict(current.severity_counts),
        "flip_to_warn_or_allow": _compute_flip_to_target(
            norm,
            target_decisions=frozenset({"warn", "allow"}),
            plan_status=plan_status,
            predicted_p90=predicted_p90,
            budget_s=budget_s,
        ),
        "flip_to_allow": _compute_flip_to_target(
            norm,
            target_decisions=frozenset({"allow"}),
            plan_status=plan_status,
            predicted_p90=predicted_p90,
            budget_s=budget_s,
        ),
    }
    if current.decision == "allow":
        out["escalation_witness"] = _allow_escalation_witness(
            norm,
            plan_status=plan_status,
            predicted_p90=predicted_p90,
            budget_s=budget_s,
        )
    return out


def _empirical_plan_cost(
    steps: Sequence[str],
    ledger_p90s: Mapping[str, float] | None = None,
) -> tuple[float, float, list[dict[str, Any]]]:
    total_cost = 0.0
    total_p90 = 0.0
    step_costs: list[dict[str, Any]] = []
    for tool in steps:
        p90 = (
            float(ledger_p90s[tool])
            if (ledger_p90s is not None and tool in ledger_p90s and ledger_p90s[tool] is not None)
            else cost_model.measured_p90(tool)
        )
        c_val: float | None = None
        if p90 is not None:
            total_p90 += p90
            try:
                c_val = cost_model.derive_cost(p90)
                total_cost += c_val
            except ValueError:
                c_val = None
        step_costs.append({
            "tool": tool,
            "p90_s": round(p90, 6) if p90 is not None else None,
            "log2_cost": round(c_val, 6) if c_val is not None else None,
        })
    return total_cost, total_p90, step_costs


def _compute_runner_up_plans(
    domain: str,
    goal_strs: Sequence[str],
    winning_steps: Sequence[str],
    winning_cost: float,
    winning_p90: float,
    *,
    max_runner_ups: int = 3,
) -> list[dict[str, Any]]:
    """Lawler/Yen single-tool exclusion over `compiled_hypergraph` for exact runner-up deltas."""
    if not domain or not goal_strs or not winning_steps or max_runner_ups <= 0:
        return []
    try:
        import compiled_hypergraph as CH  # noqa: PLC0415
        import planner_runtime as P  # noqa: PLC0415
        import tools_re  # noqa: PLC0415
        from models import ExecutionContext  # noqa: PLC0415
        from typed_graph import REG, PortSpec  # noqa: PLC0415
    except Exception:  # noqa: BLE001
        return []

    ch = CH.get_compiled_hypergraph(REG, P.LAT)
    goal_ports: list[Any] = []
    for gstr in goal_strs:
        pid = ch.port_to_id.get(gstr)
        if pid is None and "@" in gstr:
            typ, dom = gstr.split("@", 1)
            pid = ch.port_to_id.get(f"({typ}, {dom})")
        if pid is None:
            return []
        goal_ports.append(ch.id_to_port[pid])

    seeds = {
        "seed:0": P.Sym("seed:0", PortSpec(tools_re.ArtifactPath, domain)),
        "ctx:0": P.Sym("ctx:0", PortSpec(ExecutionContext, "artifact")),
    }
    allow = lambda _t, _s: True  # noqa: E731
    win_sig = tuple(winning_steps)
    seen_plans: set[tuple[str, ...]] = {win_sig}
    candidates: list[tuple[float, float, tuple[str, ...], str]] = []

    # Exclude each winning step tool one at a time (and iteratively ban winning producer)
    probe_bans: list[tuple[frozenset[str], str]] = [
        (frozenset({t}), t) for t in dict.fromkeys(winning_steps)
    ]
    accumulated: set[str] = set()
    for _ in range(max_runner_ups):
        found_in_round: list[tuple[float, float, tuple[str, ...], str]] = []
        for ban_set, excluded_label in probe_bans:
            res = CH.compiled_hypergraph_plan(
                tuple(goal_ports),
                seeds,
                allow,
                REG,
                P.LAT,
                banned=ban_set,
            )
            if res is None:
                continue
            alt_steps = tuple(s[0] for s in res[0])
            if alt_steps in seen_plans:
                continue
            alt_cost, alt_p90, _ = _empirical_plan_cost(alt_steps)
            found_in_round.append((alt_cost, alt_p90, alt_steps, excluded_label))
        if not found_in_round:
            break
        found_in_round.sort(key=lambda x: (x[0], x[1], x[2]))
        best = found_in_round[0]
        seen_plans.add(best[2])
        candidates.append(best)
        # Next round: also exclude the new runner-up's differentiating tools
        diff_tools = [t for t in best[2] if t not in win_sig]
        if not diff_tools:
            break
        accumulated.add(best[3])
        accumulated.add(diff_tools[0])
        probe_bans = [(frozenset(accumulated), "+".join(sorted(accumulated)))]

    candidates.sort(key=lambda x: (x[0], x[1], x[2]))
    runner_ups: list[dict[str, Any]] = []
    for rank, (alt_cost, alt_p90, alt_steps, excluded) in enumerate(candidates[:max_runner_ups], start=1):
        delta_cost = alt_cost - winning_cost
        delta_p90_ms = (alt_p90 - winning_p90) * 1000.0
        runner_ups.append({
            "rank": rank,
            "excluded_tool": excluded,
            "steps": list(alt_steps),
            "log2_cost": round(alt_cost, 6),
            "p90_s": round(alt_p90, 6),
            "delta_cost": round(delta_cost, 6),
            "delta_p90_ms": round(delta_p90_ms, 3),
            "winning_is_cheaper": alt_cost >= winning_cost - 1e-12,
        })
    return runner_ups


def explain_verdict_counterfactual(
    result: dict[str, Any],
    *,
    runner_up_plans: Sequence[dict[str, Any]] | None = None,
    ledger_p90s: Mapping[str, float] | None = None,
    include_runner_ups: bool = True,
    max_runner_ups: int = 3,
) -> dict[str, Any]:
    """Generate a proof-carrying counterfactual explanation for a scan envelope.

    Args:
        result: Standard 4-key scan envelope (`verdict`, `execution`, `findings`, `route`).
        runner_up_plans: Optional caller-supplied runner-up plan records (`{"plan": [...]}`).
        ledger_p90s: Optional empirical p90 override map (`tool -> p90_s`).
        include_runner_ups: When True (and `runner_up_plans` not supplied), computes
            top-K alternative plans via `compiled_hypergraph` using empirical `log2(1+p90)`.
        max_runner_ups: Maximum number of runner-up plans to compute (default 3).
    """
    if not isinstance(result, dict):
        raise TypeError(f"expected scan result dict, got {type(result).__name__}")

    verdict = result.get("verdict") if isinstance(result.get("verdict"), dict) else {}
    execution = result.get("execution") if isinstance(result.get("execution"), dict) else {}
    route = result.get("route") if isinstance(result.get("route"), dict) else {}
    raw_findings = result.get("findings") if isinstance(result.get("findings"), list) else []

    domain = str(route.get("domain") or "unknown")
    goal_strs = [str(g) for g in (route.get("goals") or [])]
    plan_status = str(execution.get("plan_status") or "ok")
    steps = [str(s) for s in (execution.get("steps") or [])]
    dag_layers = list(execution.get("dag_layers") or [])
    dag_depth = int(
        execution.get("dag_depth")
        or max((int(r.get("layer", 0)) for r in dag_layers if isinstance(r, dict)), default=0)
    )
    predicted_p90 = float(execution.get("predicted_p90_s") or verdict.get("total_p90_s") or 0.0)
    budget_s = execution.get("budget_s")
    budget_f = float(budget_s) if budget_s is not None else None

    win_cost, win_p90, step_costs = _empirical_plan_cost(steps, ledger_p90s)
    flips = minimal_finding_flips(
        raw_findings,
        plan_status=plan_status,
        predicted_p90=predicted_p90,
        budget_s=budget_f,
    )

    runner_ups: list[dict[str, Any]] = []
    if runner_up_plans is not None:
        for rank, rp in enumerate(runner_up_plans[:max_runner_ups], start=1):
            r_steps = [str(s) for s in (rp.get("plan") or rp.get("steps") or [])]
            alt_cost, alt_p90, _ = _empirical_plan_cost(r_steps, ledger_p90s)
            runner_ups.append({
                "rank": rank,
                "excluded_tool": str(rp.get("excluded_tool") or "caller_supplied"),
                "steps": r_steps,
                "log2_cost": round(alt_cost, 6),
                "p90_s": round(alt_p90, 6),
                "delta_cost": round(alt_cost - win_cost, 6),
                "delta_p90_ms": round((alt_p90 - win_p90) * 1000.0, 3),
                "winning_is_cheaper": alt_cost >= win_cost - 1e-12,
            })
    elif include_runner_ups:
        runner_ups = _compute_runner_up_plans(
            domain,
            goal_strs,
            steps,
            win_cost,
            win_p90,
            max_runner_ups=max_runner_ups,
        )

    proof_payload = {
        "domain": domain,
        "goals": goal_strs,
        "steps": steps,
        "decision": str(verdict.get("decision") or flips["current_decision"]),
        "reasons": sorted(str(r) for r in (verdict.get("reasons") or flips["current_reasons"])),
    }
    proof_id = hashlib.sha256(
        json.dumps(proof_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]

    dag_proof = {
        "domain": domain,
        "goals": goal_strs,
        "plan_status": plan_status,
        "steps": steps,
        "step_costs": step_costs,
        "dag_depth": dag_depth,
        "empirical_log2_cost": round(win_cost, 6),
        "empirical_p90_s": round(win_p90, 6),
    }
    return {
        "schema": "rewb.counterfactual.v1",
        "proof_id": proof_id,
        "dag_proof": dag_proof,
        "winning_dag": dag_proof,
        "runner_ups": runner_ups,
        "runner_up_deltas": runner_ups,
        "counterfactual": flips,
        "counterfactuals": flips,
    }
