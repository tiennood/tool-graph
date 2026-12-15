"""pareto_frontier.py -- exact non-dominated budget/coverage Pareto frontier planner.

Enumerates every reachable analysis target tier for a file's domain symbolically
via the pre-compiled 64-bit bitmask Steiner hypergraph (zero tool execution,
pure O(E log V)), computes exact empirical predicted_p90_s and log2(1 + p90)
cost from latency_ledger, and extracts the strictly Pareto-non-dominated
(predicted_p90_s, distinct_branches) frontier with exact marginal ms/branch.
"""
import json
import sys
import time
from pathlib import Path
from typing import Any

import compiled_hypergraph
import cost_model
import planner_runtime as P
import router
import tools_re
import wave_executor
from models import ExecutionContext, FindingsDoc, SignaturesDoc
from typed_graph import REG, PortSpec, normalize
from verdict import VerdictDoc

SCHEMA_VERSION = "rewb.pareto_frontier.v1"

_EVAL_OUTPUT_TYPES = (FindingsDoc, VerdictDoc, SignaturesDoc)


def _policy_fn(approve: bool):
    def _allow(tool: str, _sym: Any) -> bool:
        node = REG.nodes.get(tool)
        if node is None:
            return False
        if node.execution_tier != "fast_static" and not approve:
            return False
        return cost_model.is_priceable(tool)

    return _allow


def _target_scope_map() -> dict[str, frozenset[str]]:
    """Map each router.TARGETS key to its allowed input domains from router.DOMAIN_SCOPE."""
    scope_by_target: dict[str, set[str]] = {}
    for intent_name, (target_key, _words) in router.INTENTS.items():
        allowed = router.DOMAIN_SCOPE.get(intent_name)
        if allowed:
            scope_by_target.setdefault(target_key, set()).update(allowed)
    return {k: frozenset(v) for k, v in scope_by_target.items()}


def _candidate_targets_for_domain(domain: str) -> list[tuple[str, PortSpec]]:
    """Collect distinct FindingsDoc/VerdictDoc/SignaturesDoc targets relevant to `domain`."""
    scope_map = _target_scope_map()
    candidates: list[tuple[str, PortSpec]] = []
    seen_ports: set[tuple[Any, str]] = set()
    for name, port in router.TARGETS.items():
        leaf, _is_list, _meta = normalize(port.py)
        if leaf not in _EVAL_OUTPUT_TYPES:
            continue
        allowed = scope_map.get(name)
        if allowed is not None and domain not in allowed:
            continue
        key = (leaf, port.dom)
        if key in seen_ports:
            continue
        seen_ports.add(key)
        candidates.append((name, port))
    return candidates


def _parallel_wave_p90(steps: list[tuple[str, tuple[str, ...], str]]) -> tuple[float, int]:
    waves = wave_executor.build_execution_waves(steps, serial_tools=tools_re.MUTATING)
    total = 0.0
    for wave in waves:
        wave_max = 0.0
        for _idx, (tool, _binds, _out) in wave:
            p90 = cost_model.measured_p90(tool) or 0.0
            if p90 > wave_max:
                wave_max = p90
        total += wave_max
    return total, len(waves)


def compute_pareto_frontier(
    file_path: str | Path | None = None,
    *,
    domain: str | None = None,
    approve: bool = False,
) -> dict[str, Any]:
    """Compute exact Pareto-non-dominated (predicted_p90_s, distinct_branches) frontier."""
    started = time.perf_counter()

    basename: str | None = None
    if domain is None:
        if file_path is None:
            raise ValueError("either file_path or domain must be provided")
        src = Path(file_path)
        if not src.is_file():
            raise FileNotFoundError(f"artifact not found: {src}")
        basename = src.name
        dom = router.detect_domain(src)
    else:
        dom = str(domain).strip()
        if not dom:
            raise ValueError("domain must be a non-empty string")
        if file_path is not None:
            basename = Path(file_path).name

    seeds = {
        "s": P.Sym("s", PortSpec(tools_re.ArtifactPath, dom)),
        "ctx": P.Sym("ctx", PortSpec(ExecutionContext, "artifact")),
    }
    policy = _policy_fn(approve)

    raw_points: list[dict[str, Any]] = []
    for target_name, goal_port in _candidate_targets_for_domain(dom):
        solved = compiled_hypergraph.compiled_hypergraph_plan(
            goal_port,
            seeds,
            policy,
            REG,
            P.LAT,
            max_depth=12,
        )
        if solved is None:
            continue
        steps, _cost, _stats = solved
        if not steps:
            continue
        plan_tools = [step[0] for step in steps]
        p90_vals = [cost_model.measured_p90(t) for t in plan_tools]
        if any(v is None for v in p90_vals):
            continue
        predicted_p90_s = sum(v for v in p90_vals if v is not None)
        empirical_cost = sum(cost_model.derive_cost(v) for v in p90_vals if v is not None)
        parallel_p90_s, dag_waves = _parallel_wave_p90(steps)
        distinct_branches = len(set(plan_tools))
        raw_points.append({
            "target": target_name,
            "goal_domain": goal_port.dom,
            "plan": plan_tools,
            "predicted_p90_s": round(predicted_p90_s, 6),
            "parallel_p90_s": round(parallel_p90_s, 6),
            "empirical_cost": round(empirical_cost, 6),
            "distinct_branches": distinct_branches,
            "dag_waves": dag_waves,
        })

    # Exact O(k log k) Pareto-non-dominated sweep:
    # sort by (predicted_p90_s ASC, -distinct_branches ASC, empirical_cost ASC, target ASC)
    # and keep point i iff distinct_branches[i] > max_branches_so_far.
    raw_points.sort(
        key=lambda row: (
            row["predicted_p90_s"],
            -row["distinct_branches"],
            row["empirical_cost"],
            row["target"],
        )
    )

    frontier: list[dict[str, Any]] = []
    max_branches = 0
    for row in raw_points:
        branches = row["distinct_branches"]
        if branches <= max_branches:
            continue
        point = dict(row)
        if not frontier:
            point["marginal_ms_per_branch"] = None
        else:
            prev = frontier[-1]
            delta_b = branches - prev["distinct_branches"]
            delta_s = point["predicted_p90_s"] - prev["predicted_p90_s"]
            point["marginal_ms_per_branch"] = round((delta_s * 1000) / delta_b, 4) if delta_b > 0 else None
        frontier.append(point)
        max_branches = branches

    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    return {
        "schema_version": SCHEMA_VERSION,
        "artifact": basename,
        "domain": dom,
        "candidates_evaluated": len(raw_points),
        "dominated_pruned": len(raw_points) - len(frontier),
        "frontier_count": len(frontier),
        "frontier": frontier,
        "elapsed_ms": elapsed_ms,
    }


def recommend_for_budget(
    frontier_report: dict[str, Any],
    budget_s: float,
) -> dict[str, Any] | None:
    """Return the highest-coverage Pareto point fitting within `budget_s`, or None."""
    if isinstance(budget_s, bool) or budget_s <= 0:
        raise ValueError("budget_s must be > 0")
    eligible = [
        pt for pt in (frontier_report.get("frontier") or [])
        if float(pt.get("predicted_p90_s", 0)) <= budget_s
    ]
    return eligible[-1] if eligible else None


def _main(argv: list[str]) -> int:
    file_path: str | None = None
    domain: str | None = None
    approve = False
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--domain" and i + 1 < len(argv):
            domain = argv[i + 1]
            i += 2
        elif arg == "--approve":
            approve = True
            i += 1
        elif not arg.startswith("-"):
            file_path = arg
            i += 1
        else:
            sys.stderr.write(f"unknown argument: {arg}\n")
            return 2
    if file_path is None and domain is None:
        sys.stderr.write("usage: python pareto_frontier.py [<file> | --domain <dom>] [--approve]\n")
        return 2
    report = compute_pareto_frontier(file_path, domain=domain, approve=approve)
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
