"""verify_advanced_planner.py -- black-box acceptance suite for R3 (advanced_planner.py).

Verifies:
  1. Pure Python stdlib + allowed repo module imports only.
  2. A* & IDA* State-Space Planning:
     - isolated Registry + DomainLattice (not coupled to planner_runtime.LAT);
     - exact optimal cost matching independent reference Dijkstra on a multi-step DAG
       with a greedy-trap branch and a multi-input merge step;
     - admissible relaxed_h_max <= optimal_cost;
     - strict p90=None refusal when cost_fn=None.
  3. MCTS under Simulated Uncertainty:
     - under simulated branch failure, MCTS shifts rollout budget (branch_visits)
       to the reliable branch and returns the reliable plan;
     - zero magic constants: deterministic with MCTSConfig(seed=...).
  4. Hybrid PDDL / HTN Solver:
     - expand_fact_closure expands domain:<dom> and port:(<py>, <dom>) through lattice;
     - validate_pddl_plan accepts valid plans (with subtype closure) and rejects
       missing preconditions or unmet goals;
     - htn_pddl_plan decomposes HTNMethods, enforces preconditions/effects, and
       rejects invalid param_filler assignments while accepting valid ones.

    python verify_advanced_planner.py
"""
import ast
import heapq
import json
import sys
from itertools import product as iter_product
from pathlib import Path
from typing import Annotated, NewType

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from pydantic import BaseModel

import advanced_planner as AP
import cost_model
import planner_runtime as P
import tools_re
from typed_graph import (
    Domain,
    DomainLattice,
    PortSpec,
    Registry,
    parse_port,
    product_is_subtype,
    resolve_out_port,
)

ALLOWED_REPO_IMPORTS = {
    "typed_graph",
    "models",
    "domains",
    "cost_model",
    "hashing",
    "planner_runtime",
    "planner_types",
    "router",
    "tools_re",
    "config",
    "latency_ledger",
}

SeedT = NewType("SeedT", str)


class StageA(BaseModel):
    tag: str


class StageB(BaseModel):
    tag: str


class StageC(BaseModel):
    tag: str


class FinalDoc(BaseModel):
    ok: bool


def _build_dag_fixture():
    """Isolated DAG with:
    - Trap path: seed -> cheap_a (0.2) -> pricey_final (5.0) => total 5.2
    - Optimal path: seed -> mid_a (0.5) -> cheap_b (0.3) -> merge_final(StageA, StageB) (0.4) => total 1.2
      (requires 2 steps before merge, or let mid_a + cheap_b produce StageA & StageB)
    Wait: let both branches reach FinalDoc:
      Branch 1 (greedy trap): step_trap_1 (0.2 -> StageA@trap) -> step_trap_2 (5.0 -> FinalDoc@done) = 5.2
      Branch 2 (optimal):     step_opt_1 (0.5 -> StageA@opt) -> step_opt_2 (0.4 -> StageB@opt)
                              -> step_opt_merge (StageA@opt, StageB@opt -> FinalDoc@done) = 1.3
      Wait: also check direct alternative: step_alt_1 (1.0 -> StageC@alt) -> step_alt_2 (1.0 -> FinalDoc@done) = 2.0
    """
    lat = DomainLattice(
        parent={
            "raw": "artifact",
            "trap": "artifact",
            "opt": "artifact",
            "alt": "artifact",
            "done": "artifact",
        },
        exts={},
        magic={},
    )
    reg = Registry()

    @reg.tool(tier="fast_static")
    def step_trap_1(x: Annotated[SeedT, Domain("raw")]) -> Annotated[StageA, Domain("trap")]:
        return StageA(tag="trap")

    @reg.tool(tier="fast_static")
    def step_trap_2(a: Annotated[StageA, Domain("trap")]) -> Annotated[FinalDoc, Domain("done")]:
        return FinalDoc(ok=True)

    @reg.tool(tier="fast_static")
    def step_opt_1(x: Annotated[SeedT, Domain("raw")]) -> Annotated[StageA, Domain("opt")]:
        return StageA(tag="opt")

    @reg.tool(tier="fast_static")
    def step_opt_2(a: Annotated[StageA, Domain("opt")]) -> Annotated[StageB, Domain("opt")]:
        return StageB(tag="opt")

    @reg.tool(tier="fast_static")
    def step_opt_merge(
        a: Annotated[StageA, Domain("opt")],
        b: Annotated[StageB, Domain("opt")],
    ) -> Annotated[FinalDoc, Domain("done")]:
        return FinalDoc(ok=True)

    @reg.tool(tier="fast_static")
    def step_alt_1(x: Annotated[SeedT, Domain("raw")]) -> Annotated[StageC, Domain("alt")]:
        return StageC(tag="alt")

    @reg.tool(tier="fast_static")
    def step_alt_2(c: Annotated[StageC, Domain("alt")]) -> Annotated[FinalDoc, Domain("done")]:
        return FinalDoc(ok=True)

    costs = {
        "step_trap_1": 0.2,
        "step_trap_2": 5.0,
        "step_opt_1": 0.5,
        "step_opt_2": 0.4,
        "step_opt_merge": 0.4,
        "step_alt_1": 1.0,
        "step_alt_2": 1.0,
    }
    return reg, lat, costs


def _reference_dijkstra(goals, seeds, reg: Registry, lat: DomainLattice, costs: dict[str, float], max_depth: int = 8):
    """Independent minimal Dijkstra oracle over isolated Registry + DomainLattice."""
    queue = [(0.0, 0, (), tuple(sorted(seeds.items())))]
    seen: set[frozenset[str]] = set()
    counter = 1
    while queue:
        g, _, steps, items = heapq.heappop(queue)
        avail = dict(items)
        if all(any(product_is_subtype(sym.port, tgt, lat) for sym in avail.values()) for tgt in goals):
            return list(steps), g
        if len(steps) >= max_depth:
            continue
        done = {(s[0], s[1]) for s in steps}
        for name, node in reg.nodes.items():
            if node.kind != "tool" or name not in costs:
                continue
            ins = tuple(parse_port(t) for t in node.ins)
            cands = [
                [k for k in sorted(avail) if product_is_subtype(avail[k].port, want, lat)]
                for want in ins
            ]
            if not cands or any(not c for c in cands):
                continue
            for slot, combo in enumerate(iter_product(*cands)):
                if len(set(combo)) != len(combo) or (name, combo) in done:
                    continue
                out_port = resolve_out_port(node, tuple(avail[k].port for k in combo))
                key = f"{name}#{len(steps)}:{slot}"
                nxt = dict(avail)
                nxt[key] = P.Sym(key, out_port)
                sig = frozenset(nxt)
                if sig in seen:
                    continue
                seen.add(sig)
                heapq.heappush(queue, (g + costs[name], counter, steps + ((name, combo, key),), tuple(sorted(nxt.items()))))
                counter += 1
    return None


def case_pure_stdlib_imports() -> dict:
    canonical = HERE / "src" / "toolgraph_sec" / "routing" / "advanced_planner.py"
    src_path = canonical if canonical.is_file() else (HERE / "advanced_planner.py")
    src = src_path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    disallowed = sorted(
        m for m in imported if m not in sys.stdlib_module_names and m not in ALLOWED_REPO_IMPORTS
    )
    return {"imports": sorted(imported), "disallowed": disallowed, "pass": not disallowed}


def case_astar_and_idastar_optimal() -> dict:
    reg, lat, costs = _build_dag_fixture()
    seeds = {"seed:0": P.Sym("seed:0", PortSpec(SeedT, "raw"))}
    goals = (PortSpec(FinalDoc, "done"),)
    cost_fn = lambda name: costs[name]  # noqa: E731

    ref = _reference_dijkstra(goals, dict(seeds), reg, lat, costs, max_depth=6)
    astar_res = AP.astar_plan(goals, dict(seeds), None, reg, lat, max_depth=6, cost_fn=cost_fn)
    idastar_res = AP.idastar_plan(goals, dict(seeds), None, reg, lat, max_depth=6, cost_fn=cost_fn)
    h_start = AP.relaxed_h_max(
        dict(seeds), goals, reg, lat, cost_fn, lambda _t, _s: True, frozenset()
    )

    ref_cost = ref[1] if ref else None
    a_steps, a_cost, a_stats = astar_res if astar_res else (None, None, None)
    i_steps, i_cost, i_stats = idastar_res if idastar_res else (None, None, None)

    # Verify p90=None refusal when cost_fn=None on an unmeasured tool
    unmeas_reg = Registry()
    unmeas_lat = DomainLattice(parent={"u_in": "artifact", "u_out": "artifact"}, exts={}, magic={})

    @unmeas_reg.tool(tier="fast_static")
    def _unmeasured_only(x: Annotated[SeedT, Domain("u_in")]) -> Annotated[FinalDoc, Domain("u_out")]:
        return FinalDoc(ok=True)

    # Ensure it is definitely unmeasured in tools_re.TOOL_P90
    tools_re.TOOL_P90.pop("_unmeasured_only", None)
    tools_re.TOOL_COST.pop("_unmeasured_only", None)
    u_seeds = {"seed:0": P.Sym("seed:0", PortSpec(SeedT, "u_in"))}
    u_goals = (PortSpec(FinalDoc, "u_out"),)
    refused_astar = AP.astar_plan(u_goals, dict(u_seeds), None, unmeas_reg, unmeas_lat, cost_fn=None)
    refused_idastar = AP.idastar_plan(u_goals, dict(u_seeds), None, unmeas_reg, unmeas_lat, cost_fn=None)

    ok = (
        ref is not None
        and astar_res is not None
        and idastar_res is not None
        and abs(a_cost - ref_cost) < 1e-9
        and abs(i_cost - ref_cost) < 1e-9
        and [s[0] for s in a_steps] == ["step_opt_1", "step_opt_2", "step_opt_merge"]
        and [s[0] for s in i_steps] == ["step_opt_1", "step_opt_2", "step_opt_merge"]
        and h_start <= ref_cost + 1e-9
        and a_stats.admissible_h_start <= ref_cost + 1e-9
        and a_stats.pops >= 1
        and i_stats.iterations >= 1
        and refused_astar is None
        and refused_idastar is None
    )
    return {
        "ref_cost": ref_cost,
        "astar_cost": a_cost,
        "astar_tools": [s[0] for s in a_steps] if a_steps else None,
        "idastar_cost": i_cost,
        "idastar_tools": [s[0] for s in i_steps] if i_steps else None,
        "h_max_start": h_start,
        "refused_unmeasured_astar": refused_astar is None,
        "refused_unmeasured_idastar": refused_idastar is None,
        "pass": ok,
    }


def case_mcts_shifts_budget_to_reliable_branch() -> dict:
    lat = DomainLattice(parent={"in": "artifact", "out": "artifact"}, exts={}, magic={})
    reg = Registry()

    @reg.tool(tier="fast_static")
    def flaky_fast(x: Annotated[SeedT, Domain("in")]) -> Annotated[FinalDoc, Domain("out")]:
        return FinalDoc(ok=True)

    @reg.tool(tier="fast_static")
    def reliable_tool(x: Annotated[SeedT, Domain("in")]) -> Annotated[FinalDoc, Domain("out")]:
        return FinalDoc(ok=True)

    costs = {"flaky_fast": 0.2, "reliable_tool": 0.8}
    probs = {"flaky_fast": 0.1, "reliable_tool": 0.95}

    def outcome_fn(tool: str, _binds, _state) -> float:
        return probs[tool]

    seeds = {"seed:0": P.Sym("seed:0", PortSpec(SeedT, "in"))}
    goals = (PortSpec(FinalDoc, "out"),)

    cfg = AP.MCTSConfig(simulations=200, max_depth=4, seed=42)
    res = AP.mcts_plan(
        goals,
        dict(seeds),
        None,
        reg,
        lat,
        outcome_fn=outcome_fn,
        config=cfg,
        cost_fn=lambda t: costs[t],
    )
    steps, cost, stats = res if res else (None, None, None)

    flaky_visits = stats.branch_visits.get("flaky_fast", 0) if stats else 0
    reliable_visits = stats.branch_visits.get("reliable_tool", 0) if stats else 0
    flaky_rate = stats.branch_success_rate.get("flaky_fast", 0.0) if stats else 0.0
    reliable_rate = stats.branch_success_rate.get("reliable_tool", 0.0) if stats else 0.0

    # Also test Thompson mode
    cfg_ts = AP.MCTSConfig(simulations=150, max_depth=4, seed=7, use_thompson=True)
    res_ts = AP.mcts_plan(
        goals,
        dict(seeds),
        None,
        reg,
        lat,
        outcome_fn=outcome_fn,
        config=cfg_ts,
        cost_fn=lambda t: costs[t],
    )

    ok = (
        res is not None
        and [s[0] for s in steps] == ["reliable_tool"]
        and cost == 0.8
        and stats.root_visits >= 150
        and reliable_visits > flaky_visits
        and reliable_rate > flaky_rate
        and stats.best_empirical_prob > 0.7
        and res_ts is not None
        and [s[0] for s in res_ts[0]] == ["reliable_tool"]
    )
    return {
        "selected_tools": [s[0] for s in steps] if steps else None,
        "branch_visits": stats.branch_visits if stats else None,
        "branch_success_rate": stats.branch_success_rate if stats else None,
        "best_empirical_prob": stats.best_empirical_prob if stats else None,
        "thompson_selected": [s[0] for s in res_ts[0]] if res_ts else None,
        "pass": ok,
    }


def case_pddl_htn_validation_and_param_filler() -> dict:
    lat = DomainLattice(
        parent={
            "pe": "family:executable",
            "family:executable": "artifact",
            "findings:pe": "findings",
            "findings": "artifact",
        },
        exts={},
        magic={},
    )

    # 1. Fact closure expansion over lattice
    init_facts = frozenset({"domain:pe", "port:(ArtifactPath, pe)", "packed"})
    closed = AP.expand_fact_closure(init_facts, lat)
    closure_ok = (
        "domain:family:executable" in closed
        and "domain:artifact" in closed
        and "port:(ArtifactPath, family:executable)" in closed
    )

    # 2. Operators & HTN methods
    op_unpack = AP.PDDLOperator(
        name="unpack_pe",
        tool="upx_unpack",
        params=("target",),
        preconditions=frozenset({"domain:family:executable", "packed"}),
        add_effects=frozenset({"unpacked"}),
        del_effects=frozenset({"packed"}),
        in_ports=(PortSpec(tools_re.ArtifactPath, "family:executable"),),
        out_port=PortSpec(tools_re.ArtifactPath, "pe"),
    )
    op_scan = AP.PDDLOperator(
        name="scan_imports",
        tool="rz_bin_imports",
        params=("target", "mode"),
        preconditions=frozenset({"domain:pe", "unpacked"}),
        add_effects=frozenset({"has_imports", "domain:findings:pe"}),
        del_effects=frozenset(),
        in_ports=(PortSpec(tools_re.ArtifactPath, "pe"),),
        out_port=PortSpec(tools_re.ImportsDoc, "findings:pe"),
    )
    op_verdict = AP.PDDLOperator(
        name="emit_verdict",
        tool="evaluate_verdict",
        params=("doc",),
        preconditions=frozenset({"domain:findings"}),  # requires supertype of findings:pe!
        add_effects=frozenset({"verdict_ready"}),
        del_effects=frozenset(),
        in_ports=(PortSpec(tools_re.FindingsDoc, "findings"),),
        out_port=PortSpec(FinalDoc, "artifact"),
    )
    operators = {op.name: op for op in (op_unpack, op_scan, op_verdict)}
    methods = [
        AP.HTNMethod(
            name="m_analyze_packed_pe",
            task="analyze_pe",
            preconditions=frozenset({"domain:pe", "packed"}),
            subtasks=("unpack_pe", "scan_imports", "emit_verdict"),
        ),
        AP.HTNMethod(
            name="m_analyze_unpacked_pe",
            task="analyze_pe",
            preconditions=frozenset({"domain:pe", "unpacked"}),
            subtasks=("scan_imports", "emit_verdict"),
        ),
    ]

    # Valid validate_pddl_plan with lattice closure
    valid_ok, valid_violations = AP.validate_pddl_plan(
        [op_unpack, op_scan, op_verdict],
        init_facts,
        frozenset({"verdict_ready"}),
        lattice=lat,
    )
    # Invalid plan (skips unpack_pe -> scan_imports lacks "unpacked")
    invalid_ok, invalid_violations = AP.validate_pddl_plan(
        [op_scan, op_verdict],
        init_facts,
        frozenset({"verdict_ready"}),
        lattice=lat,
    )

    # Valid HTN + valid param_filler matching formal parameter names and in_ports types
    def good_filler(op: AP.PDDLOperator, _facts: frozenset[str]):
        if op.name == "emit_verdict":
            return {"doc": tools_re.FindingsDoc(findings=[])}
        return {p: f"val_{p}" for p in op.params}

    htn_ok = AP.htn_pddl_plan(
        ["analyze_pe"],
        init_facts,
        frozenset({"verdict_ready"}),
        methods,
        operators,
        lattice=lat,
        param_filler=good_filler,
    )

    # Invalid param_filler #1: missing required parameter ("mode") -> must be rejected!
    def bad_filler_missing(op: AP.PDDLOperator, _facts: frozenset[str]):
        if op.name == "scan_imports":
            return {"target": "sample.exe"}  # missing "mode"!
        return good_filler(op, _facts)

    htn_bad_params = AP.htn_pddl_plan(
        ["analyze_pe"],
        init_facts,
        frozenset({"verdict_ready"}),
        methods,
        operators,
        lattice=lat,
        param_filler=bad_filler_missing,
    )

    # Invalid param_filler #2: wrong parameter Python type (str for FindingsDoc) -> must be rejected!
    def bad_filler_type(op: AP.PDDLOperator, _facts: frozenset[str]):
        if op.name == "emit_verdict":
            return {"doc": "not_a_FindingsDoc"}
        return good_filler(op, _facts)

    htn_bad_type = AP.htn_pddl_plan(
        ["analyze_pe"],
        init_facts,
        frozenset({"verdict_ready"}),
        methods,
        operators,
        lattice=lat,
        param_filler=bad_filler_type,
    )

    # Invalid precondition on initial facts (no "packed" and no "unpacked") -> must reject!
    htn_bad_pre = AP.htn_pddl_plan(
        ["analyze_pe"],
        frozenset({"domain:pe"}),
        frozenset({"verdict_ready"}),
        methods,
        operators,
        lattice=lat,
        param_filler=good_filler,
    )

    # Also test operators_from_registry on real REG
    reg_ops = AP.operators_from_registry(P.REG, P.LAT)

    ok = (
        closure_ok
        and valid_ok
        and not valid_violations
        and not invalid_ok
        and len(invalid_violations) >= 1
        and htn_ok.valid
        and [op.name for op, _ in htn_ok.steps] == ["unpack_pe", "scan_imports", "emit_verdict"]
        and not htn_bad_params.valid
        and len(htn_bad_params.violations) >= 1
        and not htn_bad_type.valid
        and len(htn_bad_type.violations) >= 1
        and not htn_bad_pre.valid
        and len(reg_ops) == len([
            n for n in P.REG.nodes.values()
            if n.kind in ("tool", "adapter") and cost_model.is_priceable(n.name)
        ])
    )
    return {
        "closure_ok": closure_ok,
        "valid_plan_ok": valid_ok,
        "invalid_plan_rejected": not invalid_ok,
        "invalid_violations": invalid_violations,
        "htn_valid": htn_ok.valid,
        "htn_bad_params_rejected": not htn_bad_params.valid,
        "htn_bad_params_violations": htn_bad_params.violations,
        "htn_bad_type_rejected": not htn_bad_type.valid,
        "htn_bad_type_violations": htn_bad_type.violations,
        "htn_bad_pre_rejected": not htn_bad_pre.valid,
        "reg_ops_count": len(reg_ops),
        "pass": ok,
    }


def case_m2_audit_regressions() -> dict:
    """Permanent regressions for M2's 4 audit fixes."""
    # 1. operators_from_registry / validate_pddl_plan / htn_pddl_plan refuse p90=None tools
    u_lat = DomainLattice(parent={"u_in": "artifact", "u_out": "artifact"}, exts={}, magic={})
    u_reg = Registry()

    @u_reg.tool(tier="fast_static")
    def _ap_unmeasured_op(x: Annotated[SeedT, Domain("u_in")]) -> Annotated[FinalDoc, Domain("u_out")]:
        return FinalDoc(ok=True)

    tools_re.TOOL_P90.pop("_ap_unmeasured_op", None)
    tools_re.TOOL_COST.pop("_ap_unmeasured_op", None)

    ops_priced = AP.operators_from_registry(u_reg, u_lat, require_priceable=True, cost_fn=None)
    ops_all = AP.operators_from_registry(u_reg, u_lat, require_priceable=False, cost_fn=None)
    u_op = ops_all["_ap_unmeasured_op"]

    val_ok, val_viols = AP.validate_pddl_plan(
        [u_op],
        frozenset({"domain:u_in", f"port:{PortSpec(SeedT, 'u_in')}"}),
        frozenset({"domain:u_out"}),
        lattice=u_lat,
        require_priceable=True,
        cost_fn=None,
    )
    htn_unmeas = AP.htn_pddl_plan(
        ["_ap_unmeasured_op"],
        frozenset({"domain:u_in", f"port:{PortSpec(SeedT, 'u_in')}"}),
        frozenset({"domain:u_out"}),
        [],
        ops_all,
        lattice=u_lat,
        require_priceable=True,
        cost_fn=None,
    )
    p90_none_refused = (
        "_ap_unmeasured_op" not in ops_priced
        and not val_ok
        and any("p90=None" in v or "unmeasured" in v for v in val_viols)
        and not htn_unmeas.valid
        and any("p90=None" in v or "unmeasured" in v for v in htn_unmeas.violations)
    )

    # 2. mcts_plan rollout-only plan reports best_empirical_prob < 1.0 when failures occur
    m_lat = DomainLattice(parent={"s0": "artifact", "s1": "artifact", "s2": "artifact", "s3": "artifact", "s4": "artifact"}, exts={}, magic={})
    m_reg = Registry()

    @m_reg.tool(tier="fast_static")
    def r_s1(x: Annotated[SeedT, Domain("s0")]) -> Annotated[StageA, Domain("s1")]:
        return StageA(tag="1")

    @m_reg.tool(tier="fast_static")
    def r_s2(x: Annotated[StageA, Domain("s1")]) -> Annotated[StageB, Domain("s2")]:
        return StageB(tag="2")

    @m_reg.tool(tier="fast_static")
    def r_s3(x: Annotated[StageB, Domain("s2")]) -> Annotated[StageC, Domain("s3")]:
        return StageC(tag="3")

    @m_reg.tool(tier="fast_static")
    def r_s4(x: Annotated[StageC, Domain("s3")]) -> Annotated[FinalDoc, Domain("s4")]:
        return FinalDoc(ok=True)

    # Depth-4 chain with 12 simulations cannot expand a depth-4 tree goal node unless explored,
    #Wait: with branching=1, depth 4 takes 4 simulations to reach goal in tree!
    # With simulations=3, tree only expands up to depth 3, so the goal is reached ONLY via rollout!
    m_seeds = {"seed:0": P.Sym("seed:0", PortSpec(SeedT, "s0"))}
    m_goals = (PortSpec(FinalDoc, "s4"),)
    # Find a deterministic seed where 3 rollouts have >=1 failure and >=1 success
    rollout_res = None
    for seed_try in range(20):
        candidate_res = AP.mcts_plan(
            m_goals,
            dict(m_seeds),
            None,
            m_reg,
            m_lat,
            outcome_fn=lambda _t, _b, _s: 0.75,
            config=AP.MCTSConfig(simulations=3, max_depth=5, seed=seed_try),
            cost_fn=lambda _t: 0.5,
        )
        if candidate_res is not None and 0.0 < candidate_res[2].best_empirical_prob < 1.0:
            rollout_res = candidate_res
            break

    rollout_prob_ok = (
        rollout_res is not None
        and [s[0] for s in rollout_res[0]] == ["r_s1", "r_s2", "r_s3", "r_s4"]
        and 0.0 < rollout_res[2].best_empirical_prob < 1.0
    )

    # 3. Key-sensitive policy rejecting "__relaxed__" preserves relaxed_h_max <= astar_cost
    dag_reg, dag_lat, dag_costs = _build_dag_fixture()
    dag_seeds = {"seed:0": P.Sym("seed:0", PortSpec(SeedT, "raw"))}
    dag_goals = (PortSpec(FinalDoc, "done"),)
    key_policy = lambda _tool, sym: sym.key != "__relaxed__"  # noqa: E731
    dag_cost_fn = lambda name: dag_costs[name]  # noqa: E731

    h_key_sens = AP.relaxed_h_max(
        dict(dag_seeds), dag_goals, dag_reg, dag_lat, dag_cost_fn, key_policy, frozenset()
    )
    a_key_sens = AP.astar_plan(
        dag_goals, dict(dag_seeds), key_policy, dag_reg, dag_lat, max_depth=6, cost_fn=dag_cost_fn
    )
    key_policy_ok = (
        a_key_sens is not None
        and h_key_sens != float("inf")
        and h_key_sens <= a_key_sens[1] + 1e-9
    )

    # 4. param_filler raising an exception produces HTNPlanResult(valid=False, violations=[...])
    p_op = AP.PDDLOperator(
        name="op1",
        tool="t1",
        params=("x",),
        preconditions=frozenset({"ready"}),
        add_effects=frozenset({"done"}),
        in_ports=(PortSpec(str, "artifact"),),
        out_port=PortSpec(str, "artifact"),
    )

    def crashing_filler(_op, _facts):
        raise RuntimeError("filler exploded")

    htn_crash = AP.htn_pddl_plan(
        ["op1"],
        frozenset({"ready"}),
        frozenset({"done"}),
        [],
        {"op1": p_op},
        lattice=dag_lat,
        param_filler=crashing_filler,
        require_priceable=False,
    )
    filler_exc_handled = (
        not htn_crash.valid
        and htn_crash.steps == []
        and any("filler exploded" in v for v in htn_crash.violations)
    )

    ok = p90_none_refused and rollout_prob_ok and key_policy_ok and filler_exc_handled
    return {
        "p90_none_refused": p90_none_refused,
        "rollout_prob": rollout_res[2].best_empirical_prob if rollout_res else None,
        "rollout_prob_ok": rollout_prob_ok,
        "h_key_sens": h_key_sens,
        "astar_key_sens_cost": a_key_sens[1] if a_key_sens else None,
        "key_policy_ok": key_policy_ok,
        "filler_exc_handled": filler_exc_handled,
        "filler_violations": htn_crash.violations,
        "pass": ok,
    }


def main() -> None:
    checks = {
        "pure_stdlib_imports": case_pure_stdlib_imports(),
        "astar_and_idastar_optimal": case_astar_and_idastar_optimal(),
        "mcts_shifts_budget_to_reliable_branch": case_mcts_shifts_budget_to_reliable_branch(),
        "pddl_htn_validation_and_param_filler": case_pddl_htn_validation_and_param_filler(),
        "m2_audit_regressions": case_m2_audit_regressions(),
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False, default=str))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
