"""verify_runtime_healing.py -- black-box acceptance suite for R4 (runtime_healing.py).

Verifies:
  1. Pure Python stdlib + allowed repo module imports only.
  2. Speculative Parallel Execution:
     - fast valid winner returns promptly (< 1.5s) without blocking on a 5.0s slow sibling;
     - sets cancel_event on remaining cooperative siblings and captures errors;
     - enforces node post_assert and validator; raises ToolFailure when all fail or timeout expires.
  3. SessionRepairMemory & repair_execute_loop:
     - exact (tool, input_fp) exclusion + exact empirical ok/(ok+fail) reliability (no decay multiplier);
     - snapshots Runtime and rolls back partial mutations on ToolFailure or inconclusive_fn;
     - replans via planner_fn and succeeds via alternative path (ok_after_repair).
  4. Auto-Adapter / Type Coercion:
     - resolve_adapter_chain finds multi-hop X -> Z -> Y and lifted list[X] -> list[Y];
     - AdapterStats fidelity (kept/offered) chooses lossless path over lossy path;
     - apply_adapter_chain runs element-wise lifting, post_assert, and feeds AdapterStats;
     - auto_coerce_plan handles OutDomain producers and multi-input consumers automatically
       without model inference, raising ValueError if unreachable.

    python verify_runtime_healing.py
"""
import ast
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Annotated, NewType

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from pydantic import BaseModel

import planner_runtime as P
import runtime_healing as RH
from typed_graph import (
    AdapterStats,
    Domain,
    DomainLattice,
    ExecutionEvidence,
    OutDomain,
    PortSpec,
    Registry,
    product_is_subtype,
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

TypeX = NewType("TypeX", str)


class ModelX(BaseModel):
    value: str
    tag: str


class ModelZ(BaseModel):
    value: str
    tag: str
    mid: int = 1


class ModelY(BaseModel):
    value: str
    final: bool = True


class MergedOut(BaseModel):
    summary: str


def case_pure_stdlib_imports() -> dict:
    src = (HERE / "src" / "toolgraph_sec" / "routing" / "runtime_healing.py").read_text(encoding="utf-8")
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


def case_speculative_parallel_execution() -> dict:
    reg = Registry()

    @reg.tool(tier="fast_static")
    def expected_doc_node(x: str) -> ModelY:
        return ModelY(value=x)

    node = reg.nodes["expected_doc_node"]
    slow_saw_cancel = threading.Event()
    slow_finished = threading.Event()

    def fast_invalid(*, cancel_event: threading.Event | None = None):
        return {"not_value": "bad"}  # fails ModelY post_assert

    def fast_valid(*, cancel_event: threading.Event | None = None):
        time.sleep(0.05)
        return ModelY(value="winner_ok", final=True)

    def failing_tool(*, cancel_event: threading.Event | None = None):
        raise RuntimeError("boom")

    def slow_tool(*, cancel_event: threading.Event | None = None):
        if cancel_event is not None:
            if cancel_event.wait(timeout=5.0):
                slow_saw_cancel.set()
        else:
            time.sleep(5.0)
        slow_finished.set()
        return ModelY(value="too_late", final=True)

    candidates = [
        RH.SpeculativeCandidate("fast_invalid", fast_invalid, node=node),
        RH.SpeculativeCandidate("failing_tool", failing_tool, node=node),
        RH.SpeculativeCandidate("slow_tool", slow_tool, node=node),
        RH.SpeculativeCandidate("fast_valid", fast_valid, node=node),
    ]

    t0 = time.monotonic()
    res = RH.speculative_execute(
        candidates,
        validator=lambda cand, out: isinstance(out, ModelY) and out.value == "winner_ok",
        timeout_s=3.0,
    )
    elapsed = time.monotonic() - t0

    # Give cooperative thread brief moment to observe cancel_event.set()
    saw_cancel_soon = slow_saw_cancel.wait(timeout=0.5)

    # All-fail / timeout must raise ToolFailure
    all_fail_raised = False
    try:
        RH.speculative_execute(
            [
                RH.SpeculativeCandidate("bad1", failing_tool),
                RH.SpeculativeCandidate("bad2", lambda: ModelY(value="nope")),
            ],
            validator=lambda _c, _o: False,
            timeout_s=1.0,
        )
    except P.ToolFailure:
        all_fail_raised = True

    timeout_raised = False
    try:
        RH.speculative_execute(
            [RH.SpeculativeCandidate("sleeper", lambda cancel_event=None: cancel_event.wait(2.0) if cancel_event else time.sleep(2.0))],
            timeout_s=0.1,
        )
    except P.ToolFailure:
        timeout_raised = True

    ok = (
        res.winner == "fast_valid"
        and isinstance(res.value, ModelY)
        and res.value.value == "winner_ok"
        and elapsed < 1.5
        and saw_cancel_soon
        and "failing_tool" in res.errors
        and "fast_invalid" in res.errors
        and all_fail_raised
        and timeout_raised
    )
    return {
        "winner": res.winner,
        "elapsed_s": round(elapsed, 4),
        "slow_saw_cancel": saw_cancel_soon,
        "completed": res.completed,
        "cancelled": res.cancelled,
        "errors": res.errors,
        "all_fail_raised": all_fail_raised,
        "timeout_raised": timeout_raised,
        "pass": ok,
    }


def case_repair_memory_and_backtracking() -> dict:
    # 1. Exact empirical reliability (no decay multiplier) + exact (tool, input_fp) exclusion
    mem = RH.SessionRepairMemory()
    assert mem.empirical_reliability("t_a") == 1.0
    mem.record_failure("t_a", "fp1", "effect", "bad output", step_index=0)
    rel_after_1_fail = mem.empirical_reliability("t_a")  # exact 0/1 = 0.0
    mem.record_success("t_a")
    rel_after_1_ok = mem.empirical_reliability("t_a")    # exact 1/2 = 0.5
    mem.record_success("t_a")
    mem.record_success("t_a")
    rel_after_3_ok = mem.empirical_reliability("t_a")    # exact 3/4 = 0.75

    mem.record_success("t_b")
    ranked = mem.rank_candidates(["t_a", "t_b"], cost_fn=lambda t: 0.1 if t == "t_a" else 1.0)

    exact_mem_ok = (
        rel_after_1_fail == 0.0
        and rel_after_1_ok == 0.5
        and rel_after_3_ok == 0.75
        and mem.is_blocked("t_a", "fp1")
        and not mem.is_blocked("t_a", "fp2")
        and ranked == ["t_b", "t_a"]
    )

    # 2. repair_execute_loop:
    # Initial plan: prep_step -> primary_bad (raises ToolFailure after mutating runtime!)
    # Wait: prep_step mutates runtime.values["prep#0"] = "mutated_by_failed_attempt".
    # Then primary_bad fails (or returns inconclusive).
    # Backtracking MUST restore runtime to the pre-attempt snapshot (no "prep#0" leak),
    # block primary_bad for that input_fp, replan via planner_fn with banned={"primary_bad"},
    # and succeed via alt_good!
    seed_port = PortSpec(str, "pe")
    goal_port = PortSpec(ModelY, "verdict")
    rt = P.Runtime(values={"seed:0": "sample_payload"}, ports={"seed:0": seed_port})
    loop_mem = RH.SessionRepairMemory()

    planner_calls: list[set[str]] = []

    def planner_fn(goals, runtime, banned: set[str]):
        planner_calls.append(set(banned))
        if "primary_bad" not in banned:
            return [
                ("prep_step", ("seed:0",), "prep#0"),
                ("primary_bad", ("prep#0",), "out#1"),
            ]
        if "alt_good" not in banned:
            return [
                ("alt_good", ("seed:0",), "out#alt"),
            ]
        return None

    def executor_fn(step, runtime: P.Runtime):
        tool, ins, out_key = step
        if tool == "prep_step":
            runtime.values[out_key] = "temp_intermediate"
            runtime.ports[out_key] = PortSpec(str, "pe:prep")
            return "temp_intermediate"
        if tool == "primary_bad":
            # Mutate runtime before failing to verify snapshot rollback!
            runtime.values["dirty_side_effect"] = True
            raise P.ToolFailure("primary_bad", "effect", "simulated failure")
        if tool == "alt_good":
            val = ModelY(value=f"healed:{runtime.values[ins[0]]}")
            runtime.values[out_key] = val
            runtime.ports[out_key] = goal_port
            return val
        raise AssertionError(f"unexpected tool {tool}")

    res = RH.repair_execute_loop(
        (goal_port,),
        rt,
        planner_fn,
        executor_fn,
        loop_mem,
        max_repairs=3,
    )

    # Also verify inconclusive_fn triggers repair + rollback
    rt_inc = P.Runtime(values={"seed:0": "sample_inc"}, ports={"seed:0": seed_port})
    mem_inc = RH.SessionRepairMemory()

    def planner_inc(goals, runtime, banned: set[str]):
        if "soft_tool" not in banned:
            return [("soft_tool", ("seed:0",), "out#soft")]
        if "firm_tool" not in banned:
            return [("firm_tool", ("seed:0",), "out#firm")]
        return None

    def exec_inc(step, runtime: P.Runtime):
        tool, ins, out_key = step
        val = "inconclusive_marker" if tool == "soft_tool" else ModelY(value="firm_ok")
        runtime.values[out_key] = val
        runtime.ports[out_key] = goal_port
        return val

    res_inc = RH.repair_execute_loop(
        (goal_port,),
        rt_inc,
        planner_inc,
        exec_inc,
        mem_inc,
        max_repairs=3,
        inconclusive_fn=lambda _step, out: out == "inconclusive_marker",
    )

    backtrack_clean = (
        res.status == "ok_after_repair"
        and "prep#0" not in res.runtime.values
        and "dirty_side_effect" not in res.runtime.values
        and "out#alt" in res.runtime.values
        and res.runtime.values["out#alt"].value == "healed:sample_payload"
        and len(planner_calls) >= 2
        and "primary_bad" in planner_calls[-1]
        and len(loop_mem.history) == 1
        and loop_mem.history[0].tool == "primary_bad"
        and loop_mem.is_blocked("primary_bad", loop_mem.history[0].input_key)
    )
    inc_ok = (
        res_inc.status == "ok_after_repair"
        and "out#soft" not in res_inc.runtime.values
        and "out#firm" in res_inc.runtime.values
    )

    ok = exact_mem_ok and backtrack_clean and inc_ok
    return {
        "exact_mem_ok": exact_mem_ok,
        "repair_status": res.status,
        "attempts": res.attempts,
        "backtrack_clean": backtrack_clean,
        "inconclusive_repaired": inc_ok,
        "pass": ok,
    }


def _edge_name(edge) -> str:
    return (
        getattr(edge, "name", None)
        or getattr(edge, "adapter", None)
        or getattr(getattr(edge, "spec", None), "name", None)
        or getattr(edge, "converter", None)
        or str(edge)
    )


def case_auto_adapter_and_coercion() -> dict:
    lat = DomainLattice(
        parent={
            "pe": "family:executable",
            "family:executable": "artifact",
            "pe:x": "artifact",
            "pe:z": "artifact",
            "pe:y": "artifact",
            "aux": "artifact",
        },
        exts={},
        magic={},
    )
    reg = Registry()

    # Multi-hop X -> Z -> Y, plus a lossy shortcut X -> Y (to test AdapterStats fidelity preference!)
    @reg.adapter(dom=("pe:x", "pe:z"))
    def x_to_z(doc: ModelX) -> ModelZ:
        return ModelZ(value=doc.value, tag=doc.tag, mid=42)

    @reg.adapter(dom=("pe:z", "pe:y"))
    def z_to_y(doc: ModelZ) -> ModelY:
        return ModelY(value=f"{doc.value}:{doc.tag}:{doc.mid}", final=True)

    @reg.adapter(dom=("pe:x", "pe:y"))
    def lossy_x_to_y(doc: ModelX) -> ModelY:
        return ModelY(value=doc.value, final=False)  # drops tag!

    # OutDomain producer + multi-input consumer needing coercion on slot 0 (X -> Y) while slot 1 matches
    @reg.tool(tier="fast_static")
    def produce_x(src: Annotated[TypeX, Domain("family:executable")]) -> Annotated[ModelX, OutDomain("{in0}:x")]:
        return ModelX(value=str(src), tag="t1")

    @reg.tool(tier="fast_static")
    def consume_y_and_aux(
        y: Annotated[ModelY, Domain("pe:y")],
        aux: Annotated[str, Domain("aux")],
    ) -> Annotated[MergedOut, Domain("artifact")]:
        return MergedOut(summary=f"{y.value}|{aux}")

    # Record fidelity in AdapterStats:
    # lossy_x_to_y keeps 1/2 fields (fidelity=0.5 -> cost_multiplier=2.0)
    # x_to_z keeps 2/2 (cost=1.0), z_to_y keeps 2/2 (cost=1.0)? Wait: 1.0+1.0 == 2.0 tie,
    # so make lossy_x_to_y keep 1/4 fields -> cost_multiplier=4.0 > 2.0!
    stats = AdapterStats()
    stats.observe(ExecutionEvidence(
        run_id="r1", node="lossy_x_to_y", context_key="c", error_class="none",
        in_keys=frozenset({"a", "b", "c", "d"}), out_keys=frozenset({"a"}),
    ))
    stats.observe(ExecutionEvidence(
        run_id="r2", node="x_to_z", context_key="c", error_class="none",
        in_keys=frozenset({"a", "b"}), out_keys=frozenset({"a", "b"}),
    ))
    stats.observe(ExecutionEvidence(
        run_id="r3", node="z_to_y", context_key="c", error_class="none",
        in_keys=frozenset({"a", "b"}), out_keys=frozenset({"a", "b"}),
    ))

    src_x = PortSpec(ModelX, "pe:x")
    dst_y = PortSpec(ModelY, "pe:y")
    chain = RH.resolve_adapter_chain(src_x, dst_y, reg, lat, adapter_stats=stats)
    chain_names = [_edge_name(e) for e in chain] if chain else []

    # Apply multi-hop chain and verify AdapterStats updated
    val_out, port_out = RH.apply_adapter_chain(
        ModelX(value="hello", tag="t1"), src_x, chain, reg, lat, adapter_stats=stats
    )

    # Lifted container coercion: list[ModelX]@pe:x -> list[ModelY]@pe:y
    lifted_chain = RH.resolve_adapter_chain(
        PortSpec(list[ModelX], "pe:x"),
        PortSpec(list[ModelY], "pe:y"),
        reg,
        lat,
        adapter_stats=stats,
    )
    lifted_out, lifted_port = RH.apply_adapter_chain(
        [ModelX(value="a", tag="1"), ModelX(value="b", tag="2")],
        PortSpec(list[ModelX], "pe:x"),
        lifted_chain,
        reg,
        lat,
    )

    # auto_coerce_plan on OutDomain producer -> multi-input consumer
    raw_steps = [
        ("produce_x", ("seed:0",), "x#0"),
        ("consume_y_and_aux", ("x#0", "aux:0"), "merged#1"),
    ]
    init_ports = {
        "seed:0": PortSpec(TypeX, "pe"),
        "aux:0": PortSpec(str, "aux"),
    }
    coerced_steps = RH.auto_coerce_plan(raw_steps, init_ports, reg, lat, adapter_stats=stats)

    # Execute coerced_steps end-to-end without any model inference!
    exec_vals = {"seed:0": "bin.exe", "aux:0": "extra"}
    for tool_name, in_keys, out_key in coerced_steps:
        node = reg.nodes[tool_name]
        exec_vals[out_key] = node.fn(*(exec_vals[k] for k in in_keys))
    merged_val = exec_vals["merged#1"]

    # Unreachable coercion raises ValueError
    unreachable_raised = False
    try:
        RH.auto_coerce_plan(
            [("consume_y_and_aux", ("aux:0", "aux:0"), "bad#0")],
            {"aux:0": PortSpec(str, "aux")},
            reg,
            lat,
        )
    except ValueError:
        unreachable_raised = True

    ok = (
        chain_names == ["x_to_z", "z_to_y"]
        and isinstance(val_out, ModelY)
        and product_is_subtype(port_out, dst_y, lat)
        and lifted_chain is not None
        and len(lifted_chain) == 2
        and isinstance(lifted_out, list)
        and len(lifted_out) == 2
        and all(isinstance(item, ModelY) for item in lifted_out)
        and len(coerced_steps) == 4  # produce_x, x_to_z, z_to_y, consume_y_and_aux
        and [s[0] for s in coerced_steps] == ["produce_x", "x_to_z", "z_to_y", "consume_y_and_aux"]
        and isinstance(merged_val, MergedOut)
        and "extra" in merged_val.summary
        and unreachable_raised
    )
    return {
        "multihop_chain": chain_names,
        "lifted_len": len(lifted_out) if isinstance(lifted_out, list) else None,
        "coerced_steps": coerced_steps,
        "merged_summary": merged_val.summary if isinstance(merged_val, MergedOut) else None,
        "unreachable_raised": unreachable_raised,
        "pass": ok,
    }


def case_lifted_step_executes_via_planner_runtime() -> dict:
    """auto_coerce_plan lifted list[X]->list[Y] step executes cleanly via planner_runtime.execute()."""
    lat = DomainLattice(
        parent={"pe:x": "artifact", "pe:y": "artifact", "done": "artifact"},
        exts={},
        magic={},
    )
    reg = Registry()

    @reg.adapter(dom=("pe:x", "pe:y"))
    def liftable_x_to_y(doc: ModelX) -> ModelY:
        return ModelY(value=f"{doc.value}:{doc.tag}", final=True)

    @reg.tool(tier="fast_static")
    def produce_x_list(seed: str) -> Annotated[list[ModelX], Domain("pe:x")]:
        return [ModelX(value=seed, tag="1"), ModelX(value=seed, tag="2")]

    @reg.tool(tier="fast_static")
    def consume_y_list(items: Annotated[list[ModelY], Domain("pe:y")]) -> Annotated[MergedOut, Domain("done")]:
        return MergedOut(summary=",".join(it.value for it in items))

    raw_steps = [
        ("produce_x_list", ("seed:0",), "xs#0"),
        ("consume_y_list", ("xs#0",), "out#1"),
    ]
    init_ports = {"seed:0": PortSpec(str, "artifact")}
    coerced = RH.auto_coerce_plan(raw_steps, init_ports, reg, lat)
    lifted_ops = [s[0] for s in coerced if s[0].startswith("lift::")]

    rt = P.Runtime(values={"seed:0": "bin"}, ports=dict(init_ports))
    metrics = P.Metrics()
    repo_ledger = HERE / "latency_ledger.jsonl"
    orig_env = os.environ.get("REWB_LATENCY_LEDGER")
    orig_reg, orig_lat = P.REG, P.LAT

    with tempfile.TemporaryDirectory() as tmp:
        iso = Path(tmp) / "latency_ledger.jsonl"
        if repo_ledger.is_file():
            shutil.copy2(repo_ledger, iso)
        os.environ["REWB_LATENCY_LEDGER"] = str(iso)
        P.REG = reg
        P.LAT = lat
        try:
            P.execute(coerced, rt, metrics, "lifted-exec-test")
        finally:
            P.REG, P.LAT = orig_reg, orig_lat
            if orig_env is None:
                os.environ.pop("REWB_LATENCY_LEDGER", None)
            else:
                os.environ["REWB_LATENCY_LEDGER"] = orig_env

    out_val = rt.values.get("out#1")
    ok = (
        len(lifted_ops) == 1
        and lifted_ops[0] in reg.nodes
        and isinstance(out_val, MergedOut)
        and out_val.summary == "bin:1,bin:2"
        and [s["tool"] for s in metrics.steps] == [s[0] for s in coerced]
    )
    return {
        "coerced_steps": coerced,
        "lifted_ops": lifted_ops,
        "executed_tools": [s["tool"] for s in metrics.steps],
        "summary": out_val.summary if isinstance(out_val, MergedOut) else None,
        "pass": ok,
    }


def case_speculative_simultaneous_completion_and_timeout_validation() -> dict:
    """Simultaneous Barrier completions keep full accounting; invalid timeout_s rejected."""
    barrier = threading.Barrier(2, timeout=2.0)
    slow_started = threading.Event()
    slow_cancel = threading.Event()

    def sim_first(*, cancel_event=None):
        slow_started.wait(timeout=1.0)
        barrier.wait()
        return "first"

    def sim_second(*, cancel_event=None):
        slow_started.wait(timeout=1.0)
        barrier.wait()
        return "second"

    def slow_sib(*, cancel_event=None):
        slow_started.set()
        if cancel_event is not None and cancel_event.wait(timeout=5.0):
            slow_cancel.set()
        return "slow"

    cands = [
        RH.SpeculativeCandidate("sim_first", sim_first),
        RH.SpeculativeCandidate("sim_second", sim_second),
        RH.SpeculativeCandidate("slow_sib", slow_sib),
    ]
    res = RH.speculative_execute(cands, timeout_s=3.0, max_workers=3)
    slow_cancelled_ok = (
        "slow_sib" in res.cancelled
        and slow_cancel.wait(timeout=0.5)
        and res.latency_s < 2.0
    )

    all_names = [c.name for c in cands]
    accounted = res.completed + res.cancelled
    no_drops_no_dups = sorted(accounted) == sorted(all_names) and len(accounted) == len(all_names)
    disjoint = set(res.completed).isdisjoint(set(res.cancelled))

    # Deterministic error-before-winner batch + accounting check
    err_started = threading.Event()

    def sim_err(*, cancel_event=None):
        err_started.set()
        raise RuntimeError("simultaneous_boom")

    def sim_ok(*, cancel_event=None):
        err_started.wait(timeout=1.0)
        time.sleep(0.05)
        return "ok_val"

    cands2 = [
        RH.SpeculativeCandidate("sim_err", sim_err),
        RH.SpeculativeCandidate("sim_ok", sim_ok),
    ]
    res2 = RH.speculative_execute(cands2, timeout_s=3.0)
    batch2_ok = (
        res2.winner == "sim_ok"
        and "sim_err" in res2.errors
        and "sim_err" in res2.completed
        and "sim_ok" in res2.completed
        and sorted(res2.completed + res2.cancelled) == ["sim_err", "sim_ok"]
    )

    # Invalid timeout_s rejection: NaN, negative, bool
    rejected_bad_timeouts = True
    for bad in (float("nan"), -0.1, -5.0, True, False):
        try:
            RH.speculative_execute([RH.SpeculativeCandidate("noop", lambda: 1)], timeout_s=bad)
            rejected_bad_timeouts = False
        except ValueError:
            pass

    # rank_candidates handles cost_fn returning None / NaN / inf / bool cleanly
    mem = RH.SessionRepairMemory()
    costs = {"t_none": None, "t_nan": float("nan"), "t_inf": float("inf"), "t_bool": True, "t_fast": 0.2, "t_slow": 1.5}
    ranked = mem.rank_candidates(list(costs.keys()), cost_fn=lambda t: costs[t])
    rank_ok = ranked[:2] == ["t_fast", "t_slow"] and set(ranked) == set(costs)

    ok = (
        res.winner in {"sim_first", "sim_second"}
        and slow_cancelled_ok
        and no_drops_no_dups
        and disjoint
        and batch2_ok
        and rejected_bad_timeouts
        and rank_ok
    )
    return {
        "winner": res.winner,
        "completed": res.completed,
        "cancelled": res.cancelled,
        "no_drops_no_dups": no_drops_no_dups,
        "batch2_ok": batch2_ok,
        "rejected_bad_timeouts": rejected_bad_timeouts,
        "ranked": ranked,
        "rank_ok": rank_ok,
        "pass": ok,
    }


def case_repair_per_input_fp_isolation() -> dict:
    """Failure on mid='bad' must NOT globally ban worker when replanning gives mid='good'."""
    seed_port = PortSpec(str, "pe")
    mid_port = PortSpec(str, "pe:mid")
    goal_port = PortSpec(ModelY, "verdict")
    rt = P.Runtime(values={"seed:0": "sample"}, ports={"seed:0": seed_port})
    mem = RH.SessionRepairMemory()

    def planner_fn(_goals, _runtime, state_banned: set[str]):
        # Initial state bans prep_bad after worker fails on mid="bad"; worker itself is NOT
        # blocked for mid="good" (different input_fp)!
        if "prep_bad" not in state_banned:
            return [
                ("prep_bad", ("seed:0",), "mid#0"),
                ("worker", ("mid#0",), "out#1"),
            ]
        if "prep_good" not in state_banned:
            return [
                ("prep_good", ("seed:0",), "mid#0"),
                ("worker", ("mid#0",), "out#1"),
            ]
        return None

    def executor_fn(step, runtime: P.Runtime):
        tool, ins, out_key = step
        if tool == "prep_bad":
            runtime.values[out_key] = "bad"
            runtime.ports[out_key] = mid_port
            return "bad"
        if tool == "prep_good":
            runtime.values[out_key] = "good"
            runtime.ports[out_key] = mid_port
            return "good"
        if tool == "worker":
            mid_val = runtime.values[ins[0]]
            if mid_val == "bad":
                raise P.ToolFailure("worker", "effect", "rejected bad intermediate")
            res = ModelY(value=f"ok:{mid_val}")
            runtime.values[out_key] = res
            runtime.ports[out_key] = goal_port
            return res
        raise AssertionError(f"unexpected tool {tool}")

    res = RH.repair_execute_loop((goal_port,), rt, planner_fn, executor_fn, mem, max_repairs=3)

    fp_bad = RH.step_input_fingerprint(
        ("worker", ("mid#0",), "out#1"),
        P.Runtime(values={"mid#0": "bad"}, ports={"mid#0": mid_port}),
    )
    fp_good = RH.step_input_fingerprint(
        ("worker", ("mid#0",), "out#1"),
        P.Runtime(values={"mid#0": "good"}, ports={"mid#0": mid_port}),
    )

    ok = (
        res.status == "ok_after_repair"
        and res.runtime.values.get("mid#0") == "good"
        and isinstance(res.runtime.values.get("out#1"), ModelY)
        and res.runtime.values["out#1"].value == "ok:good"
        and mem.is_blocked("worker", fp_bad)
        and not mem.is_blocked("worker", fp_good)
        and mem.fail_counts.get("worker") == 1
        and mem.ok_counts.get("worker") == 1
    )
    return {
        "status": res.status,
        "attempts": res.attempts,
        "mid_final": res.runtime.values.get("mid#0"),
        "out_final": getattr(res.runtime.values.get("out#1"), "value", None),
        "blocked_bad_fp": mem.is_blocked("worker", fp_bad),
        "blocked_good_fp": mem.is_blocked("worker", fp_good),
        "pass": ok,
    }


def _sha256_or_none(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    repo_ledger = HERE / "latency_ledger.jsonl"
    sha_before = _sha256_or_none(repo_ledger)
    checks = {
        "pure_stdlib_imports": case_pure_stdlib_imports(),
        "speculative_parallel_execution": case_speculative_parallel_execution(),
        "repair_memory_and_backtracking": case_repair_memory_and_backtracking(),
        "auto_adapter_and_coercion": case_auto_adapter_and_coercion(),
        "lifted_step_executes_via_planner_runtime": case_lifted_step_executes_via_planner_runtime(),
        "speculative_simultaneous_completion_and_timeout_validation": case_speculative_simultaneous_completion_and_timeout_validation(),
        "repair_per_input_fp_isolation": case_repair_per_input_fp_isolation(),
    }
    sha_after = _sha256_or_none(repo_ledger)
    checks["ledger_unmutated"] = {
        "sha_before": sha_before,
        "sha_after": sha_after,
        "pass": sha_before == sha_after,
    }
    print(json.dumps(checks, indent=2, ensure_ascii=False, default=str))
    ok = all(section["pass"] for section in checks.values())
    print(f"\nPASS={ok}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
