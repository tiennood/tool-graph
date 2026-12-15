"""runtime_healing.py -- speculative parallel execution, stateful repair loop, and auto-adapters.

Pure Python 3.12 stdlib + existing repo modules (`typed_graph`, `planner_runtime`,
`hashing`, `cost_model`). Zero hand-tuned weights, magic decay multipliers, or EMA.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import heapq
import inspect
import json
import math
import os
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Literal

import cost_model
import hashing
from planner_runtime import Runtime, Step, ToolFailure
from typed_graph import (
    REG,
    TOP_DOMAIN,
    AdapterSpec,
    AdapterStats,
    BaseModel,
    ContractViolation,
    Domain,
    DomainLattice,
    ExecutionEvidence,
    Node,
    PortSpec,
    Registry,
    _try_schema,
    is_subtype,
    normalize,
    parse_port,
    post_assert,
    product_is_subtype,
    resolve_out_port,
    type_name,
)

# --------------------------------------------------------------------------- #
# 1. Speculative parallel execution
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SpeculativeCandidate:
    name: str
    fn: Callable[..., Any]
    args: tuple[Any, ...] = ()
    node: Node | None = None
    expected_port: PortSpec | None = None


@dataclass
class SpeculativeResult:
    winner: str
    value: Any
    latency_s: float
    completed: list[str]
    cancelled: list[str]
    errors: dict[str, str]


def _accepts_kwarg(fn: Callable[..., Any], kwarg_name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kwarg_name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def speculative_execute(
    candidates: Sequence[SpeculativeCandidate],
    *,
    validator: Callable[[SpeculativeCandidate, Any], bool] | None = None,
    timeout_s: float | None = None,
    max_workers: int | None = None,
) -> SpeculativeResult:
    """Race equivalent candidates; return the first valid result and cancel the rest."""
    if not candidates:
        raise ToolFailure("speculative", "precondition", "no candidates supplied")

    effective_timeout: float | None = None
    if timeout_s is not None:
        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, (int, float))
            or math.isnan(timeout_s)
            or timeout_s < 0.0
        ):
            raise ValueError(f"timeout_s must be non-negative and not NaN, got {timeout_s!r}")
        if not math.isinf(timeout_s):
            effective_timeout = float(timeout_s)

    workers = max_workers if max_workers is not None else len(candidates)
    if workers < 1:
        raise ValueError("max_workers must be >= 1")

    started = time.monotonic()
    deadline = started + effective_timeout if effective_timeout is not None else None
    cancel_event = threading.Event()

    pool = ThreadPoolExecutor(max_workers=workers)
    future_to_cand: dict[concurrent.futures.Future[Any], SpeculativeCandidate] = {}
    ordered_futures: list[concurrent.futures.Future[Any]] = []

    try:
        for cand in candidates:
            if _accepts_kwarg(cand.fn, "cancel_event"):
                fut = pool.submit(cand.fn, *cand.args, cancel_event=cancel_event)
            else:
                fut = pool.submit(cand.fn, *cand.args)
            future_to_cand[fut] = cand
            ordered_futures.append(fut)

        cand_order = {fut: idx for idx, fut in enumerate(ordered_futures)}
        pending: set[concurrent.futures.Future[Any]] = set(ordered_futures)
        completed: list[str] = []
        errors: dict[str, str] = {}
        winner_cand: SpeculativeCandidate | None = None
        winner_val: Any = None
        timed_out = False

        while pending:
            remaining: float | None = None
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    timed_out = True
                    break

            done, not_done = concurrent.futures.wait(
                pending,
                timeout=remaining,
                return_when=concurrent.futures.FIRST_COMPLETED,
            )
            pending = set(not_done)
            if not done:
                timed_out = True
                break

            for fut in sorted(done, key=lambda f: cand_order[f]):
                cand = future_to_cand[fut]
                completed.append(cand.name)
                try:
                    out = fut.result()
                except Exception as exc:  # noqa: BLE001
                    errors[cand.name] = f"{type(exc).__name__}: {exc}"
                    continue

                if winner_cand is not None:
                    continue

                if cand.node is not None:
                    try:
                        out = post_assert(cand.node, out)
                    except Exception as exc:  # noqa: BLE001
                        errors[cand.name] = f"{type(exc).__name__}: {exc}"
                        continue

                if validator is not None:
                    try:
                        is_valid = bool(validator(cand, out))
                    except Exception as exc:  # noqa: BLE001
                        errors[cand.name] = f"{type(exc).__name__}: {exc}"
                        continue
                    if not is_valid:
                        errors[cand.name] = "validation_failed"
                        continue

                winner_cand = cand
                winner_val = out

            if winner_cand is not None:
                break

        cancel_event.set()
        cancelled: list[str] = []
        for fut in ordered_futures:
            if fut in pending:
                cand = future_to_cand[fut]
                if fut.done():
                    completed.append(cand.name)
                    try:
                        fut.result()
                    except Exception as exc:  # noqa: BLE001
                        errors[cand.name] = f"{type(exc).__name__}: {exc}"
                else:
                    fut.cancel()
                    cancelled.append(cand.name)

        if winner_cand is None:
            if timed_out:
                raise ToolFailure(
                    "speculative",
                    "timeout",
                    f"deadline {timeout_s}s expired; errors={errors}",
                )
            raise ToolFailure(
                "speculative",
                "all_failed",
                f"all {len(candidates)} candidates failed; errors={errors}",
            )

        return SpeculativeResult(
            winner=winner_cand.name,
            value=winner_val,
            latency_s=time.monotonic() - started,
            completed=completed,
            cancelled=cancelled,
            errors=errors,
        )
    finally:
        cancel_event.set()
        pool.shutdown(wait=False, cancel_futures=True)


# --------------------------------------------------------------------------- #
# 2. Stateful repair loop & exact backtracking
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class FailureRecord:
    tool: str
    input_key: str
    error_class: str
    detail: str
    step_index: int


class SessionRepairMemory:
    """Transient per-run failure memory using exact exclusion and empirical counts."""

    def __init__(self) -> None:
        self.failed_pairs: set[tuple[str, str]] = set()
        self.ok_counts: dict[str, int] = {}
        self.fail_counts: dict[str, int] = {}
        self.history: list[FailureRecord] = []

    def record_failure(
        self,
        tool: str,
        input_fp: str,
        error_class: str,
        detail: str = "",
        step_index: int = 0,
    ) -> None:
        self.failed_pairs.add((tool, input_fp))
        self.fail_counts[tool] = self.fail_counts.get(tool, 0) + 1
        self.history.append(
            FailureRecord(
                tool=tool,
                input_key=input_fp,
                error_class=error_class,
                detail=detail,
                step_index=step_index,
            )
        )

    def record_success(self, tool: str) -> None:
        self.ok_counts[tool] = self.ok_counts.get(tool, 0) + 1

    def is_blocked(self, tool: str, input_fp: str) -> bool:
        return (tool, input_fp) in self.failed_pairs

    def empirical_reliability(self, tool: str) -> float:
        ok = self.ok_counts.get(tool, 0)
        fail = self.fail_counts.get(tool, 0)
        total = ok + fail
        return 1.0 if total == 0 else ok / total

    def rank_candidates(
        self,
        tools: Sequence[str],
        cost_fn: Callable[[str], float | None] | None = None,
    ) -> list[str]:
        def _cost(tool: str) -> float:
            if cost_fn is not None:
                raw = cost_fn(tool)
                if raw is None or isinstance(raw, bool):
                    return math.inf
                val = float(raw)
                return val if math.isfinite(val) else math.inf
            if cost_model.is_priceable(tool):
                p90 = cost_model.measured_p90(tool)
                if p90 is not None:
                    return cost_model.derive_cost(p90)
            return math.inf

        return sorted(
            tools,
            key=lambda t: (-self.empirical_reliability(t), _cost(t), t),
        )


def _canonical_value_repr(value: Any) -> str:
    if isinstance(value, (str, os.PathLike)):
        try:
            path = Path(value)
            if path.is_file():
                return hashing.fingerprint(path)
        except (OSError, ValueError):
            pass
    if isinstance(value, BaseModel):
        return json.dumps(value.model_dump(), sort_keys=True, default=repr)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, default=repr)
    return repr(value)


def step_input_fingerprint(step: Step, runtime: Runtime) -> str:
    """Deterministically hash a step's bound input values and ports from runtime."""
    digest = hashlib.sha256()
    for index, key in enumerate(step[1]):
        port = runtime.ports.get(key)
        port_str = str(port) if port is not None else "?"
        val_str = _canonical_value_repr(runtime.values.get(key))
        payload = f"{index}|{port_str}|{val_str}".encode("utf-8", "replace")
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()


RepairStatus = Literal["ok", "ok_after_repair", "failed_after_repair", "unsatisfiable"]


@dataclass
class RepairRunResult:
    status: RepairStatus
    steps: list[Step]
    runtime: Runtime
    memory: SessionRepairMemory
    attempts: int


def _is_inconclusive_output(
    step: Step,
    out: Any,
    inconclusive_fn: Callable[[Step, Any], bool] | None,
) -> bool:
    if inconclusive_fn is not None and inconclusive_fn(step, out):
        return True
    if isinstance(out, dict) and out.get("error_class") == "effect_soft":
        return True
    return getattr(out, "error_class", None) == "effect_soft"


def _runtime_state_fp(runtime: Runtime) -> str:
    digest = hashlib.sha256()
    for key in sorted(set(runtime.values) | set(runtime.ports)):
        port = runtime.ports.get(key)
        port_str = str(port) if port is not None else "?"
        val_str = _canonical_value_repr(runtime.values.get(key)) if key in runtime.values else "<missing>"
        payload = f"{key}|{port_str}|{val_str}".encode("utf-8", "replace")
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()


def repair_execute_loop(
    goals: PortSpec | Sequence[PortSpec],
    runtime: Runtime,
    planner_fn: Callable[..., Sequence[Step] | None],
    executor_fn: Callable[[Step, Runtime], Any],
    memory: SessionRepairMemory,
    *,
    max_repairs: int = 5,
    inconclusive_fn: Callable[[Step, Any], bool] | None = None,
) -> RepairRunResult:
    """Execute planned steps with state snapshots, failure recording, and backtracking."""
    if max_repairs < 0:
        raise ValueError("max_repairs must be >= 0")

    goal_seq: tuple[PortSpec, ...] = (
        (goals,) if isinstance(goals, PortSpec) else tuple(goals)
    )
    base_values = runtime.values.copy()
    base_ports = runtime.ports.copy()
    base_state_fp = _runtime_state_fp(runtime)

    banned_by_state: dict[str, set[str]] = {}
    accepts_memory = _accepts_kwarg(planner_fn, "memory")
    attempts = 0
    repairs_used = 0
    had_failure = False
    last_steps: list[Step] = []
    next_planned: Sequence[Step] | None = None

    def _call_planner(banned_set: set[str]) -> Sequence[Step] | None:
        if accepts_memory:
            return planner_fn(goal_seq, runtime, banned_set, memory=memory)
        return planner_fn(goal_seq, runtime, banned_set)

    while True:
        if next_planned is not None:
            planned = next_planned
            next_planned = None
        else:
            cur_state_fp = _runtime_state_fp(runtime)
            state_banned = set(banned_by_state.get(cur_state_fp, ()))
            planned = _call_planner(state_banned)

        if planned is None:
            status: RepairStatus = "failed_after_repair" if had_failure else "unsatisfiable"
            return RepairRunResult(
                status=status,
                steps=[],
                runtime=runtime,
                memory=memory,
                attempts=attempts,
            )

        attempts += 1
        plan_steps = list(planned)
        last_steps = []
        failed_info: tuple[int, str, set[str]] | None = None

        for step_idx, step in enumerate(plan_steps):
            tool, binds, out_key = step
            step_state_fp = _runtime_state_fp(runtime)
            input_fp = step_input_fingerprint(step, runtime)

            if memory.is_blocked(tool, input_fp):
                failed_info = (step_idx, step_state_fp, {tool})
                break

            try:
                out = executor_fn(step, runtime)
            except ToolFailure as exc:
                failed_tool = exc.tool or tool
                memory.record_failure(
                    failed_tool,
                    input_fp,
                    exc.kind,
                    exc.detail,
                    step_index=step_idx,
                )
                failed_info = (step_idx, step_state_fp, {failed_tool, tool})
                break
            except Exception as exc:  # noqa: BLE001
                memory.record_failure(
                    tool,
                    input_fp,
                    "transient",
                    str(exc),
                    step_index=step_idx,
                )
                failed_info = (step_idx, step_state_fp, {tool})
                break

            if _is_inconclusive_output(step, out, inconclusive_fn):
                memory.record_failure(
                    tool,
                    input_fp,
                    "effect_soft",
                    "inconclusive output",
                    step_index=step_idx,
                )
                failed_info = (step_idx, step_state_fp, {tool})
                break

            if out_key not in runtime.values:
                runtime.values[out_key] = out
            if out_key not in runtime.ports:
                node = REG.nodes.get(tool)
                if node is not None:
                    in_ports = tuple(
                        runtime.ports[k] for k in binds if k in runtime.ports
                    )
                    if len(in_ports) == len(binds):
                        runtime.ports[out_key] = resolve_out_port(node, in_ports)
                    else:
                        runtime.ports[out_key] = parse_port(node.out)
                elif out is not None:
                    runtime.ports[out_key] = PortSpec(type(out), TOP_DOMAIN)

            memory.record_success(tool)
            last_steps.append(step)

        if failed_info is None:
            return RepairRunResult(
                status="ok_after_repair" if had_failure else "ok",
                steps=last_steps,
                runtime=runtime,
                memory=memory,
                attempts=attempts,
            )

        had_failure = True
        runtime.values = base_values.copy()
        runtime.ports = base_ports.copy()
        assert _runtime_state_fp(runtime) == base_state_fp

        fail_idx, fail_state_fp, failed_tools = failed_info
        banned_by_state.setdefault(fail_state_fp, set()).update(failed_tools)

        if repairs_used >= max_repairs:
            return RepairRunResult(
                status="failed_after_repair",
                steps=last_steps,
                runtime=runtime,
                memory=memory,
                attempts=attempts,
            )
        repairs_used += 1

        if fail_idx == 0:
            banned_by_state.setdefault(base_state_fp, set()).update(failed_tools)
        else:
            binds_k = plan_steps[fail_idx][1]
            producer_tools = [
                plan_steps[u][0]
                for u in range(fail_idx - 1, -1, -1)
                if plan_steps[u][2] in binds_k
            ]
            if not producer_tools:
                producer_tools = [plan_steps[fail_idx - 1][0]]

            failing_prefix = plan_steps[:fail_idx + 1]
            base_bans = set(banned_by_state.get(base_state_fp, ()))
            for producer_tool in producer_tools:
                probed = _call_planner(base_bans | {producer_tool})
                if probed is not None and list(probed[:fail_idx + 1]) != failing_prefix:
                    banned_by_state.setdefault(base_state_fp, set()).add(producer_tool)
                    next_planned = probed
                    break
            else:
                banned_by_state.setdefault(base_state_fp, set()).update(failed_tools)


# --------------------------------------------------------------------------- #
# 3. Auto-adapter / type coercion
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class AdapterEdge:
    name: str
    spec: AdapterSpec
    lifted: bool
    src: PortSpec
    dst: PortSpec
    cost: float


def _port_state_key(port: PortSpec) -> tuple[Any, str]:
    try:
        hash(port.py)
        return (port.py, port.dom)
    except TypeError:
        return (str(port), port.dom)


def _step_adapter(
    spec: AdapterSpec,
    port: PortSpec,
    lattice: DomainLattice,
    cost: float,
) -> list[AdapterEdge]:
    edges: list[AdapterEdge] = []
    direct = spec.apply(port, lattice)
    if direct is not None:
        edges.append(
            AdapterEdge(
                name=spec.name,
                spec=spec,
                lifted=False,
                src=port,
                dst=direct,
                cost=cost,
            )
        )

    src_leaf, src_is_list, _ = normalize(port.py)
    in_leaf, in_is_list, _ = normalize(spec.py_in)
    _, out_is_list, _ = normalize(spec.py_out)
    if src_is_list and not in_is_list and not out_is_list:
        elem_out = spec.apply(PortSpec(src_leaf, port.dom), lattice)
        if elem_out is not None and is_subtype(src_leaf, in_leaf):
            lifted_dst = PortSpec(list[elem_out.py], elem_out.dom)  # type: ignore[valid-type]
            edges.append(
                AdapterEdge(
                    name=spec.name,
                    spec=spec,
                    lifted=True,
                    src=port,
                    dst=lifted_dst,
                    cost=cost,
                )
            )
    return edges


def resolve_adapter_chain(
    src: PortSpec,
    dst: PortSpec,
    registry: Registry,
    lattice: DomainLattice,
    *,
    adapter_stats: AdapterStats | None = None,
    max_edges: int = 4,
) -> tuple[AdapterEdge, ...] | None:
    """Shortest-path Dijkstra over registered adapters + DomainLattice + container lifting."""
    if product_is_subtype(src, dst, lattice):
        return ()
    if max_edges <= 0:
        return None

    counter = 0
    heap: list[tuple[float, int, int, PortSpec, tuple[AdapterEdge, ...]]] = [
        (0.0, 0, counter, src, ())
    ]
    # Pareto-minimal (cost, hops) frontier per port state so a cheaper long chain
    # cannot hide a slightly pricier short chain that fits inside max_edges.
    visited_frontier: dict[tuple[Any, str], list[tuple[float, int]]] = {}

    while heap:
        cost, hops, _, cur_port, chain = heapq.heappop(heap)
        if hops > 0 and product_is_subtype(cur_port, dst, lattice):
            return chain

        state_key = _port_state_key(cur_port)
        seen_points = visited_frontier.setdefault(state_key, [])
        if any(prev_cost <= cost + 1e-12 and prev_hops <= hops for prev_cost, prev_hops in seen_points):
            continue
        seen_points.append((cost, hops))

        if hops >= max_edges:
            continue

        for name in sorted(registry.adapters):
            spec = registry.adapters[name]
            edge_cost = adapter_stats.cost_multiplier(name) if adapter_stats is not None else 1.0
            if not math.isfinite(edge_cost) or edge_cost <= 0.0:
                continue
            for edge in _step_adapter(spec, cur_port, lattice, edge_cost):
                next_cost = cost + edge.cost
                next_hops = hops + 1
                next_key = _port_state_key(edge.dst)
                next_seen = visited_frontier.get(next_key, [])
                if any(
                    prev_cost <= next_cost + 1e-12 and prev_hops <= next_hops
                    for prev_cost, prev_hops in next_seen
                ):
                    continue
                counter += 1
                heapq.heappush(
                    heap,
                    (next_cost, next_hops, counter, edge.dst, chain + (edge,)),
                )

    return None


def _payload_keys(obj: Any) -> frozenset[str]:
    if isinstance(obj, dict):
        return frozenset(str(k) for k in obj)
    if isinstance(obj, BaseModel):
        return frozenset(str(k) for k in type(obj).model_fields)
    fields = getattr(obj, "model_fields", None)
    if isinstance(fields, dict):
        return frozenset(str(k) for k in fields)
    return frozenset()


def apply_adapter_chain(
    value: Any,
    src: PortSpec,
    chain: Sequence[AdapterEdge],
    registry: Registry,
    lattice: DomainLattice,
    *,
    adapter_stats: AdapterStats | None = None,
) -> tuple[Any, PortSpec]:
    """Execute each adapter edge (scalar or lifted), assert schema, and feed AdapterStats."""
    cur_val = value
    cur_port = src

    for idx, edge in enumerate(chain):
        node = registry.nodes.get(edge.name)
        if node is None or node.fn is None:
            raise ToolFailure(edge.name, "precondition", f"adapter {edge.name!r} is missing callable")

        started = time.perf_counter()
        error_class = "none"
        in_keys: frozenset[str] = frozenset()
        out_keys: frozenset[str] = frozenset()
        items_in = 1

        try:
            if edge.lifted:
                if not isinstance(cur_val, (list, tuple, set, frozenset)):
                    raise ContractViolation(
                        f"{edge.name}: expected container for lifted adapter, got {type(cur_val).__name__}"
                    )
                items = list(cur_val)
                items_in = len(items)
                in_key_acc: set[str] = set()
                out_key_acc: set[str] = set()
                converted: list[Any] = []
                for item in items:
                    in_key_acc.update(_payload_keys(item))
                    res = post_assert(node, node.fn(item))
                    out_key_acc.update(_payload_keys(res))
                    converted.append(res)
                in_keys = frozenset(in_key_acc)
                out_keys = frozenset(out_key_acc)
                cur_val = converted
            else:
                in_keys = _payload_keys(cur_val)
                cur_val = post_assert(node, node.fn(cur_val))
                out_keys = _payload_keys(cur_val)
        except ContractViolation:
            error_class = "contract"
            if adapter_stats is not None:
                adapter_stats.observe(
                    ExecutionEvidence(
                        run_id=f"adapter:{idx}",
                        node=edge.name,
                        context_key=f"{cur_port}->{edge.dst}",
                        error_class="contract",
                        in_keys=in_keys,
                        out_keys=out_keys,
                        actual_latency=time.perf_counter() - started,
                        items_in=items_in,
                    )
                )
            raise
        except Exception:
            error_class = "transient"
            if adapter_stats is not None:
                adapter_stats.observe(
                    ExecutionEvidence(
                        run_id=f"adapter:{idx}",
                        node=edge.name,
                        context_key=f"{cur_port}->{edge.dst}",
                        error_class="transient",
                        in_keys=in_keys,
                        out_keys=out_keys,
                        actual_latency=time.perf_counter() - started,
                        items_in=items_in,
                    )
                )
            raise

        elapsed = time.perf_counter() - started
        if adapter_stats is not None:
            adapter_stats.observe(
                ExecutionEvidence(
                    run_id=f"adapter:{idx}",
                    node=edge.name,
                    context_key=f"{cur_port}->{edge.dst}",
                    error_class=error_class,  # type: ignore[arg-type]
                    in_keys=in_keys,
                    out_keys=out_keys,
                    actual_latency=elapsed,
                    items_in=items_in,
                )
            )

        if edge.lifted:
            src_leaf, _, _ = normalize(cur_port.py)
            elem_out = edge.spec.apply(PortSpec(src_leaf, cur_port.dom), lattice)
            cur_port = PortSpec(
                list[elem_out.py],  # type: ignore[valid-type]
                elem_out.dom,
            ) if elem_out is not None else edge.dst
        else:
            applied = edge.spec.apply(cur_port, lattice)
            cur_port = applied if applied is not None else edge.dst

    return cur_val, cur_port


def _port_annotation(py_type: Any, dom: str) -> Any:
    if dom == TOP_DOMAIN:
        return py_type
    return Annotated[py_type, Domain(dom)]


def _ensure_lifted_adapter_node(edge: AdapterEdge, registry: Registry) -> str:
    """Idempotently register an element-wise lifted adapter Node in registry.nodes."""
    src_leaf, _, _ = normalize(edge.src.py)
    dst_leaf, _, _ = normalize(edge.dst.py)
    lifted_name = (
        f"lift::{edge.name}::{type_name(src_leaf)}@{edge.src.dom}"
        f"->{type_name(dst_leaf)}@{edge.dst.dom}"
    )
    if lifted_name in registry.nodes:
        return lifted_name

    base_node = registry.nodes.get(edge.name)
    if base_node is None or base_node.fn is None:
        raise ValueError(f"cannot lift adapter {edge.name!r}: missing registered callable")

    in_ann = _port_annotation(list[src_leaf], edge.src.dom)  # type: ignore[valid-type]
    out_ann = _port_annotation(list[dst_leaf], edge.dst.dom)  # type: ignore[valid-type]

    def _lifted_fn(items: Sequence[Any]) -> list[Any]:
        if not isinstance(items, (list, tuple, set, frozenset)):
            raise ContractViolation(
                f"{lifted_name}: expected container input, got {type(items).__name__}"
            )
        return [post_assert(base_node, base_node.fn(item)) for item in items]  # type: ignore[misc]

    _lifted_fn.__module__ = getattr(base_node.fn, "__module__", _lifted_fn.__module__)
    if getattr(base_node.fn, "__name__", "") == "<lambda>":
        _lifted_fn.__name__ = "<lambda>"

    registry.nodes[lifted_name] = Node(
        name=lifted_name,
        kind="adapter",
        ins=(in_ann,),
        out=out_ann,
        cardinality_min=base_node.cardinality_min,
        fn=_lifted_fn,
        schema=_try_schema(out_ann),
        execution_tier=base_node.execution_tier,
    )
    return lifted_name


def auto_coerce_plan(
    steps: Sequence[Step],
    initial_ports: dict[str, PortSpec],
    registry: Registry,
    lattice: DomainLattice,
    *,
    adapter_stats: AdapterStats | None = None,
) -> list[Step]:
    """Insert adapter chains automatically for any multi-input binding port mismatch."""
    ports = dict(initial_ports)
    coerced_steps: list[Step] = []
    coerce_seq = 0

    for step_idx, (tool_name, binds, out_key) in enumerate(steps):
        node = registry.nodes.get(tool_name)
        if node is None:
            raise ValueError(f"unknown node {tool_name!r} at step {step_idx}")
        if len(binds) != len(node.ins):
            raise ValueError(
                f"arity mismatch for {tool_name!r} at step {step_idx}: "
                f"expected {len(node.ins)}, got {len(binds)}"
            )

        new_binds: list[str] = []
        bound_ports: list[PortSpec] = []

        for slot_idx, (bind_key, want_ann) in enumerate(zip(binds, node.ins, strict=False)):
            if bind_key not in ports:
                raise ValueError(
                    f"missing port for key {bind_key!r} at step {step_idx} ({tool_name})"
                )
            src_port = ports[bind_key]
            dst_port = parse_port(want_ann)

            if product_is_subtype(src_port, dst_port, lattice):
                new_binds.append(bind_key)
                bound_ports.append(src_port)
                continue

            chain = resolve_adapter_chain(
                src_port,
                dst_port,
                registry,
                lattice,
                adapter_stats=adapter_stats,
            )
            if chain is None:
                raise ValueError(
                    f"no adapter path from {src_port} to {dst_port} "
                    f"for {tool_name} input {slot_idx} ({bind_key})"
                )

            cur_key = bind_key
            for edge in chain:
                coerced_key = f"{bind_key}__coerce_{coerce_seq}"
                coerce_seq += 1
                step_op = _ensure_lifted_adapter_node(edge, registry) if edge.lifted else edge.name
                coerced_steps.append((step_op, (cur_key,), coerced_key))
                ports[coerced_key] = edge.dst
                cur_key = coerced_key

            new_binds.append(cur_key)
            bound_ports.append(ports[cur_key])

        ports[out_key] = resolve_out_port(node, tuple(bound_ports))
        coerced_steps.append((tool_name, tuple(new_binds), out_key))

    return coerced_steps
