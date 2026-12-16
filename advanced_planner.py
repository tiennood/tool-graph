"""advanced_planner.py -- Pure-stdlib state-space (A* / IDA*), MCTS, and HTN/PDDL planners.

All planners are parameterized explicitly by `(registry, lattice, cost_fn, policy)`
and NEVER couple to global `planner_runtime.LAT`, `planner_runtime.bindings`,
`planner_runtime.output_port`, or `planner_runtime.rpg_heuristic`.

Zero hand-tuned weights, magic multipliers, EMA, or learning rates:
  - Costs derive strictly from `cost_model.derive_cost(cost_model.measured_p90(tool))`
    when `cost_fn is None`, refusing any unmeasured / unpriceable tool (`p90=None`).
  - Admissible heuristic `relaxed_h_max` uses the same `cost_fn` as `g` (`f = g + h`).
  - MCTS uses exact UCB1 `sqrt(2 * ln(N) / n)` or exact conjugate `Beta(1+ok, 1+fail)`
    Thompson sampling with empirical success frequencies.
  - HTN/PDDL planning enforces deterministic precondition/effect closure over
    `DomainLattice` and strictly validates any `param_filler` outputs.
"""

from __future__ import annotations

import inspect
import math
import random
from collections import Counter, defaultdict
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from heapq import heappop, heappush
from itertools import product
from pathlib import Path
from typing import Any, get_args, get_origin

import cost_model
from planner_runtime import Step, Sym
from typed_graph import (
    TOP_DOMAIN,
    DomainLattice,
    EffectPrior,
    Node,
    PortSpec,
    Registry,
    normalize,
    parse_port,
    product_is_subtype,
    resolve_out_port,
)

PolicyFn = Callable[[str, Sym], bool]
CostFn = Callable[[str], float | None]
OutcomeFn = Callable[..., float]
ParamFillerFn = Callable[["PDDLOperator", frozenset[str]], dict[str, Any]]

_EPS = 1e-12


# --------------------------------------------------------------------------- #
# Self-contained grounding, OutDomain resolution, and cost / goal helpers
# --------------------------------------------------------------------------- #


def _default_policy(policy: PolicyFn | None) -> PolicyFn:
    if policy is not None:
        return policy
    return lambda _tool, _sym: True


def _resolve_cost_fn(cost_fn: CostFn | None) -> Callable[[str], float | None]:
    """Return a price resolver; refuses unmeasured/unpriceable tools with None."""
    if cost_fn is not None:

        def _custom(tool: str) -> float | None:
            val = cost_fn(tool)
            if val is None or isinstance(val, bool):
                return None
            try:
                num = float(val)
            except (TypeError, ValueError):
                return None
            return num if math.isfinite(num) and num >= 0.0 else None

        return _custom

    def _measured(tool: str) -> float | None:
        if not cost_model.is_priceable(tool):
            return None
        p90 = cost_model.measured_p90(tool)
        if p90 is None:
            return None
        try:
            return cost_model.derive_cost(p90)
        except ValueError:
            return None

    return _measured


def _normalize_goals(goals: PortSpec | Sequence[PortSpec]) -> tuple[PortSpec, ...]:
    if isinstance(goals, PortSpec):
        return (goals,)
    return tuple(goals)


def _normalize_seeds(seeds: Mapping[str, Sym] | Sequence[Sym]) -> dict[str, Sym]:
    if isinstance(seeds, Mapping):
        return dict(seeds)
    return {sym.key: sym for sym in seeds}


def _known_domain(dom: str, lattice: DomainLattice) -> bool:
    """Read-only check whether `dom` or any `:` ancestor exists in `lattice`."""
    if dom == TOP_DOMAIN:
        return True
    known_targets = set(lattice.parent.values())
    cur: str | None = dom
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        if (
            cur in lattice.parent
            or cur in known_targets
            or cur in lattice.exts
            or cur in lattice.magic
        ):
            return True
        if ":" not in cur:
            return False
        cur = cur.rsplit(":", 1)[0]
    return False


def resolve_node_output(
    node: Node,
    in_ports: tuple[PortSpec, ...],
    lattice: DomainLattice,
) -> PortSpec:
    """Resolve `OutDomain` against `in_ports` and validate against `lattice`."""
    port = resolve_out_port(node, in_ports)
    if port.dom == TOP_DOMAIN:
        return port
    rule = node.out_dom_rule
    if rule is not None and rule.allowed is not None and port.dom not in rule.allowed:
        return PortSpec(port.py, TOP_DOMAIN)
    if rule is not None and lattice.parent and not _known_domain(port.dom, lattice):
        return PortSpec(port.py, TOP_DOMAIN)
    return port


def ground_bindings(
    node: Node,
    avail: Mapping[str, Sym],
    allowed: PolicyFn | None,
    lattice: DomainLattice,
    *,
    max_bindings: int | None = None,
) -> Iterator[tuple[str, ...]]:
    """Enumerate all-different valid input key bindings for `node` over `lattice`."""
    policy = _default_policy(allowed)
    ins = tuple(parse_port(t) for t in node.ins)
    candidates: list[list[str]] = []
    for want in ins:
        keys = [
            key
            for key in sorted(avail)
            if policy(node.name, avail[key])
            and product_is_subtype(avail[key].port, want, lattice)
        ]
        if not keys:
            return
        candidates.append(keys)

    emitted = 0
    seen_sets: set[frozenset[str]] = set()
    for combo in product(*candidates):
        if len(set(combo)) != len(combo):
            continue
        if node.commutative:
            sig = frozenset(combo)
            if sig in seen_sets:
                continue
            seen_sets.add(sig)
        yield combo
        emitted += 1
        if max_bindings is not None and emitted >= max_bindings:
            return


def _goals_satisfied(
    avail: Mapping[str, Sym],
    goals: tuple[PortSpec, ...],
    lattice: DomainLattice,
) -> bool:
    return all(
        any(product_is_subtype(sym.port, goal, lattice) for sym in avail.values())
        for goal in goals
    )


def _state_signature(
    avail: Mapping[str, Sym],
    tool_names: tuple[str, ...],
    policy: PolicyFn,
) -> frozenset[tuple[Any, int]]:
    """Multiset of `(port_str, policy_gate_tuple)` preserving multiplicity & policy state."""
    return frozenset(
        Counter(
            (str(sym.port), tuple(policy(tool, sym) for tool in tool_names))
            for sym in avail.values()
        ).items()
    )


# --------------------------------------------------------------------------- #
# 1. State-Space Planning (SearchStats, relaxed_h_max, astar_plan, idastar_plan)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class SearchStats:
    pushes: int
    pops: int
    max_frontier: int
    iterations: int
    admissible_h_start: float


def relaxed_h_max(
    avail: Mapping[str, Sym],
    goals: PortSpec | Sequence[PortSpec],
    registry: Registry,
    lattice: DomainLattice,
    cost_fn: CostFn | None = None,
    allowed: PolicyFn | None = None,
    blocked: frozenset[str] = frozenset(),
) -> float:
    """Admissible delete-free relaxed planning graph heuristic (`h_max <= g*`).

    Uses the exact same `cost_fn` as `g` (refusing unpriceable tools when
    `cost_fn is None`). For multi-input tools, cost propagates via
    `cost(tool) + max_i cost(input_i)` so shared sub-plans are never
    double-counted, guaranteeing admissibility across DAGs and multi-goal tasks.
    """
    goals_t = _normalize_goals(goals)
    if not goals_t:
        return 0.0

    seeds = list(avail.values())
    if _goals_satisfied(avail, goals_t, lattice):
        return 0.0

    policy = _default_policy(allowed)
    price = _resolve_cost_fn(cost_fn)

    tool_items: list[tuple[str, Node, float, tuple[PortSpec, ...]]] = []
    for name in sorted(registry.nodes):
        if name in blocked:
            continue
        node = registry.nodes[name]
        if node.kind not in ("tool", "adapter"):
            continue
        tool_cost = price(name)
        if tool_cost is None:
            continue
        ins = tuple(parse_port(t) for t in node.ins)
        tool_items.append((name, node, tool_cost, ins))

    tool_names = tuple(name for name, _, _, _ in tool_items)

    def _policy_mask(sym: Sym) -> tuple[bool, ...]:
        return tuple(policy(tname, sym) for tname in tool_names)

    sub_cache: dict[tuple[PortSpec, PortSpec], bool] = {}

    def _is_sub(src: PortSpec, dst: PortSpec) -> bool:
        key = (src, dst)
        res = sub_cache.get(key)
        if res is None:
            res = product_is_subtype(src, dst, lattice)
            sub_cache[key] = res
        return res

    # Keyed by `(port_str, policy_mask)` so two producers yielding the same port
    # with different concrete Sym keys (e.g. seed vs derived) never mask each other
    # under a key-sensitive policy.
    derived: dict[tuple[str, tuple[bool, ...]], tuple[PortSpec, Sym, float]] = {}
    max_sweeps = max(64, len(tool_items) * 4 + 4)

    for sweep in range(max_sweeps):
        updates: dict[tuple[str, tuple[bool, ...]], tuple[PortSpec, Sym, float]] = {}
        for name, node, tool_cost, ins in tool_items:
            if not ins:
                out_port = resolve_node_output(node, (), lattice)
                out_sym = Sym(f"{name}#{sweep}:0", out_port)
                dkey = (str(out_port), _policy_mask(out_sym))
                prev = updates.get(dkey) or derived.get(dkey)
                if prev is None or tool_cost < prev[2] - _EPS:
                    updates[dkey] = (out_port, out_sym, tool_cost)
                continue

            if node.out_dom_rule is None:
                # Output port is independent of which input port satisfies each slot;
                # only the minimum cost per input slot matters.
                min_input_costs: list[float] = []
                possible = True
                for want in ins:
                    best_slot = float("inf")
                    for sym in seeds:
                        if _is_sub(sym.port, want) and policy(name, sym):
                            best_slot = 0.0
                            break
                    if best_slot > 0.0:
                        for port, dsym, dcost in derived.values():
                            if (
                                dcost < best_slot
                                and _is_sub(port, want)
                                and policy(name, dsym)
                            ):
                                best_slot = dcost
                    if best_slot == float("inf"):
                        possible = False
                        break
                    min_input_costs.append(best_slot)
                if not possible:
                    continue
                total = tool_cost + max(min_input_costs)
                out_port = resolve_node_output(node, (), lattice)
                out_sym = Sym(f"{name}#{sweep}:0", out_port)
                dkey = (str(out_port), _policy_mask(out_sym))
                prev = updates.get(dkey) or derived.get(dkey)
                if prev is None or total < prev[2] - _EPS:
                    updates[dkey] = (out_port, out_sym, total)
            else:
                # Dependent OutDomain only reads `port.dom`; deduplicate per `(slot, dom)`.
                per_input: list[list[tuple[float, PortSpec]]] = []
                possible = True
                for want in ins:
                    by_dom: dict[str, tuple[float, PortSpec]] = {}
                    for sym in seeds:
                        if _is_sub(sym.port, want) and policy(name, sym):
                            by_dom[sym.port.dom] = (0.0, sym.port)
                    for port, dsym, dcost in derived.values():
                        if _is_sub(port, want) and policy(name, dsym):
                            cur = by_dom.get(port.dom)
                            if cur is None or dcost < cur[0] - _EPS:
                                by_dom[port.dom] = (dcost, port)
                    if not by_dom:
                        possible = False
                        break
                    per_input.append(sorted(by_dom.values(), key=lambda x: (x[0], x[1].dom)))
                if not possible:
                    continue
                for combo in product(*per_input):
                    total = tool_cost + max(c for c, _ in combo)
                    out_port = resolve_node_output(node, tuple(p for _, p in combo), lattice)
                    out_sym = Sym(f"{name}#{sweep}:0", out_port)
                    dkey = (str(out_port), _policy_mask(out_sym))
                    prev = updates.get(dkey) or derived.get(dkey)
                    if prev is None or total < prev[2] - _EPS:
                        updates[dkey] = (out_port, out_sym, total)

        if not updates:
            break
        derived.update(updates)

    goal_costs: list[float] = []
    for goal in goals_t:
        if any(product_is_subtype(sym.port, goal, lattice) for sym in seeds):
            goal_costs.append(0.0)
            continue
        best = min(
            (cost for port, _sym, cost in derived.values() if product_is_subtype(port, goal, lattice)),
            default=float("inf"),
        )
        goal_costs.append(best)

    if any(c == float("inf") for c in goal_costs):
        return float("inf")
    return max(goal_costs)


def astar_plan(
    goals: PortSpec | Sequence[PortSpec],
    seeds: Mapping[str, Sym] | Sequence[Sym],
    policy: PolicyFn | None,
    registry: Registry,
    lattice: DomainLattice,
    *,
    banned: Sequence[str] | frozenset[str] | set[str] = (),
    max_depth: int = 8,
    max_nodes: int = 20000,
    cost_fn: CostFn | None = None,
) -> tuple[list[Step], float, SearchStats] | None:
    """Cost-optimal A* search (`f = g + relaxed_h_max`, weight = 1.0)."""
    goals_t = _normalize_goals(goals)
    seeds_d = _normalize_seeds(seeds)
    blocked = frozenset(banned)
    base_policy = _default_policy(policy)
    price = _resolve_cost_fn(cost_fn)

    def gated(tool: str, sym: Sym) -> bool:
        return tool not in blocked and base_policy(tool, sym)

    h_start = relaxed_h_max(seeds_d, goals_t, registry, lattice, cost_fn, gated, blocked)
    if h_start == float("inf"):
        return None

    if _goals_satisfied(seeds_d, goals_t, lattice):
        return [], 0.0, SearchStats(pushes=1, pops=1, max_frontier=1, iterations=1, admissible_h_start=0.0)

    priced_tools: list[tuple[str, Node, float]] = []
    for name in sorted(registry.nodes):
        if name in blocked:
            continue
        node = registry.nodes[name]
        if node.kind not in ("tool", "adapter"):
            continue
        c = price(name)
        if c is not None:
            priced_tools.append((name, node, c))

    all_tool_names = tuple(name for name, _, _ in priced_tools)
    h_cache: dict[frozenset[tuple[Any, int]], float] = {}

    def heuristic(avail: Mapping[str, Sym], sig: frozenset[tuple[Any, int]]) -> float:
        cached = h_cache.get(sig)
        if cached is not None:
            return cached
        val = relaxed_h_max(avail, goals_t, registry, lattice, cost_fn, gated, blocked)
        h_cache[sig] = val
        return val

    start_sig = _state_signature(seeds_d, all_tool_names, gated)
    h_cache[start_sig] = h_start

    # Heap items: (f, step_count, counter, g, steps, avail_items, sig)
    counter = 0
    queue: list[tuple[float, int, int, float, tuple[Step, ...], tuple[tuple[str, Sym], ...], frozenset[tuple[Any, int]]]] = [
        (h_start, 0, counter, 0.0, (), tuple(sorted(seeds_d.items())), start_sig)
    ]
    pushes = 1
    pops = 0
    iterations = 0
    max_frontier = 1

    # Dominance table: maps state signature -> list of (g, depth) already expanded/queued
    best_seen: dict[frozenset[tuple[Any, int]], list[tuple[float, int]]] = defaultdict(list)
    best_seen[start_sig].append((0.0, 0))

    while queue and pushes < max_nodes:
        f_val, depth, _, g_val, steps, items, sig = heappop(queue)
        pops += 1
        iterations += 1
        avail = dict(items)

        if _goals_satisfied(avail, goals_t, lattice):
            stats = SearchStats(
                pushes=pushes,
                pops=pops,
                max_frontier=max_frontier,
                iterations=iterations,
                admissible_h_start=h_start,
            )
            return list(steps), g_val, stats

        if depth >= max_depth:
            continue

        # Skip if dominated by an already-popped or strictly better state with same signature
        dominated = False
        for prev_g, prev_d in best_seen[sig]:
            if (prev_g < g_val - _EPS and prev_d <= depth) or (
                abs(prev_g - g_val) <= _EPS and prev_d < depth
            ):
                dominated = True
                break
        if dominated:
            continue

        done = {(s[0], s[1]) for s in steps}
        for name, node, tool_cost in priced_tools:
            for slot, binds in enumerate(ground_bindings(node, avail, gated, lattice)):
                if (name, binds) in done:
                    continue
                if pushes >= max_nodes:
                    break
                out_port = resolve_node_output(node, tuple(avail[k].port for k in binds), lattice)
                out_key = f"{name}#{depth}:{slot}"
                nxt = dict(avail)
                nxt[out_key] = Sym(out_key, out_port)
                new_g = g_val + tool_cost
                new_depth = depth + 1
                nxt_sig = _state_signature(nxt, all_tool_names, gated)

                if any(
                    prev_g <= new_g + _EPS and prev_d <= new_depth
                    for prev_g, prev_d in best_seen[nxt_sig]
                ):
                    continue

                if _goals_satisfied(nxt, goals_t, lattice):
                    child_h = 0.0
                elif new_depth >= max_depth:
                    continue
                else:
                    child_h = heuristic(nxt, nxt_sig)
                    if child_h == float("inf"):
                        continue

                best_seen[nxt_sig].append((new_g, new_depth))
                counter += 1
                pushes += 1
                heappush(
                    queue,
                    (
                        new_g + child_h,
                        new_depth,
                        counter,
                        new_g,
                        steps + ((name, binds, out_key),),
                        tuple(sorted(nxt.items())),
                        nxt_sig,
                    ),
                )
                if len(queue) > max_frontier:
                    max_frontier = len(queue)

    return None


def idastar_plan(
    goals: PortSpec | Sequence[PortSpec],
    seeds: Mapping[str, Sym] | Sequence[Sym],
    policy: PolicyFn | None,
    registry: Registry,
    lattice: DomainLattice,
    *,
    banned: Sequence[str] | frozenset[str] | set[str] = (),
    max_depth: int = 8,
    max_expansions: int = 50000,
    cost_fn: CostFn | None = None,
) -> tuple[list[Step], float, SearchStats] | None:
    """Cost-optimal IDA* iterative-deepening threshold search with O(depth) memory."""
    goals_t = _normalize_goals(goals)
    seeds_d = _normalize_seeds(seeds)
    blocked = frozenset(banned)
    base_policy = _default_policy(policy)
    price = _resolve_cost_fn(cost_fn)

    def gated(tool: str, sym: Sym) -> bool:
        return tool not in blocked and base_policy(tool, sym)

    h_start = relaxed_h_max(seeds_d, goals_t, registry, lattice, cost_fn, gated, blocked)
    if h_start == float("inf"):
        return None

    if _goals_satisfied(seeds_d, goals_t, lattice):
        return [], 0.0, SearchStats(pushes=1, pops=1, max_frontier=1, iterations=1, admissible_h_start=0.0)

    priced_tools: list[tuple[str, Node, float]] = []
    for name in sorted(registry.nodes):
        if name in blocked:
            continue
        node = registry.nodes[name]
        if node.kind not in ("tool", "adapter"):
            continue
        c = price(name)
        if c is not None:
            priced_tools.append((name, node, c))

    all_tool_names = tuple(name for name, _, _ in priced_tools)
    h_cache: dict[frozenset[tuple[Any, int]], float] = {}

    def heuristic(avail: Mapping[str, Sym], sig: frozenset[tuple[Any, int]]) -> float:
        cached = h_cache.get(sig)
        if cached is not None:
            return cached
        val = relaxed_h_max(avail, goals_t, registry, lattice, cost_fn, gated, blocked)
        h_cache[sig] = val
        return val

    start_sig = _state_signature(seeds_d, all_tool_names, gated)
    h_cache[start_sig] = h_start

    bound = h_start
    pushes = 1
    pops = 0
    iterations = 0
    max_frontier = 1
    budget_hit = False

    def dfs(
        avail: dict[str, Sym],
        sig: frozenset[tuple[Any, int]],
        steps: list[Step],
        g_val: float,
        depth: int,
        done: set[tuple[str, tuple[str, ...]]],
        path_sigs: set[frozenset[tuple[Any, int]]],
        cur_h: float,
    ) -> tuple[bool, float, list[Step], float]:
        nonlocal pushes, pops, max_frontier, budget_hit
        if depth + 1 > max_frontier:
            max_frontier = depth + 1

        f_val = g_val + cur_h
        if f_val > bound + _EPS:
            return False, f_val, [], 0.0

        if _goals_satisfied(avail, goals_t, lattice):
            return True, g_val, list(steps), g_val

        if depth >= max_depth:
            return False, float("inf"), [], 0.0

        if pops >= max_expansions:
            budget_hit = True
            return False, float("inf"), [], 0.0

        pops += 1

        # Generate and order children by f = new_g + h (pure admissible move ordering)
        children: list[
            tuple[
                float,
                str,
                tuple[str, ...],
                str,
                float,
                dict[str, Sym],
                frozenset[tuple[Any, int]],
                float,
            ]
        ] = []
        last_step = steps[-1] if steps else None

        for name, node, tool_cost in priced_tools:
            for slot, binds in enumerate(ground_bindings(node, avail, gated, lattice)):
                if (name, binds) in done:
                    continue
                # Mazurkiewicz partial-order reduction for independent adjacent steps:
                # if current action doesn't consume previous step's output, enforce
                # canonical tool-name order to eliminate redundant interleavings.
                if last_step is not None and last_step[2] not in binds and name < last_step[0]:
                    continue
                out_port = resolve_node_output(node, tuple(avail[k].port for k in binds), lattice)
                out_key = f"{name}#{depth}:{slot}"
                nxt = dict(avail)
                nxt[out_key] = Sym(out_key, out_port)
                nxt_sig = _state_signature(nxt, all_tool_names, gated)
                if nxt_sig in path_sigs:
                    continue
                if _goals_satisfied(nxt, goals_t, lattice):
                    child_h = 0.0
                elif depth + 1 >= max_depth:
                    continue
                else:
                    child_h = heuristic(nxt, nxt_sig)
                    if child_h == float("inf"):
                        continue
                new_g = g_val + tool_cost
                children.append((new_g + child_h, name, binds, out_key, new_g, nxt, nxt_sig, child_h))

        children.sort(key=lambda item: (item[0], item[1], item[2]))
        pushes += len(children)

        min_exceeded = float("inf")
        for _, name, binds, out_key, new_g, nxt, nxt_sig, child_h in children:
            if pops >= max_expansions:
                budget_hit = True
                break
            step: Step = (name, binds, out_key)
            steps.append(step)
            done.add((name, binds))
            path_sigs.add(nxt_sig)
            found, res_bound, found_steps, found_cost = dfs(
                nxt, nxt_sig, steps, new_g, depth + 1, done, path_sigs, child_h
            )
            path_sigs.remove(nxt_sig)
            done.remove((name, binds))
            steps.pop()

            if found:
                return True, res_bound, found_steps, found_cost
            if res_bound < min_exceeded:
                min_exceeded = res_bound

        return False, min_exceeded, [], 0.0

    while not budget_hit and pops < max_expansions:
        iterations += 1
        found, next_bound, found_steps, found_cost = dfs(
            dict(seeds_d),
            start_sig,
            [],
            0.0,
            0,
            set(),
            {start_sig},
            h_start,
        )
        if found:
            stats = SearchStats(
                pushes=pushes,
                pops=pops,
                max_frontier=max_frontier,
                iterations=iterations,
                admissible_h_start=h_start,
            )
            return found_steps, found_cost, stats
        if next_bound == float("inf"):
            return None
        bound = next_bound

    return None


def hypergraph_plan(
    goals: PortSpec | Sequence[PortSpec],
    seeds: Mapping[str, Sym] | Sequence[Sym],
    policy: PolicyFn | None,
    registry: Registry,
    lattice: DomainLattice,
    *,
    banned: Sequence[str] | frozenset[str] | set[str] = (),
    max_depth: int = 8,
    cost_fn: CostFn | None = None,
) -> tuple[list[Step], float, SearchStats] | None:
    """Generalized And-Or Hypergraph Dijkstra + Backward Steiner DAG Extraction.

    Runs in O((|H| + |V|) log |V|) over port-level vertices, deduplicating shared
    sub-DAGs across multi-goal queries automatically. Strictly refuses p90=None
    via `_resolve_cost_fn` and verifies full step-level soundness before returning.
    """
    goals_t = _normalize_goals(goals)
    seeds_d = _normalize_seeds(seeds)
    blocked = frozenset(banned)
    base_policy = _default_policy(policy)
    price = _resolve_cost_fn(cost_fn)

    def gated(tool: str, sym: Sym) -> bool:
        return tool not in blocked and base_policy(tool, sym)

    if _goals_satisfied(seeds_d, goals_t, lattice):
        return (
            [],
            0.0,
            SearchStats(
                pushes=len(seeds_d),
                pops=0,
                max_frontier=len(seeds_d),
                iterations=0,
                admissible_h_start=0.0,
            ),
        )

    priced_nodes: list[tuple[str, Node, float, tuple[PortSpec, ...]]] = []
    for name in sorted(registry.nodes):
        if name in blocked:
            continue
        node = registry.nodes[name]
        if node.kind not in ("tool", "adapter"):
            continue
        c = price(name)
        if c is None:
            continue
        ins = tuple(parse_port(t) for t in node.ins)
        priced_nodes.append((name, node, c, ins))

    def _resolve_out(node: Node, in_ports: tuple[PortSpec, ...]) -> PortSpec:
        if node.kind == "adapter" and node.name in registry.adapters and in_ports:
            applied = registry.adapters[node.name].apply(in_ports[0], lattice)
            if applied is not None:
                return applied
        return resolve_node_output(node, in_ports, lattice)

    # Vertex ID: (port_str, seed_key) -- seed vertices keep their exact key so
    # seed-specific policies (e.g. UPX packed blocking static_readers on seed:0)
    # stay distinct from derived ports (seed_key == "").
    Vertex = tuple[str, str]
    dist: dict[Vertex, float] = {}
    v_port: dict[Vertex, PortSpec] = {}
    v_sym: dict[Vertex, Sym] = {}
    best_edge: dict[Vertex, tuple[str, tuple[Vertex, ...], PortSpec, float]] = {}
    all_edges: dict[Vertex, list[tuple[str, tuple[Vertex, ...], PortSpec, float]]] = defaultdict(list)

    heap: list[tuple[float, int, Vertex]] = []
    tie = 0
    pushes = 0
    pops = 0
    max_frontier = 0

    for skey in sorted(seeds_d):
        sym = seeds_d[skey]
        vid: Vertex = (str(sym.port), skey)
        dist[vid] = 0.0
        v_port[vid] = sym.port
        v_sym[vid] = sym
        heappush(heap, (0.0, tie, vid))
        tie += 1
        pushes += 1

    # Zero-input nodes can fire immediately
    for name, node, tool_cost, ins in priced_nodes:
        if ins:
            continue
        out_port = _resolve_out(node, ())
        out_vid: Vertex = (str(out_port), "")
        edge_rec = (name, (), out_port, tool_cost)
        all_edges[out_vid].append(edge_rec)
        if tool_cost < dist.get(out_vid, math.inf) - _EPS:
            dist[out_vid] = tool_cost
            v_port[out_vid] = out_port
            v_sym[out_vid] = Sym(f"{name}#hg:0", out_port)
            best_edge[out_vid] = edge_rec
            heappush(heap, (tool_cost, tie, out_vid))
            tie += 1
            pushes += 1

    max_frontier = len(heap)
    settled: set[Vertex] = set()
    slot_matches: dict[tuple[str, int], list[Vertex]] = defaultdict(list)

    while heap:
        if len(heap) > max_frontier:
            max_frontier = len(heap)
        cur_d, _, u = heappop(heap)
        if u in settled:
            continue
        if cur_d > dist.get(u, math.inf) + _EPS:
            continue
        settled.add(u)
        pops += 1

        u_port = v_port[u]
        u_sym = v_sym[u]

        for name, node, tool_cost, ins in priced_nodes:
            if not ins:
                continue
            matched_slots = [
                idx
                for idx, want in enumerate(ins)
                if gated(name, u_sym) and product_is_subtype(u_port, want, lattice)
            ]
            if not matched_slots:
                continue
            for slot_idx in matched_slots:
                slot_matches[(name, slot_idx)].append(u)

            if any(not slot_matches[(name, idx)] for idx in range(len(ins))):
                continue

            for fixed_slot in matched_slots:
                per_slot: list[list[Vertex]] = []
                for idx in range(len(ins)):
                    if idx == fixed_slot:
                        per_slot.append([u])
                    else:
                        cands = slot_matches[(name, idx)]
                        if node.out_dom_rule is None:
                            cands_sorted = sorted(cands, key=lambda v: (dist[v], v[0], v[1]))
                            per_slot.append(cands_sorted[: max(len(ins), 2)])
                        else:
                            by_dom: dict[str, list[Vertex]] = defaultdict(list)
                            for v in cands:
                                by_dom[v_port[v].dom].append(v)
                            picked: list[Vertex] = []
                            for dom_key in sorted(by_dom):
                                ds = sorted(by_dom[dom_key], key=lambda v: (dist[v], v[0], v[1]))
                                picked.extend(ds[: max(len(ins), 2)])
                            per_slot.append(picked)

                for combo in product(*per_slot):
                    if len(set(combo)) != len(combo):
                        continue
                    cand_cost = tool_cost + sum(dist[v] for v in combo)
                    out_port = _resolve_out(node, tuple(v_port[v] for v in combo))
                    out_vid = (str(out_port), "")
                    edge_rec = (name, combo, out_port, tool_cost)
                    # Record every acyclic candidate edge (inputs already settled before out_vid or cheaper)
                    if out_vid not in combo:
                        all_edges[out_vid].append(edge_rec)
                    if out_vid in settled:
                        continue
                    if cand_cost < dist.get(out_vid, math.inf) - _EPS:
                        dist[out_vid] = cand_cost
                        v_port[out_vid] = out_port
                        v_sym[out_vid] = Sym(f"{name}#hg:0", out_port)
                        best_edge[out_vid] = edge_rec
                        heappush(heap, (cand_cost, tie, out_vid))
                        tie += 1
                        pushes += 1

    # Select cheapest settled vertex satisfying each goal
    goal_vids: list[Vertex] = []
    for goal in goals_t:
        satisfying = [
            v for v in settled if product_is_subtype(v_port[v], goal, lattice)
        ]
        if not satisfying:
            return None
        best_v = min(satisfying, key=lambda v: (dist[v], 0 if v[1] else 1, v[0], v[1]))
        goal_vids.append(best_v)

    # Backward Steiner DAG extraction: extract deepest/costliest goals first so
    # subsequent goals reuse already-committed intermediate vertices at 0 marginal cost.
    needed: set[Vertex] = set()
    chosen_edge: dict[Vertex, tuple[str, tuple[Vertex, ...], PortSpec, float]] = {}
    visiting: set[Vertex] = set()

    def _collect(v: Vertex) -> bool:
        if v in needed:
            return True
        if v in visiting:
            return False  # cycle guard
        if v[1]:  # seed vertex
            needed.add(v)
            return True
        candidates = all_edges.get(v)
        if not candidates:
            fallback = best_edge.get(v)
            if fallback is None:
                return False
            candidates = [fallback]

        def _marginal_key(edge: tuple[str, tuple[Vertex, ...], PortSpec, float]) -> tuple[float, int, str, tuple[Vertex, ...]]:
            tname, in_vids, _op, tcost = edge
            marg = tcost + sum(0.0 if p in needed else dist.get(p, math.inf) for p in in_vids)
            unpaid = sum(1 for p in in_vids if p not in needed and not p[1])
            return (marg, unpaid, tname, in_vids)

        visiting.add(v)
        for edge in sorted(candidates, key=_marginal_key):
            if any(p in visiting for p in edge[1]):
                continue
            saved_needed = set(needed)
            saved_edges = dict(chosen_edge)
            ok = True
            for parent_v in edge[1]:
                if not _collect(parent_v):
                    ok = False
                    break
            if ok:
                chosen_edge[v] = edge
                visiting.remove(v)
                needed.add(v)
                return True
            needed.clear()
            needed.update(saved_needed)
            chosen_edge.clear()
            chosen_edge.update(saved_edges)
        visiting.remove(v)
        return False

    for gv in sorted(goal_vids, key=lambda v: (-dist[v], v[0], v[1])):
        if not _collect(gv):
            return None

    derived_needed = [v for v in needed if not v[1]]

    # Deterministic Kahn topological sort over derived_needed
    indeg: dict[Vertex, int] = {}
    children_map: dict[Vertex, list[Vertex]] = defaultdict(list)
    for v in derived_needed:
        deps = [p for p in chosen_edge[v][1] if not p[1]]
        indeg[v] = len(set(deps))
        for p in set(deps):
            children_map[p].append(v)

    ready: list[tuple[float, str, str, Vertex]] = []
    for v in derived_needed:
        if indeg[v] == 0:
            heappush(ready, (dist[v], chosen_edge[v][0], v[0], v))

    topo: list[Vertex] = []
    while ready:
        _, _, _, v = heappop(ready)
        topo.append(v)
        for ch in children_map.get(v, ()):
            indeg[ch] -= 1
            if indeg[ch] == 0:
                heappush(ready, (dist[ch], chosen_edge[ch][0], ch[0], ch))

    if len(topo) != len(derived_needed):
        return None  # cycle in extracted subgraph

    # Check topological DAG depth against max_depth
    v_layer: dict[Vertex, int] = {v: 0 for v in needed if v[1]}
    for v in topo:
        v_layer[v] = 1 + max((v_layer.get(p, 0) for p in chosen_edge[v][1]), default=0)
    if max(v_layer.values(), default=0) > max_depth:
        return None

    # Materialize concrete steps and verify full forward soundness
    vid_to_key: dict[Vertex, str] = {v: v[1] for v in needed if v[1]}
    sim: dict[str, Sym] = dict(seeds_d)
    steps: list[Step] = []
    total_cost = 0.0

    for idx, v in enumerate(topo):
        tname, in_vids, _expected_out, tcost = chosen_edge[v]
        node = registry.nodes[tname]
        binds = tuple(vid_to_key[iv] for iv in in_vids)
        if len(set(binds)) != len(binds):
            return None
        ins = tuple(parse_port(t) for t in node.ins)
        if len(binds) != len(ins):
            return None
        for bk, want in zip(binds, ins, strict=True):
            if bk not in sim:
                return None
            if not (gated(tname, sim[bk]) and product_is_subtype(sim[bk].port, want, lattice)):
                return None
        actual_out = _resolve_out(node, tuple(sim[bk].port for bk in binds))
        out_key = f"{tname}#{idx}:0"
        sim[out_key] = Sym(out_key, actual_out)
        vid_to_key[v] = out_key
        steps.append((tname, binds, out_key))
        total_cost += tcost

    if not _goals_satisfied(sim, goals_t, lattice):
        return None

    h_start = max((dist[gv] for gv in goal_vids), default=0.0)
    return (
        steps,
        total_cost,
        SearchStats(
            pushes=pushes,
            pops=pops,
            max_frontier=max_frontier,
            iterations=pops,
            admissible_h_start=h_start,
        ),
    )


# --------------------------------------------------------------------------- #
# 2. Monte Carlo Tree Search (MCTSConfig, MCTSStats, mcts_plan)
# --------------------------------------------------------------------------- #


@dataclass
class MCTSConfig:
    simulations: int = 200
    max_depth: int = 6
    seed: int | None = 0
    exploration_c: float = math.sqrt(2.0)
    use_thompson: bool = False


@dataclass
class MCTSStats:
    simulations: int
    root_visits: int
    branch_visits: dict[str, int]
    branch_success_rate: dict[str, float]
    best_empirical_prob: float


class _MCTSNode:
    __slots__ = (
        "parent",
        "action",
        "avail",
        "steps",
        "cost",
        "done",
        "is_goal",
        "is_terminal",
        "visits",
        "ok_count",
        "fail_count",
        "untried_actions",
        "children",
        "step_prob_args",
    )

    def __init__(
        self,
        parent: _MCTSNode | None,
        action: Step | None,
        avail: dict[str, Sym],
        steps: tuple[Step, ...],
        cost: float,
        done: frozenset[tuple[str, tuple[str, ...]]],
        is_goal: bool,
        untried_actions: list[tuple[str, tuple[str, ...], PortSpec, float]],
    ) -> None:
        self.parent = parent
        self.action = action
        self.avail = avail
        self.steps = steps
        self.cost = cost
        self.done = done
        self.is_goal = is_goal
        self.is_terminal = is_goal or not untried_actions
        self.visits = 0
        self.ok_count = 0
        self.fail_count = 0
        self.untried_actions = untried_actions
        self.children: list[_MCTSNode] = []


def _call_outcome_fn(
    fn: OutcomeFn,
    tool: str,
    binds: tuple[str, ...],
    state: Mapping[str, Sym],
    arity: int | None,
) -> float:
    if arity == 1:
        raw = fn(tool)
    elif arity == 2:
        raw = fn(tool, binds)
    else:
        raw = fn(tool, binds, state)
    val = float(raw)
    if not math.isfinite(val):
        return 0.0
    return max(0.0, min(1.0, val))


def _outcome_arity(fn: OutcomeFn) -> int | None:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return None
    params = list(sig.parameters.values())
    if any(
        p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
        for p in params
    ):
        return 3
    positional = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    return len(positional)


def mcts_plan(
    goals: PortSpec | Sequence[PortSpec],
    seeds: Mapping[str, Sym] | Sequence[Sym],
    policy: PolicyFn | None,
    registry: Registry,
    lattice: DomainLattice,
    *,
    outcome_fn: OutcomeFn | None = None,
    config: MCTSConfig | None = None,
    banned: Sequence[str] | frozenset[str] | set[str] = (),
    cost_fn: CostFn | None = None,
) -> tuple[list[Step], float, MCTSStats] | None:
    """Monte Carlo Tree Search over uncertain tool outcomes."""
    cfg = config if config is not None else MCTSConfig()
    goals_t = _normalize_goals(goals)
    seeds_d = _normalize_seeds(seeds)
    blocked = frozenset(banned)
    base_policy = _default_policy(policy)
    price = _resolve_cost_fn(cost_fn)
    rng = random.Random(cfg.seed)

    def gated(tool: str, sym: Sym) -> bool:
        return tool not in blocked and base_policy(tool, sym)

    if _goals_satisfied(seeds_d, goals_t, lattice):
        return (
            [],
            0.0,
            MCTSStats(
                simulations=0,
                root_visits=1,
                branch_visits={},
                branch_success_rate={},
                best_empirical_prob=1.0,
            ),
        )

    h_start = relaxed_h_max(seeds_d, goals_t, registry, lattice, cost_fn, gated, blocked)
    if h_start == float("inf"):
        return None

    priced_tools: list[tuple[str, Node, float]] = []
    for name in sorted(registry.nodes):
        if name in blocked:
            continue
        node = registry.nodes[name]
        if node.kind not in ("tool", "adapter"):
            continue
        c = price(name)
        if c is not None:
            priced_tools.append((name, node, c))

    default_prior = EffectPrior()
    if outcome_fn is None:

        def _prior_prob(tool: str, _binds: tuple[str, ...], _state: Mapping[str, Sym]) -> float:
            return default_prior.node_prior(tool)

        prob_fn: OutcomeFn = _prior_prob
        prob_arity: int | None = 3
    else:
        prob_fn = outcome_fn
        prob_arity = _outcome_arity(outcome_fn)

    def valid_actions(
        avail: Mapping[str, Sym],
        done: frozenset[tuple[str, tuple[str, ...]]],
        depth: int,
    ) -> list[tuple[str, tuple[str, ...], PortSpec, float]]:
        if depth >= cfg.max_depth:
            return []
        at_leaf = depth + 1 >= cfg.max_depth
        actions: list[tuple[str, tuple[str, ...], PortSpec, float]] = []
        for name, node, tool_cost in priced_tools:
            for binds in ground_bindings(node, avail, gated, lattice):
                if (name, binds) in done:
                    continue
                out_port = resolve_node_output(node, tuple(avail[k].port for k in binds), lattice)
                if at_leaf:
                    probe_avail = dict(avail)
                    probe_avail[f"{name}#{depth}:probe"] = Sym(f"{name}#{depth}:probe", out_port)
                    if not _goals_satisfied(probe_avail, goals_t, lattice):
                        continue
                actions.append((name, binds, out_port, tool_cost))
        actions.sort(key=lambda item: (item[3], item[0], item[1]))
        return actions

    root_actions = valid_actions(seeds_d, frozenset(), 0)
    if not root_actions:
        return None
    root = _MCTSNode(
        parent=None,
        action=None,
        avail=dict(seeds_d),
        steps=(),
        cost=0.0,
        done=frozenset(),
        is_goal=False,
        untried_actions=root_actions,
    )

    rollout_goal_plans: dict[tuple[Step, ...], tuple[float, int]] = {}
    prefix_fails: dict[tuple[tuple[str, tuple[str, ...]], ...], int] = defaultdict(int)
    all_nodes: list[_MCTSNode] = [root]

    def select_child(parent: _MCTSNode) -> _MCTSNode:
        log_parent = math.log(max(1, parent.visits))

        def score(child: _MCTSNode) -> tuple[float, float, str]:
            if child.visits == 0:
                return (float("inf"), -child.cost, child.action[0] if child.action else "")
            if cfg.use_thompson:
                val = rng.betavariate(1 + child.ok_count, 1 + child.fail_count)
            else:
                mean = child.ok_count / child.visits
                val = mean + cfg.exploration_c * math.sqrt(log_parent / child.visits)
            return (val, -child.cost, child.action[0] if child.action else "")

        return max(parent.children, key=score)

    def expand_node(node: _MCTSNode) -> _MCTSNode:
        tool, binds, out_port, tool_cost = node.untried_actions.pop(0)
        depth = len(node.steps)
        slot = len(node.children)
        out_key = f"{tool}#{depth}:{slot}"
        step: Step = (tool, binds, out_key)
        nxt = dict(node.avail)
        nxt[out_key] = Sym(out_key, out_port)
        nxt_done = node.done | {(tool, binds)}
        nxt_steps = node.steps + (step,)
        is_goal = _goals_satisfied(nxt, goals_t, lattice)
        nxt_actions = [] if is_goal else valid_actions(nxt, nxt_done, len(nxt_steps))
        child = _MCTSNode(
            parent=node,
            action=step,
            avail=nxt,
            steps=nxt_steps,
            cost=node.cost + tool_cost,
            done=nxt_done,
            is_goal=is_goal,
            untried_actions=nxt_actions,
        )
        node.children.append(child)
        node.is_terminal = node.is_goal or (not node.untried_actions and not node.children)
        all_nodes.append(child)
        return child

    for _ in range(cfg.simulations):
        # 1. Selection
        cur = root
        while not cur.is_terminal and not cur.untried_actions and cur.children:
            cur = select_child(cur)

        # 2. Expansion
        if not cur.is_goal and cur.untried_actions:
            cur = expand_node(cur)

        # 3. Simulation: verify every step along selected tree path + rollout up to max_depth
        path_nodes: list[_MCTSNode] = []
        walk: _MCTSNode | None = cur
        while walk is not None:
            path_nodes.append(walk)
            walk = walk.parent
        path_nodes.reverse()

        survived = True
        failed_prefix: tuple[tuple[str, tuple[str, ...]], ...] | None = None
        for idx in range(1, len(path_nodes)):
            prev_state = path_nodes[idx - 1].avail
            step = path_nodes[idx].action
            assert step is not None
            p = _call_outcome_fn(prob_fn, step[0], step[1], prev_state, prob_arity)
            if rng.random() >= p:
                survived = False
                failed_prefix = tuple(
                    (pn.action[0], pn.action[1]) for pn in path_nodes[1 : idx + 1] if pn.action is not None
                )
                break

        success = False
        if survived:
            if cur.is_goal:
                success = True
            else:
                sim_avail = dict(cur.avail)
                sim_done = set(cur.done)
                sim_steps = list(cur.steps)
                sim_cost = cur.cost
                while len(sim_steps) < cfg.max_depth:
                    if _goals_satisfied(sim_avail, goals_t, lattice):
                        success = True
                        break
                    candidates = valid_actions(sim_avail, frozenset(sim_done), len(sim_steps))
                    if not candidates:
                        break
                    tool, binds, out_port, tool_cost = rng.choice(candidates)
                    p = _call_outcome_fn(prob_fn, tool, binds, sim_avail, prob_arity)
                    if rng.random() >= p:
                        failed_prefix = tuple((s[0], s[1]) for s in sim_steps) + ((tool, binds),)
                        break
                    out_key = f"{tool}#{len(sim_steps)}:r"
                    sim_avail[out_key] = Sym(out_key, out_port)
                    sim_done.add((tool, binds))
                    sim_steps.append((tool, binds, out_key))
                    sim_cost += tool_cost
                    if _goals_satisfied(sim_avail, goals_t, lattice):
                        success = True
                        break
                if success:
                    key_steps = tuple(sim_steps)
                    prev_rec = rollout_goal_plans.get(key_steps)
                    if prev_rec is None:
                        rollout_goal_plans[key_steps] = (sim_cost, 1)
                    else:
                        rollout_goal_plans[key_steps] = (prev_rec[0], prev_rec[1] + 1)
        if not success and failed_prefix is not None:
            prefix_fails[failed_prefix] += 1

        # 4. Backpropagation
        for node in path_nodes:
            node.visits += 1
            if success:
                node.ok_count += 1
            else:
                node.fail_count += 1

    branch_visits: dict[str, int] = defaultdict(int)
    branch_ok: dict[str, int] = defaultdict(int)
    for child in root.children:
        assert child.action is not None
        tool_name = child.action[0]
        branch_visits[tool_name] += child.visits
        branch_ok[tool_name] += child.ok_count

    branch_success_rate: dict[str, float] = {
        tool_name: (branch_ok[tool_name] / v if v > 0 else 0.0)
        for tool_name, v in branch_visits.items()
    }

    goal_nodes = [n for n in all_nodes if n.is_goal and n.visits > 0]
    successful_goal_nodes = [n for n in goal_nodes if n.ok_count > 0]
    if successful_goal_nodes:
        best_node = max(
            successful_goal_nodes,
            key=lambda n: (round(n.ok_count / n.visits, 12), -n.cost, n.visits),
        )
        best_prob = best_node.ok_count / best_node.visits
        return (
            list(best_node.steps),
            best_node.cost,
            MCTSStats(
                simulations=cfg.simulations,
                root_visits=root.visits,
                branch_visits=dict(branch_visits),
                branch_success_rate=branch_success_rate,
                best_empirical_prob=best_prob,
            ),
        )

    if rollout_goal_plans:
        scored_rollouts: list[tuple[float, float, int, tuple[Step, ...], float]] = []
        for steps_key, (plan_cost, ok_c) in rollout_goal_plans.items():
            action_seq = tuple((s[0], s[1]) for s in steps_key)
            fail_c = sum(
                prefix_fails.get(action_seq[:k], 0) for k in range(1, len(action_seq) + 1)
            )
            emp_prob = ok_c / max(1, ok_c + fail_c)
            scored_rollouts.append((round(emp_prob, 12), -plan_cost, ok_c, steps_key, emp_prob))
        _, neg_cost, _, best_steps, best_prob = max(scored_rollouts)
        return (
            list(best_steps),
            -neg_cost,
            MCTSStats(
                simulations=cfg.simulations,
                root_visits=root.visits,
                branch_visits=dict(branch_visits),
                branch_success_rate=branch_success_rate,
                best_empirical_prob=best_prob,
            ),
        )

    if goal_nodes:
        best_node = max(goal_nodes, key=lambda n: (-n.cost, n.visits))
        return (
            list(best_node.steps),
            best_node.cost,
            MCTSStats(
                simulations=cfg.simulations,
                root_visits=root.visits,
                branch_visits=dict(branch_visits),
                branch_success_rate=branch_success_rate,
                best_empirical_prob=0.0,
            ),
        )

    return None


# --------------------------------------------------------------------------- #
# 3. Hybrid Rule + Parameter Planning (PDDLOperator, HTNMethod, htn_pddl_plan)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class PDDLOperator:
    name: str
    tool: str
    params: tuple[str, ...] = ()
    preconditions: frozenset[str] = frozenset()
    add_effects: frozenset[str] = frozenset()
    del_effects: frozenset[str] = frozenset()
    in_ports: tuple[PortSpec, ...] = ()
    out_port: PortSpec = field(default_factory=lambda: PortSpec(Any, TOP_DOMAIN))


@dataclass(frozen=True)
class HTNMethod:
    name: str
    task: str
    preconditions: frozenset[str] = frozenset()
    subtasks: tuple[str, ...] = ()


@dataclass(frozen=True)
class HTNPlanResult:
    valid: bool
    steps: list[tuple[PDDLOperator, dict[str, Any]]]
    final_facts: frozenset[str]
    violations: list[str]


def _domain_ancestors(dom: str, lattice: DomainLattice) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    cur: str | None = dom
    while cur and cur not in seen:
        seen.add(cur)
        out.append(cur)
        cur = lattice._parent_of(cur)
    if TOP_DOMAIN not in seen:
        out.append(TOP_DOMAIN)
    return out


def expand_fact_closure(facts: frozenset[str], lattice: DomainLattice) -> frozenset[str]:
    """Expand `domain:<dom>` and `port:(<py>, <dom>)` facts upward through `lattice`."""
    expanded = set(facts)
    for fact in facts:
        if fact.startswith("domain:"):
            dom = fact[len("domain:") :]
            for anc in _domain_ancestors(dom, lattice):
                expanded.add(f"domain:{anc}")
        elif fact.startswith("port:(") and fact.endswith(")"):
            inner = fact[len("port:(") : -1]
            if ", " in inner:
                py_part, dom_part = inner.rsplit(", ", 1)
                for anc in _domain_ancestors(dom_part, lattice):
                    expanded.add(f"port:({py_part}, {anc})")
    return frozenset(expanded)


def operators_from_registry(
    registry: Registry,
    lattice: DomainLattice,
    *,
    require_priceable: bool = True,
    cost_fn: CostFn | None = None,
) -> dict[str, PDDLOperator]:
    """Build deterministic `PDDLOperator` definitions from `registry` tool nodes."""
    price = _resolve_cost_fn(cost_fn) if (require_priceable or cost_fn is not None) else None
    ops: dict[str, PDDLOperator] = {}
    for name in sorted(registry.nodes):
        node = registry.nodes[name]
        if node.kind not in ("tool", "adapter"):
            continue
        if require_priceable and price is not None and price(name) is None:
            continue
        ins = tuple(parse_port(t) for t in node.ins)
        base_out = parse_port(node.out)
        if node.out_dom_rule is None:
            out_port = base_out
        else:
            resolved = resolve_node_output(node, ins, lattice)
            if resolved.dom != TOP_DOMAIN:
                out_port = resolved
            elif node.out_dom_rule.allowed is not None and len(node.out_dom_rule.allowed) == 1:
                out_port = PortSpec(base_out.py, next(iter(node.out_dom_rule.allowed)))
            else:
                out_port = base_out

        if node.fn is not None:
            try:
                params = tuple(inspect.signature(node.fn).parameters.keys())
            except (TypeError, ValueError):
                params = tuple(f"arg{i}" for i in range(len(ins)))
        else:
            params = tuple(f"arg{i}" for i in range(len(ins)))

        pre: set[str] = set()
        for port in ins:
            pre.add(f"port:{port}")
            if port.dom != TOP_DOMAIN:
                pre.add(f"domain:{port.dom}")

        adds: set[str] = {f"port:{out_port}"}
        if out_port.dom != TOP_DOMAIN:
            adds.add(f"domain:{out_port.dom}")

        ops[name] = PDDLOperator(
            name=name,
            tool=name,
            params=params,
            preconditions=frozenset(pre),
            add_effects=frozenset(adds),
            del_effects=frozenset(),
            in_ports=ins,
            out_port=out_port,
        )
    return ops


def validate_pddl_plan(
    steps: Sequence[PDDLOperator],
    initial_facts: frozenset[str],
    goal_facts: frozenset[str],
    *,
    lattice: DomainLattice | None = None,
    require_priceable: bool = True,
    cost_fn: CostFn | None = None,
) -> tuple[bool, list[str]]:
    """Deterministic PDDL precondition/effect verifier with optional `lattice` closure."""
    price = _resolve_cost_fn(cost_fn) if (require_priceable or cost_fn is not None) else None
    facts = frozenset(initial_facts)
    violations: list[str] = []

    for idx, op in enumerate(steps):
        if require_priceable and price is not None and price(op.tool) is None:
            violations.append(
                f"step {idx} ({op.name}): tool {op.tool!r} is unmeasured/unpriceable (p90=None)"
            )
            continue
        effective = expand_fact_closure(facts, lattice) if lattice is not None else facts
        missing = sorted(op.preconditions - effective)
        if missing:
            violations.append(f"step {idx} ({op.name}): missing preconditions {missing}")
        else:
            facts = (facts - op.del_effects) | op.add_effects

    effective_final = expand_fact_closure(facts, lattice) if lattice is not None else facts
    unmet = sorted(goal_facts - effective_final)
    if unmet:
        violations.append(f"unmet goals: {unmet}")

    return len(violations) == 0, violations


def _matches_py_type(value: Any, py_annotation: Any) -> bool:
    """Pure-stdlib runtime type check matching `typed_graph` PortSpec Python types."""
    leaf, is_container, _ = normalize(py_annotation)
    if is_container:
        if not isinstance(value, (list, tuple, set, frozenset)):
            return False
        return all(_matches_py_type(elem, leaf) for elem in value)

    if leaf is Any:
        return True

    # Unwrap NewType chains
    cur = leaf
    while hasattr(cur, "__supertype__"):
        cur = cur.__supertype__

    origin = get_origin(cur)
    if origin is not None:
        args = get_args(cur)
        # Union / Optional (typing.Union or types.UnionType)
        if origin is type(int | str) or str(origin) == "typing.Union":
            return any(_matches_py_type(value, a) for a in args)
        if origin in (list, tuple, set, frozenset, dict):
            return isinstance(value, origin)
        return True

    if cur is type(None):
        return value is None
    if cur is int and isinstance(value, bool):
        return False
    if isinstance(cur, type):
        return isinstance(value, cur)
    return True


def _validate_filled_params(
    op: PDDLOperator,
    filled: Any,
    lattice: DomainLattice | None,
) -> str | None:
    """Strictly validate `param_filler` assignment against `op.params` and `op.in_ports`."""
    if not isinstance(filled, dict):
        return f"param_filler for {op.name} returned {type(filled).__name__}, expected dict"

    if op.params:
        missing = [p for p in op.params if p not in filled]
        if missing:
            return f"operator {op.name} missing required parameter(s): {missing}"
        extra = [k for k in filled if k not in op.params]
        if extra:
            return f"operator {op.name} received unexpected parameter(s): {extra}"
    elif filled:
        return f"operator {op.name} takes no parameters, got {sorted(filled)}"

    lat = lattice if lattice is not None else DomainLattice({}, {}, {})
    for idx, pname in enumerate(op.params):
        val = filled[pname]
        if idx >= len(op.in_ports):
            continue
        want = op.in_ports[idx]
        if isinstance(val, Sym):
            if not product_is_subtype(val.port, want, lat):
                return f"param {pname!r} port {val.port} is not subtype of {want}"
        elif isinstance(val, PortSpec):
            if not product_is_subtype(val, want, lat):
                return f"param {pname!r} port {val} is not subtype of {want}"
        else:
            if not _matches_py_type(val, want.py):
                return (
                    f"param {pname!r} value {val!r} fails Python type contract {want.py}"
                )
            if (
                want.dom != TOP_DOMAIN
                and isinstance(val, (str, Path))
                and (lat.magic.get(want.dom) or lat.exts.get(want.dom))
            ):
                try:
                    p = Path(str(val))
                    if p.is_file() and not lat.guard(want.dom).check(p):
                        return f"param {pname!r} file {str(p)!r} fails domain guard {want.dom!r}"
                except (OSError, ValueError) as exc:
                    return f"param {pname!r} file check failed: {exc}"

    return None


def htn_pddl_plan(
    root_tasks: Sequence[str],
    initial_facts: frozenset[str],
    goal_facts: frozenset[str],
    methods: Sequence[HTNMethod],
    operators: dict[str, PDDLOperator],
    *,
    lattice: DomainLattice | None = None,
    param_filler: ParamFillerFn | None = None,
    require_priceable: bool = True,
    cost_fn: CostFn | None = None,
) -> HTNPlanResult:
    """Deterministic HTN decomposition with PDDL precondition/effect & parameter validation."""
    price = _resolve_cost_fn(cost_fn) if (require_priceable or cost_fn is not None) else None
    methods_by_task: dict[str, list[HTNMethod]] = defaultdict(list)
    for m in methods:
        methods_by_task[m.task].append(m)

    max_htn_depth = max(32, len(methods) * 4 + len(root_tasks) + 8)
    collected_violations: list[str] = []

    def solve(
        tasks: tuple[str, ...],
        facts: frozenset[str],
        acc_steps: list[tuple[PDDLOperator, dict[str, Any]]],
        depth: int,
    ) -> tuple[bool, list[tuple[PDDLOperator, dict[str, Any]]], frozenset[str]]:
        if depth > max_htn_depth:
            collected_violations.append("HTN decomposition exceeded recursion bound")
            return False, [], facts

        if not tasks:
            effective = expand_fact_closure(facts, lattice) if lattice is not None else facts
            unmet = sorted(goal_facts - effective)
            if unmet:
                collected_violations.append(f"unmet goals: {unmet}")
                return False, [], facts
            return True, list(acc_steps), facts

        head, tail = tasks[0], tasks[1:]
        effective = expand_fact_closure(facts, lattice) if lattice is not None else facts

        if head in operators:
            op = operators[head]
            if require_priceable and price is not None and price(op.tool) is None:
                collected_violations.append(
                    f"operator {op.name}: tool {op.tool!r} is unmeasured/unpriceable (p90=None)"
                )
                return False, [], facts
            missing = sorted(op.preconditions - effective)
            if missing:
                collected_violations.append(
                    f"operator {op.name}: missing preconditions {missing}"
                )
                return False, [], facts

            if param_filler is not None:
                try:
                    filled = param_filler(op, effective)
                except (OSError, ValueError, TypeError, RuntimeError) as exc:
                    collected_violations.append(
                        f"param_filler for {op.name} failed ({type(exc).__name__}): {exc}"
                    )
                    return False, [], facts
                err = _validate_filled_params(op, filled, lattice)
                if err is not None:
                    collected_violations.append(err)
                    return False, [], facts
            else:
                filled = {}

            next_facts = (facts - op.del_effects) | op.add_effects
            acc_steps.append((op, filled))
            ok, out_steps, final_f = solve(tail, next_facts, acc_steps, depth + 1)
            if ok:
                return True, out_steps, final_f
            acc_steps.pop()
            return False, [], facts

        candidates = methods_by_task.get(head, [])
        if not candidates:
            collected_violations.append(f"unknown task {head!r}: no operator or HTN method")
            return False, [], facts

        for method in candidates:
            missing_m = sorted(method.preconditions - effective)
            if missing_m:
                collected_violations.append(
                    f"method {method.name} for {head!r}: missing preconditions {missing_m}"
                )
                continue
            ok, out_steps, final_f = solve(
                method.subtasks + tail, facts, acc_steps, depth + 1
            )
            if ok:
                return True, out_steps, final_f

        return False, [], facts

    ok, steps_out, final_facts = solve(tuple(root_tasks), frozenset(initial_facts), [], 0)
    if ok:
        return HTNPlanResult(
            valid=True,
            steps=steps_out,
            final_facts=final_facts,
            violations=[],
        )
    return HTNPlanResult(
        valid=False,
        steps=[],
        final_facts=frozenset(initial_facts),
        violations=collected_violations or ["HTN planning failed"],
    )
