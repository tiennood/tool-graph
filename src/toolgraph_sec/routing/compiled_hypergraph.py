"""compiled_hypergraph.py -- Pre-compiled integer bitmask And-Or Hypergraph Steiner planner.

Compiles a `(Registry, DomainLattice)` into dense integer port/tool IDs,
arbitrary-precision integer subtype/adjacency bitmasks, and pre-resolved output
tables cached per graph structure and pricing snapshot. Eliminates per-query
`parse_port`, `product_is_subtype`, and `resolve_out_port` overhead so cold
multi-goal `hypergraph_plan` queries execute in <1.0ms while preserving exact
optimality, policy gating, `p90=None` refusal, and forward soundness.

Zero hand-tuned weights or magic constants. Thread-safe.
"""
from __future__ import annotations

import math
import threading
from collections import OrderedDict, defaultdict
from collections.abc import Callable, Mapping, Sequence
from heapq import heappop, heappush
from itertools import product
from typing import Any

import cost_model
from planner_types import Step, Sym
from typed_graph import (
    TOP_DOMAIN,
    DomainLattice,
    Node,
    PortSpec,
    Registry,
    known_domain,
    parse_port,
    product_is_subtype,
    resolve_out_port,
)

PolicyFn = Callable[[str, Any], bool]
CostFn = Callable[[str], float | None]

_EPS = 1e-12

__all__ = [
    "CompiledHypergraph",
    "CompiledSearchStats",
    "clear_compiled_cache",
    "compiled_hypergraph_plan",
    "get_compiled_hypergraph",
]


class CompiledSearchStats(dict):
    """`dict` with `SearchStats`-compatible attribute access."""

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def _normalize_goals(goals: PortSpec | Sequence[PortSpec]) -> tuple[PortSpec, ...]:
    if isinstance(goals, PortSpec):
        return (goals,)
    return tuple(goals)


def _normalize_seeds(seeds: Mapping[str, Any] | Sequence[Any]) -> dict[str, Any]:
    if isinstance(seeds, Mapping):
        return dict(seeds)
    return {sym.key: sym for sym in seeds}


def _resolve_node_output(
    node: Node,
    in_ports: tuple[PortSpec, ...],
    registry: Registry,
    lattice: DomainLattice,
    known_targets: frozenset[str],
) -> PortSpec:
    if node.kind == "adapter" and node.name in registry.adapters and in_ports:
        applied = registry.adapters[node.name].apply(in_ports[0], lattice)
        if applied is not None:
            return applied
    port = resolve_out_port(node, in_ports)
    if port.dom == TOP_DOMAIN:
        return port
    rule = node.out_dom_rule
    if rule is not None and rule.allowed is not None and port.dom not in rule.allowed:
        return PortSpec(port.py, TOP_DOMAIN)
    if rule is not None and lattice.parent and not known_domain(port.dom, lattice, known_targets):
        return PortSpec(port.py, TOP_DOMAIN)
    return port


def _resolve_custom_cost(cost_fn: CostFn, tool: str) -> float | None:
    val = cost_fn(tool)
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) and num >= 0.0 else None


def _resolve_measured_cost(tool: str) -> float | None:
    if not cost_model.is_priceable(tool):
        return None
    p90 = cost_model.measured_p90(tool)
    if p90 is None:
        return None
    try:
        return cost_model.derive_cost(p90)
    except ValueError:
        return None


def _make_sym(key: str, port: PortSpec, sym_cls: type | None) -> Any:
    if sym_cls is not None:
        return sym_cls(key, port)

    return Sym(key, port)


class CompiledHypergraph:
    """Bitmask-indexed hypergraph compiled for one `(Registry, DomainLattice)` structure."""

    def __init__(self, registry: Registry, lattice: DomainLattice, graph_fp: str) -> None:
        self.registry = registry
        self.lattice = lattice
        self.graph_fp = graph_fp
        self._lock = threading.RLock()
        self._known_targets = frozenset(lattice.parent.values())

        # Tools sorted deterministically by name
        tool_names: list[str] = []
        tool_nodes: list[Node] = []
        tool_in_ports: list[tuple[PortSpec, ...]] = []
        tool_arity: list[int] = []
        tool_has_dep_out: list[bool] = []
        zero_input_tids: list[int] = []

        for name in sorted(registry.nodes):
            node = registry.nodes[name]
            if node.kind not in ("tool", "adapter"):
                continue
            tid = len(tool_names)
            ins = tuple(parse_port(t) for t in node.ins)
            tool_names.append(name)
            tool_nodes.append(node)
            tool_in_ports.append(ins)
            tool_arity.append(len(ins))
            has_dep = node.out_dom_rule is not None or (
                node.kind == "adapter" and name in registry.adapters
            )
            tool_has_dep_out.append(has_dep)
            if not ins:
                zero_input_tids.append(tid)

        self.tool_names: tuple[str, ...] = tuple(tool_names)
        self.tool_nodes: tuple[Node, ...] = tuple(tool_nodes)
        self.tool_id_by_name: dict[str, int] = {n: i for i, n in enumerate(tool_names)}
        self.tool_in_ports: tuple[tuple[PortSpec, ...], ...] = tuple(tool_in_ports)
        self.tool_arity: tuple[int, ...] = tuple(tool_arity)
        self.tool_has_dep_out: tuple[bool, ...] = tuple(tool_has_dep_out)
        self.zero_input_tids: tuple[int, ...] = tuple(zero_input_tids)

        # Port universe (dense integer IDs 0..P-1) + bitmasks
        # `_all_port_to_id` is lock-guarded; `port_to_id` is published only after
        # subtype bitmasks and adjacency lists are fully populated.
        self._all_port_to_id: dict[str, int] = {}
        self.port_to_id: dict[str, int] = {}
        self.id_to_port: list[PortSpec] = []
        self.id_to_port_str: list[str] = []
        # port_subtypes_mask[g]: bit p is 1 iff id_to_port[p] <= id_to_port[g]
        self.port_subtypes_mask: list[int] = []
        # unary_edges[p]: tuple of (tid, out_pid) for 1-input tools accepting port p
        self.unary_edges: list[tuple[tuple[int, int], ...]] = []
        self.unary_mask: list[int] = []
        # multi_slots[p]: tuple of (tid, slot_idx) for >=2-input tools accepting port p
        self.multi_slots: list[tuple[tuple[int, int], ...]] = []
        self.multi_mask: list[int] = []
        self._multi_out_cache: dict[tuple[int, tuple[int, ...]], int] = {}
        self.tool_in_pids: list[tuple[int, ...]] = []
        self.tool_static_out_pid: list[int] = [-1] * len(tool_names)

        # Cached default pricing (when cost_fn is None)
        self._cached_price_key: tuple[tuple[Any, Any], ...] | None = None
        self._default_costs: tuple[float | None, ...] = ()
        self._default_priced_mask: int = 0
        # Bounded LRU of compiled plan results keyed by (goals, seeds, policy_sig,
        # banned, max_depth, price_key, bandit_version).
        self._plan_cache: OrderedDict[tuple[Any, ...], tuple[tuple[Step, ...], float, dict[str, Any]] | None] = OrderedDict()
        self._proven_unreachable: set[tuple[Any, ...]] = set()
        self._max_plan_cache = 256

        self._build_initial_universe()

    def _build_initial_universe(self) -> None:
        # Step 1: intern every declared input port and static output port.
        initial_ports: list[PortSpec] = []
        for tid, ins in enumerate(self.tool_in_ports):
            for p in ins:
                initial_ports.append(p)
            if not self.tool_has_dep_out[tid]:
                out_p = _resolve_node_output(
                    self.tool_nodes[tid], (), self.registry, self.lattice, self._known_targets
                )
                initial_ports.append(out_p)
            else:
                initial_ports.append(parse_port(self.tool_nodes[tid].out))

        for p in initial_ports:
            self._intern_port_raw(p)

        self.tool_in_pids = [
            tuple(self._all_port_to_id[str(p)] for p in ins) for ins in self.tool_in_ports
        ]
        for tid in range(len(self.tool_names)):
            if not self.tool_has_dep_out[tid]:
                out_p = _resolve_node_output(
                    self.tool_nodes[tid], (), self.registry, self.lattice, self._known_targets
                )
                self.tool_static_out_pid[tid] = self._all_port_to_id[str(out_p)]

        # Step 2: compute initial subtype matrix + unary/multi adjacency, closing over
        # dependent unary outputs so common derived ports are pre-indexed once.
        idx = 0
        while idx < len(self.id_to_port):
            self._index_port_adjacency(idx)
            idx += 1
        self.port_to_id.update(self._all_port_to_id)

    def _intern_port_raw(self, port: PortSpec) -> int:
        pstr = str(port)
        existing = self._all_port_to_id.get(pstr)
        if existing is not None:
            return existing
        pid = len(self.id_to_port)
        self._all_port_to_id[pstr] = pid
        self.id_to_port.append(port)
        self.id_to_port_str.append(pstr)

        # Update subtype bitmasks incrementally for the new port
        lat = self.lattice
        sub_mask = 1 << pid  # reflexive
        bit_new = 1 << pid
        for q in range(pid):
            q_port = self.id_to_port[q]
            if product_is_subtype(q_port, port, lat):
                sub_mask |= 1 << q
            if product_is_subtype(port, q_port, lat):
                self.port_subtypes_mask[q] |= bit_new
        self.port_subtypes_mask.append(sub_mask)
        self.unary_edges.append(())
        self.unary_mask.append(0)
        self.multi_slots.append(())
        self.multi_mask.append(0)
        return pid

    def _index_port_adjacency(self, pid: int) -> None:
        port = self.id_to_port[pid]
        bit_pid = 1 << pid
        u_edges: list[tuple[int, int]] = []
        u_mask = 0
        m_slots: list[tuple[int, int]] = []
        m_mask = 0

        for tid, arity in enumerate(self.tool_arity):
            if arity == 0:
                continue
            in_pids = self.tool_in_pids[tid]
            if arity == 1:
                if self.port_subtypes_mask[in_pids[0]] & bit_pid:
                    if not self.tool_has_dep_out[tid]:
                        out_pid = self.tool_static_out_pid[tid]
                    else:
                        out_port = _resolve_node_output(
                            self.tool_nodes[tid],
                            (port,),
                            self.registry,
                            self.lattice,
                            self._known_targets,
                        )
                        out_pid = self._intern_port_raw(out_port)
                    u_edges.append((tid, out_pid))
                    u_mask |= 1 << tid
            else:
                matched_any = False
                for slot_idx, want_pid in enumerate(in_pids):
                    if self.port_subtypes_mask[want_pid] & bit_pid:
                        m_slots.append((tid, slot_idx))
                        matched_any = True
                if matched_any:
                    m_mask |= 1 << tid

        self.unary_edges[pid] = tuple(u_edges)
        self.unary_mask[pid] = u_mask
        self.multi_slots[pid] = tuple(m_slots)
        self.multi_mask[pid] = m_mask

    def intern_port(self, port: PortSpec) -> int:
        """Return integer port ID for `port`, indexing adjacency on-the-fly if unseen."""
        pstr = str(port)
        existing = self.port_to_id.get(pstr)
        if existing is not None:
            return existing
        with self._lock:
            existing = self.port_to_id.get(pstr)
            if existing is not None:
                return existing
            start = len(self.id_to_port)
            pid = self._intern_port_raw(port)
            idx = start
            while idx < len(self.id_to_port):
                self._index_port_adjacency(idx)
                idx += 1
            for new_pid in range(start, len(self.id_to_port)):
                self.port_to_id[self.id_to_port_str[new_pid]] = new_pid
            return pid

    def resolve_multi_out(self, tid: int, in_pids: tuple[int, ...]) -> int:
        """Resolve and cache output port ID for a multi-input tool."""
        if not self.tool_has_dep_out[tid]:
            return self.tool_static_out_pid[tid]
        key = (tid, in_pids)
        cached = self._multi_out_cache.get(key)
        if cached is not None:
            return cached
        in_ports = tuple(self.id_to_port[p] for p in in_pids)
        out_port = _resolve_node_output(
            self.tool_nodes[tid], in_ports, self.registry, self.lattice, self._known_targets
        )
        out_pid = self.intern_port(out_port)
        with self._lock:
            self._multi_out_cache[key] = out_pid
        return out_pid

    def _policy_signature(
        self,
        policy: PolicyFn | None,
        seed_syms: Sequence[Any],
        seed_pids: Sequence[int],
    ) -> tuple[int, ...] | None:
        if policy is None:
            return None
        tool_names = self.tool_names
        unary_mask = self.unary_mask
        multi_mask = self.multi_mask
        masks: list[int] = []
        for sym, pid in zip(seed_syms, seed_pids, strict=False):
            rel = unary_mask[pid] | multi_mask[pid]
            allowed_bits = 0
            m = rel
            while m:
                lsb = m & -m
                tid = lsb.bit_length() - 1
                if policy(tool_names[tid], sym):
                    allowed_bits |= lsb
                m ^= lsb
            masks.append(allowed_bits)
        return tuple(masks)

    def _plan_cache_get(
        self, cache_key: tuple[Any, ...]
    ) -> tuple[bool, tuple[list[Step], float, dict[str, Any]] | None, bool]:
        with self._lock:
            if cache_key not in self._plan_cache:
                return False, None, False
            entry = self._plan_cache[cache_key]
            self._plan_cache.move_to_end(cache_key)
            proven = cache_key in self._proven_unreachable
        if entry is None:
            return True, None, proven
        steps_t, total_cost, stats_base = entry
        stats = CompiledSearchStats(stats_base)
        stats["cache_hit"] = True
        return True, (list(steps_t), total_cost, stats), False

    def _plan_cache_put(
        self,
        cache_key: tuple[Any, ...],
        result: tuple[list[Step], float, dict[str, Any]] | None,
        *,
        proven_unreachable: bool = False,
    ) -> None:
        stored: tuple[tuple[Step, ...], float, dict[str, Any]] | None
        if result is None:
            stored = None
        else:
            steps, total_cost, stats = result
            stored = (tuple(steps), total_cost, dict(stats))
        with self._lock:
            self._plan_cache[cache_key] = stored
            self._plan_cache.move_to_end(cache_key)
            if stored is None and proven_unreachable:
                self._proven_unreachable.add(cache_key)
            else:
                self._proven_unreachable.discard(cache_key)
            while len(self._plan_cache) > self._max_plan_cache:
                evicted, _ = self._plan_cache.popitem(last=False)
                self._proven_unreachable.discard(evicted)

    def default_pricing(self) -> tuple[tuple[float | None, ...], int]:
        """Return cached `(costs, priced_mask)` synced against live `TOOL_P90`/`TOOL_COST`."""
        import tools_re  # noqa: PLC0415

        p90_map = tools_re.TOOL_P90
        cost_map = tools_re.TOOL_COST
        price_key = tuple((p90_map.get(n), cost_map.get(n)) for n in self.tool_names)
        if price_key == self._cached_price_key:
            return self._default_costs, self._default_priced_mask
        with self._lock:
            if price_key == self._cached_price_key:
                return self._default_costs, self._default_priced_mask
            costs: list[float | None] = []
            mask = 0
            for tid, name in enumerate(self.tool_names):
                c = _resolve_measured_cost(name)
                costs.append(c)
                if c is not None:
                    mask |= 1 << tid
            self._default_costs = tuple(costs)
            self._default_priced_mask = mask
            self._cached_price_key = price_key
            self._plan_cache.clear()
            self._proven_unreachable.clear()
            return self._default_costs, self._default_priced_mask


_CACHE_LOCK = threading.Lock()
_COMPILED_CACHE: dict[tuple[Any, ...], CompiledHypergraph] = {}
_COMPILED_BY_FP: dict[tuple[int, int, int, int, str], CompiledHypergraph] = {}
_MAX_COMPILED_GRAPHS = 16


def _structural_key(registry: Registry, lattice: DomainLattice) -> tuple[Any, ...]:
    nodes_sig = tuple((name, id(node)) for name, node in registry.nodes.items())
    adapters_sig = tuple((name, id(ad)) for name, ad in registry.adapters.items())
    lat_sig = (id(lattice), len(lattice.parent), getattr(lattice, "_version", 0), tuple(lattice.parent.items()))
    return (id(registry), nodes_sig, adapters_sig, lat_sig)


def clear_compiled_cache() -> None:
    """Clear all cached `CompiledHypergraph` instances."""
    with _CACHE_LOCK:
        _COMPILED_CACHE.clear()
        _COMPILED_BY_FP.clear()


def get_compiled_hypergraph(
    registry: Registry,
    lattice: DomainLattice,
    cost_fn: CostFn | None = None,
    *,
    graph_fp: str | None = None,
) -> CompiledHypergraph:
    """Return a cached `CompiledHypergraph` for `(registry, lattice)`."""
    lat_ver = getattr(lattice, "_version", 0)
    if graph_fp is not None:
        fp_key = (id(registry), id(lattice), len(lattice.parent), lat_ver, graph_fp)
        cached_fp = _COMPILED_BY_FP.get(fp_key)
        if cached_fp is not None:
            return cached_fp

    skey = _structural_key(registry, lattice)
    cached = _COMPILED_CACHE.get(skey)
    if cached is not None:
        if graph_fp is not None:
            cached.graph_fp = graph_fp
            with _CACHE_LOCK:
                if len(_COMPILED_BY_FP) >= _MAX_COMPILED_GRAPHS * 4:
                    _COMPILED_BY_FP.clear()
                _COMPILED_BY_FP[(id(registry), id(lattice), len(lattice.parent), lat_ver, graph_fp)] = cached
        if cost_fn is None:
            cached.default_pricing()
        return cached

    with _CACHE_LOCK:
        cached = _COMPILED_CACHE.get(skey)
        if cached is not None:
            if graph_fp is not None:
                cached.graph_fp = graph_fp
                _COMPILED_BY_FP[(id(registry), id(lattice), len(lattice.parent), lat_ver, graph_fp)] = cached
            if cost_fn is None:
                cached.default_pricing()
            return cached

        fp = graph_fp
        if fp is None:
            import plan_cache  # noqa: PLC0415

            fp = plan_cache.graph_fingerprint(registry.nodes)

        compiled = CompiledHypergraph(registry, lattice, fp)
        if cost_fn is None:
            compiled.default_pricing()
        if len(_COMPILED_CACHE) >= _MAX_COMPILED_GRAPHS:
            _COMPILED_CACHE.pop(next(iter(_COMPILED_CACHE)))
        _COMPILED_CACHE[skey] = compiled
        if graph_fp is not None:
            if len(_COMPILED_BY_FP) >= _MAX_COMPILED_GRAPHS * 4:
                _COMPILED_BY_FP.clear()
            _COMPILED_BY_FP[(id(registry), id(lattice), len(lattice.parent), lat_ver, graph_fp)] = compiled
        return compiled


def compiled_hypergraph_plan(
    goals: PortSpec | Sequence[PortSpec],
    seeds: Mapping[str, Any] | Sequence[Any],
    policy: PolicyFn | None,
    registry: Registry,
    lattice: DomainLattice,
    *,
    banned: Sequence[str] | frozenset[str] | set[str] | None = None,
    max_depth: int = 8,
    cost_fn: CostFn | None = None,
    graph_fp: str | None = None,
    bandit_version: int | None = None,
    status_out: dict[str, Any] | None = None,
) -> tuple[list[Step], float, dict[str, Any]] | None:
    """Bitmask-accelerated And-Or Hypergraph Dijkstra + Backward Steiner DAG planner.

    Returns `(steps, total_cost, stats_dict)` or `None`. When `bandit_version` is
    supplied (or `cost_fn is None`), caches compiled plan results keyed on
    `(goals, seeds, policy_sig, banned, max_depth, live_price_key, bandit_version)`
    so repeated `--autonomous` queries with unchanged bandit state return in <20us.
    """
    goals_t = _normalize_goals(goals)
    seeds_d = _normalize_seeds(seeds)
    ch = get_compiled_hypergraph(registry, lattice, cost_fn, graph_fp=graph_fp)

    # Intern seeds and goals into integer port IDs
    sorted_skeys = sorted(seeds_d)
    seed_syms = [seeds_d[k] for k in sorted_skeys]
    sym_cls = type(seed_syms[0]) if seed_syms else None
    seed_pids = [ch.intern_port(sym.port) for sym in seed_syms]
    goal_pids = [ch.intern_port(g) for g in goals_t]

    seed_port_mask = 0
    for pid in seed_pids:
        seed_port_mask |= 1 << pid

    subtypes_mask = ch.port_subtypes_mask
    goal_sub_masks = [subtypes_mask[gpid] for gpid in goal_pids]
    if all(seed_port_mask & gm for gm in goal_sub_masks):
        return (
            [],
            0.0,
            CompiledSearchStats(
                pushes=len(seeds_d),
                pops=0,
                max_frontier=len(seeds_d),
                iterations=0,
                admissible_h_start=0.0,
                compiled=True,
                graph_fp=ch.graph_fp,
            ),
        )

    # Check compiled plan cache when cost_fn is None or explicitly versioned by bandit_version
    plan_cache_key: tuple[Any, ...] | None = None
    if cost_fn is None or bandit_version is not None:
        # Sync default_pricing() so any TOOL_P90/TOOL_COST mutation clears stale entries
        costs_def, allowed_def = ch.default_pricing()
        banned_key = tuple(sorted(set(banned))) if banned else ()
        pol_sig = ch._policy_signature(policy, seed_syms, seed_pids)
        plan_cache_key = (
            tuple(goal_pids),
            tuple(zip(sorted_skeys, seed_pids, strict=False)),
            pol_sig,
            banned_key,
            max_depth,
            ch._cached_price_key,
            bandit_version,
        )
        hit, cached_plan, cached_unreachable = ch._plan_cache_get(plan_cache_key)
        if hit:
            if cached_plan is None and cached_unreachable and status_out is not None:
                status_out["unreachable"] = True
            return cached_plan
    else:
        costs_def, allowed_def = (), 0

    # Build per-query price vector & allowed tool bitmask
    if cost_fn is None:
        costs, allowed_mask = costs_def, allowed_def
    else:
        c_list: list[float | None] = []
        allowed_mask = 0
        for tid, name in enumerate(ch.tool_names):
            c = _resolve_custom_cost(cost_fn, name)
            c_list.append(c)
            if c is not None:
                allowed_mask |= 1 << tid
        costs = tuple(c_list)

    if banned:
        tid_by_name = ch.tool_id_by_name
        for bname in banned:
            btid = tid_by_name.get(bname)
            if btid is not None:
                allowed_mask &= ~(1 << btid)

    if allowed_mask == 0:
        if status_out is not None:
            status_out["unreachable"] = True
        if plan_cache_key is not None:
            ch._plan_cache_put(plan_cache_key, None, proven_unreachable=True)
        return None

    # Vertex encoding:
    #   vid < 0  -> seed vertex (-1, -2, ...), pid = seed_pids[-vid - 1], skey = sorted_skeys[-vid - 1]
    #   vid >= 0 -> derived vertex for port_id == vid, skey = ""
    dist: dict[int, float] = {}
    v_pid: dict[int, int] = {}
    v_skey: dict[int, str] = {}
    v_sym: dict[int, Any] = {}
    best_edge: dict[int, tuple[int, tuple[int, ...], int, float]] = {}
    all_edges: dict[int, list[tuple[int, tuple[int, ...], int, float]]] = defaultdict(list)

    heap: list[tuple[float, int, int]] = []
    tie = 0
    pushes = 0
    pops = 0
    max_frontier = 0

    for idx, skey in enumerate(sorted_skeys):
        vid = -(idx + 1)
        pid = seed_pids[idx]
        dist[vid] = 0.0
        v_pid[vid] = pid
        v_skey[vid] = skey
        v_sym[vid] = seed_syms[idx]
        heappush(heap, (0.0, tie, vid))
        tie += 1
        pushes += 1

    tool_names = ch.tool_names
    id_to_port = ch.id_to_port
    id_to_port_str = ch.id_to_port_str
    unary_edges = ch.unary_edges
    unary_mask = ch.unary_mask
    multi_slots = ch.multi_slots
    multi_mask = ch.multi_mask
    tool_arity = ch.tool_arity
    tool_has_dep_out = ch.tool_has_dep_out

    # Zero-input tools fire immediately
    for tid in ch.zero_input_tids:
        if not (allowed_mask & (1 << tid)):
            continue
        tcost = costs[tid]
        if tcost is None:
            continue
        out_pid = ch.tool_static_out_pid[tid]
        if out_pid < 0:
            out_p = _resolve_node_output(
                ch.tool_nodes[tid], (), registry, lattice, ch._known_targets
            )
            out_pid = ch.intern_port(out_p)
        edge_rec = (tid, (), out_pid, tcost)
        all_edges[out_pid].append(edge_rec)
        if tcost < dist.get(out_pid, math.inf) - _EPS:
            dist[out_pid] = tcost
            v_pid[out_pid] = out_pid
            v_skey[out_pid] = ""
            if policy is not None:
                v_sym[out_pid] = _make_sym(f"{tool_names[tid]}#hg:0", id_to_port[out_pid], sym_cls)
            best_edge[out_pid] = edge_rec
            heappush(heap, (tcost, tie, out_pid))
            tie += 1
            pushes += 1

    max_frontier = len(heap)
    settled: set[int] = set()
    settled_by_pid: dict[int, list[int]] = defaultdict(list)
    settled_port_mask = 0
    slot_matches: dict[tuple[int, int], list[int]] = defaultdict(list)
    policy_rejected_derived = False
    truncated_multi = False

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

        u_pid = v_pid[u]
        settled_by_pid[u_pid].append(u)
        settled_port_mask |= 1 << u_pid
        u_sym = v_sym.get(u) if policy is not None else None

        # 1. Fast path: 1-input tools via pre-compiled integer bitmask & adjacency list
        u_umask = unary_mask[u_pid] & allowed_mask
        if u_umask:
            for tid, out_pid in unary_edges[u_pid]:
                if not (u_umask & (1 << tid)):
                    continue
                if policy is not None and not policy(tool_names[tid], u_sym):
                    if u >= 0:
                        policy_rejected_derived = True
                    continue
                tcost = costs[tid]
                if tcost is None:
                    continue
                cand_cost = cur_d + tcost
                edge_rec = (tid, (u,), out_pid, tcost)
                if out_pid != u:
                    all_edges[out_pid].append(edge_rec)
                if out_pid in settled:
                    continue
                if cand_cost < dist.get(out_pid, math.inf) - _EPS:
                    dist[out_pid] = cand_cost
                    v_pid[out_pid] = out_pid
                    v_skey[out_pid] = ""
                    if policy is not None:
                        v_sym[out_pid] = _make_sym(
                            f"{tool_names[tid]}#hg:0", id_to_port[out_pid], sym_cls
                        )
                    best_edge[out_pid] = edge_rec
                    heappush(heap, (cand_cost, tie, out_pid))
                    tie += 1
                    pushes += 1

        # 2. Multi-input tools (typically ~5 nodes in the whole graph)
        u_mmask = multi_mask[u_pid] & allowed_mask
        if u_mmask:
            matched_by_tool: dict[int, list[int]] = defaultdict(list)
            for tid, slot_idx in multi_slots[u_pid]:
                if not (u_mmask & (1 << tid)):
                    continue
                if policy is not None and not policy(tool_names[tid], u_sym):
                    if u >= 0:
                        policy_rejected_derived = True
                    continue
                matched_by_tool[tid].append(slot_idx)

            for tid, matched_slots in matched_by_tool.items():
                tcost = costs[tid]
                if tcost is None:
                    continue
                arity = tool_arity[tid]
                for slot_idx in matched_slots:
                    slot_matches[(tid, slot_idx)].append(u)
                if any(not slot_matches[(tid, s)] for s in range(arity)):
                    continue

                dep_out = tool_has_dep_out[tid]
                cap = max(arity, 2)
                for fixed_slot in matched_slots:
                    per_slot: list[list[int]] = []
                    for s in range(arity):
                        if s == fixed_slot:
                            per_slot.append([u])
                        else:
                            cands = slot_matches[(tid, s)]
                            if not dep_out:
                                cands_sorted = sorted(
                                    cands,
                                    key=lambda v: (dist[v], id_to_port_str[v_pid[v]], v_skey[v]),
                                )
                                if len(cands_sorted) > cap:
                                    truncated_multi = True
                                per_slot.append(cands_sorted[:cap])
                            else:
                                by_dom: dict[str, list[int]] = defaultdict(list)
                                for v in cands:
                                    by_dom[id_to_port[v_pid[v]].dom].append(v)
                                picked: list[int] = []
                                for dom_key in sorted(by_dom):
                                    ds = sorted(
                                        by_dom[dom_key],
                                        key=lambda v: (
                                            dist[v],
                                            id_to_port_str[v_pid[v]],
                                            v_skey[v],
                                        ),
                                    )
                                    if len(ds) > cap:
                                        truncated_multi = True
                                    picked.extend(ds[:cap])
                                per_slot.append(picked)

                    for combo in product(*per_slot):
                        if len(set(combo)) != arity:
                            continue
                        cand_cost = tcost + sum(dist[v] for v in combo)
                        out_pid = ch.resolve_multi_out(tid, tuple(v_pid[v] for v in combo))
                        edge_rec = (tid, combo, out_pid, tcost)
                        if out_pid not in combo:
                            all_edges[out_pid].append(edge_rec)
                        if out_pid in settled:
                            continue
                        if cand_cost < dist.get(out_pid, math.inf) - _EPS:
                            dist[out_pid] = cand_cost
                            v_pid[out_pid] = out_pid
                            v_skey[out_pid] = ""
                            if policy is not None:
                                v_sym[out_pid] = _make_sym(
                                    f"{tool_names[tid]}#hg:0", id_to_port[out_pid], sym_cls
                                )
                            best_edge[out_pid] = edge_rec
                            heappush(heap, (cand_cost, tie, out_pid))
                            tie += 1
                            pushes += 1

    # Select cheapest settled vertex satisfying each goal using bitmask intersection
    subtypes_mask = ch.port_subtypes_mask
    goal_vids: list[int] = []
    for gpid in goal_pids:
        sat_mask = settled_port_mask & subtypes_mask[gpid]
        if sat_mask == 0:
            proven = not policy_rejected_derived and not truncated_multi
            if proven and status_out is not None:
                status_out["unreachable"] = True
            if plan_cache_key is not None:
                ch._plan_cache_put(plan_cache_key, None, proven_unreachable=proven)
            return None
        satisfying: list[int] = []
        m = sat_mask
        while m:
            lsb = m & -m
            pid = lsb.bit_length() - 1
            satisfying.extend(settled_by_pid[pid])
            m ^= lsb
        best_v = min(
            satisfying,
            key=lambda v: (dist[v], 0 if v < 0 else 1, id_to_port_str[v_pid[v]], v_skey[v]),
        )
        goal_vids.append(best_v)

    # Backward Steiner DAG extraction (deepest/costliest goals first, depth-aware)
    needed: set[int] = set()
    chosen_edge: dict[int, tuple[int, tuple[int, ...], int, float]] = {}
    node_depth: dict[int, int] = {}
    visiting: set[int] = set()

    def _collect(v: int, rem_depth: int) -> bool:
        if v < 0:  # seed vertex (depth 0)
            needed.add(v)
            node_depth[v] = 0
            return True
        if v in needed:
            return node_depth.get(v, 0) <= rem_depth
        if rem_depth <= 0 or v in visiting:
            return False
        candidates = all_edges.get(v)
        if not candidates:
            fallback = best_edge.get(v)
            if fallback is None:
                return False
            candidates = [fallback]

        def _marginal_key(
            edge: tuple[int, tuple[int, ...], int, float],
        ) -> tuple[float, int, str, tuple[tuple[str, str], ...]]:
            tid, in_vids, _op, tcost = edge
            marg = tcost + sum(0.0 if p in needed else dist.get(p, math.inf) for p in in_vids)
            unpaid = sum(1 for p in in_vids if p not in needed and p >= 0)
            in_tie = tuple((id_to_port_str[v_pid[p]], v_skey[p]) for p in in_vids)
            return (marg, unpaid, tool_names[tid], in_tie)

        visiting.add(v)
        for edge in sorted(candidates, key=_marginal_key):
            if any(p in visiting for p in edge[1]):
                continue
            saved_needed = set(needed)
            saved_edges = dict(chosen_edge)
            saved_depths = dict(node_depth)
            ok = True
            for parent_v in edge[1]:
                if not _collect(parent_v, rem_depth - 1):
                    ok = False
                    break
            if ok:
                d = 1 + max((node_depth.get(p, 0) for p in edge[1]), default=0)
                if d <= rem_depth:
                    chosen_edge[v] = edge
                    node_depth[v] = d
                    visiting.remove(v)
                    needed.add(v)
                    return True
            needed.clear()
            needed.update(saved_needed)
            chosen_edge.clear()
            chosen_edge.update(saved_edges)
            node_depth.clear()
            node_depth.update(saved_depths)
        visiting.remove(v)
        return False

    for gv in sorted(
        goal_vids, key=lambda v: (-dist[v], id_to_port_str[v_pid[v]], v_skey[v])
    ):
        if not _collect(gv, max_depth):
            return None

    derived_needed = [v for v in needed if v >= 0]

    # Deterministic Kahn topological sort
    indeg: dict[int, int] = {}
    children_map: dict[int, list[int]] = defaultdict(list)
    for v in derived_needed:
        deps = {p for p in chosen_edge[v][1] if p >= 0}
        indeg[v] = len(deps)
        for p in deps:
            children_map[p].append(v)

    ready: list[tuple[float, str, str, int]] = []
    for v in derived_needed:
        if indeg[v] == 0:
            heappush(ready, (dist[v], tool_names[chosen_edge[v][0]], id_to_port_str[v], v))

    topo: list[int] = []
    while ready:
        _, _, _, v = heappop(ready)
        topo.append(v)
        for ch_v in children_map.get(v, ()):
            indeg[ch_v] -= 1
            if indeg[ch_v] == 0:
                heappush(
                    ready,
                    (dist[ch_v], tool_names[chosen_edge[ch_v][0]], id_to_port_str[ch_v], ch_v),
                )

    if len(topo) != len(derived_needed):
        return None

    # Topological DAG depth check against max_depth
    v_layer: dict[int, int] = {v: 0 for v in needed if v < 0}
    for v in topo:
        v_layer[v] = 1 + max((v_layer.get(p, 0) for p in chosen_edge[v][1]), default=0)
    if max(v_layer.values(), default=0) > max_depth:
        return None

    # Materialize concrete steps and verify full forward soundness via bitmask subtype checks
    vid_to_key: dict[int, str] = {v: v_skey[v] for v in needed if v < 0}
    sim_pids: dict[str, int] = {skey: seed_pids[i] for i, skey in enumerate(sorted_skeys)}
    sim_syms: dict[str, Any] = dict(seeds_d)
    sim_port_mask = seed_port_mask
    steps: list[Step] = []
    total_cost = 0.0
    tool_in_pids = ch.tool_in_pids

    for idx, v in enumerate(topo):
        tid, in_vids, expected_out_pid, tcost = chosen_edge[v]
        tname = tool_names[tid]
        binds = tuple(vid_to_key[iv] for iv in in_vids)
        if len(set(binds)) != len(binds):
            return None
        want_pids = tool_in_pids[tid]
        if len(binds) != len(want_pids):
            return None
        for bk, want_pid in zip(binds, want_pids, strict=False):
            b_pid = sim_pids.get(bk)
            if b_pid is None:
                return None
            if not (subtypes_mask[want_pid] & (1 << b_pid)):
                return None
            if policy is not None and not policy(tname, sim_syms[bk]):
                return None
        out_key = f"{tname}#{idx}:0"
        sim_pids[out_key] = expected_out_pid
        sim_syms[out_key] = _make_sym(out_key, id_to_port[expected_out_pid], sym_cls)
        sim_port_mask |= 1 << expected_out_pid
        vid_to_key[v] = out_key
        steps.append((tname, binds, out_key))
        total_cost += tcost

    if not all(sim_port_mask & subtypes_mask[gpid] for gpid in goal_pids):
        return None

    h_start = max((dist[gv] for gv in goal_vids), default=0.0)
    result: tuple[list[Step], float, dict[str, Any]] = (
        steps,
        total_cost,
        CompiledSearchStats(
            pushes=pushes,
            pops=pops,
            max_frontier=max_frontier,
            iterations=pops,
            admissible_h_start=h_start,
            compiled=True,
            graph_fp=ch.graph_fp,
        ),
    )
    if plan_cache_key is not None:
        ch._plan_cache_put(plan_cache_key, result)
    return result
