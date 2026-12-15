"""retrieval_scaling.py -- R2 Scaling Retrieval (pure Python 3.12 stdlib + repo contracts).

Implements three algorithmic scaling retrieval mechanisms without hand-tuned
weights, magic multipliers, EMA, or external libraries:
  1. ConstraintBitmaskIndex: deterministic O(1) bitwise eligibility masking
     over OS, approval tier, capability/priceability, and product-lattice ports.
  2. Hierarchical Tool Clustering & Coarse-to-Fine Routing: 7-tier deterministic
     clustering + coarse reachability/coverage selection before intra-group scoring.
  3. Tool Knowledge Graph (TKG) & Personalized PageRank (PPR): heterogeneous
     data/tool/state graph, pure power-iteration PPR with dangling-mass
     teleportation, and Dijkstra + PPR bridging chain discovery.
"""

from __future__ import annotations

import heapq
import math
import sys
import threading
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import cost_model
import plan_cache
from models import FindingsDoc, JsonDoc, PackingDoc, SignaturesDoc
from tools_re import ArtifactPath, TextDoc
from typed_graph import (
    KEEP,
    TOP_DOMAIN,
    AdapterStats,
    DomainLattice,
    Node,
    OutDomain,
    PortSpec,
    Registry,
    normalize,
    parse_port,
    product_is_subtype,
    resolve_out_port,
    type_name,
)
from verdict import VerdictDoc

# --------------------------------------------------------------------------- #
# 1. Constraint-Based Bitmask Filtering
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class EnvironmentContext:
    """Execution environment and input-port availability for bitmask gating."""

    os_name: str = sys.platform
    approved: bool = False
    capabilities: frozenset[str] = frozenset()
    available_ports: tuple[PortSpec, ...] = ()
    banned_tools: frozenset[str] = frozenset()
    require_priceable: bool = True


def _as_str_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(v) for v in value)


_RS_CACHE_LOCK = threading.Lock()
_BITMASK_CACHE: dict[tuple[int, int, str], tuple[dict[str, int], dict[str, int], dict[str, PortSpec], dict[str, frozenset[str]]]] = {}
_TKG_CACHE: dict[tuple[int, int, str, bool, tuple[str, ...] | None], ToolKnowledgeGraph] = {}


def clear_retrieval_caches() -> None:
    """Clear cached ConstraintBitmaskIndex and ToolKnowledgeGraph entries."""
    with _RS_CACHE_LOCK:
        _BITMASK_CACHE.clear()
        _TKG_CACHE.clear()


class ConstraintBitmaskIndex:
    """Deterministic bitmask index mapping environment/port requirements to ints."""

    def __init__(
        self,
        registry: Registry | None = None,
        lattice: DomainLattice | None = None,
        tool_constraints: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> None:
        self.bit_positions: dict[str, int] = {}
        self.tool_masks: dict[str, int] = {}
        self._port_specs: dict[str, PortSpec] = {}
        self._os_sets: dict[str, frozenset[str]] = {}
        self._lattice: DomainLattice | None = lattice
        self._registry: Registry | None = registry
        if registry is not None and lattice is not None:
            if tool_constraints is None:
                fp = plan_cache.graph_fingerprint(registry.nodes)
                key = (id(registry), id(lattice), fp)
                with _RS_CACHE_LOCK:
                    cached = _BITMASK_CACHE.get(key)
                if cached is not None:
                    bp, tm, ps, os_s = cached
                    self.bit_positions = dict(bp)
                    self.tool_masks = dict(tm)
                    self._port_specs = dict(ps)
                    self._os_sets = dict(os_s)
                    return
                self.compile_tool_masks(registry, lattice, tool_constraints=None)
                with _RS_CACHE_LOCK:
                    if len(_BITMASK_CACHE) >= 64:
                        _BITMASK_CACHE.clear()
                    _BITMASK_CACHE[key] = (
                        dict(self.bit_positions),
                        dict(self.tool_masks),
                        dict(self._port_specs),
                        dict(self._os_sets),
                    )
            else:
                self.compile_tool_masks(registry, lattice, tool_constraints=tool_constraints)

    def compile_tool_masks(
        self,
        registry: Registry,
        lattice: DomainLattice,
        tool_constraints: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> dict[str, int]:
        """Compile deterministic per-tool requirement bitmasks."""
        self._registry = registry
        self._lattice = lattice
        constraints = tool_constraints or {}

        per_tool_keys: dict[str, set[str]] = {}
        port_specs: dict[str, PortSpec] = {}
        os_sets: dict[str, frozenset[str]] = {}

        for name in sorted(registry.nodes):
            node = registry.nodes[name]
            meta = constraints.get(name, {})
            keys: set[str] = set()

            requires_approval = (
                node.execution_tier != "fast_static"
                or bool(meta.get("approved"))
                or bool(meta.get("requires_approval"))
            )
            keys.add("tier:approved" if requires_approval else "tier:fast_static")

            if node.fn is None:
                keys.add("cap:missing_fn")
            else:
                keys.add("cap:callable")

            if node.kind == "tool":
                priceable = cost_model.is_priceable(name)
                keys.add("cap:priceable" if priceable else "cap:unpriceable")

            os_raw = meta.get("os", meta.get("os_name"))
            os_vals = _as_str_tuple(os_raw)
            if len(os_vals) == 1:
                keys.add(f"os:{os_vals[0]}")
            elif len(os_vals) > 1:
                allowed_os = frozenset(os_vals)
                os_key = "os_set:" + ",".join(sorted(allowed_os))
                os_sets[os_key] = allowed_os
                keys.add(os_key)

            for cap in _as_str_tuple(
                meta.get("capabilities", meta.get("caps", meta.get("capability")))
            ):
                keys.add(f"cap:{cap}")

            req_ports = [parse_port(t) for t in node.ins]
            extra_ports = meta.get("ports", meta.get("in_ports", ()))
            if isinstance(extra_ports, PortSpec):
                extra_ports = (extra_ports,)
            req_ports.extend(
                p if isinstance(p, PortSpec) else parse_port(p) for p in extra_ports
            )
            for req in req_ports:
                pkey = f"port:{req}"
                if pkey in port_specs and port_specs[pkey] != req:
                    pkey = f"port:{req}#{repr(req.py)}"
                port_specs[pkey] = req
                keys.add(pkey)

            per_tool_keys[name] = keys

        all_keys = sorted({k for ks in per_tool_keys.values() for k in ks})
        self.bit_positions = {key: idx for idx, key in enumerate(all_keys)}
        self._port_specs = port_specs
        self._os_sets = os_sets

        masks: dict[str, int] = {}
        for name, keys in per_tool_keys.items():
            mask = 0
            for key in keys:
                mask |= 1 << self.bit_positions[key]
            masks[name] = mask
        self.tool_masks = masks
        return dict(masks)

    def _resolve_lattice(self, lattice: DomainLattice | None) -> DomainLattice:
        lat = lattice if lattice is not None else self._lattice
        if lat is None:
            raise ValueError("lattice must be provided or compiled first")
        return lat

    def context_mask(
        self,
        ctx: EnvironmentContext,
        lattice: DomainLattice | None = None,
    ) -> int:
        """Build the available-capability bitmask for an EnvironmentContext."""
        lat = self._resolve_lattice(lattice)
        avail = 0

        for key in ("tier:fast_static", "cap:callable", "cap:priceable"):
            pos = self.bit_positions.get(key)
            if pos is not None:
                avail |= 1 << pos

        if ctx.approved:
            pos = self.bit_positions.get("tier:approved")
            if pos is not None:
                avail |= 1 << pos

        if not ctx.require_priceable:
            pos = self.bit_positions.get("cap:unpriceable")
            if pos is not None:
                avail |= 1 << pos

        os_pos = self.bit_positions.get(f"os:{ctx.os_name}")
        if os_pos is not None:
            avail |= 1 << os_pos

        for os_key, allowed_oses in self._os_sets.items():
            if ctx.os_name in allowed_oses:
                avail |= 1 << self.bit_positions[os_key]

        for cap in ctx.capabilities:
            pos = self.bit_positions.get(f"cap:{cap}")
            if pos is not None:
                avail |= 1 << pos

        if ctx.available_ports:
            for pkey, req in self._port_specs.items():
                if any(product_is_subtype(a, req, lat) for a in ctx.available_ports):
                    avail |= 1 << self.bit_positions[pkey]

        return avail

    def eligible_tools(
        self,
        ctx: EnvironmentContext,
        lattice: DomainLattice | None = None,
    ) -> frozenset[str]:
        """Return tools passing O(1) bitmask checks and not in banned_tools."""
        avail_mask = self.context_mask(ctx, lattice)
        return frozenset(
            name
            for name, req_mask in self.tool_masks.items()
            if name not in ctx.banned_tools and (avail_mask & req_mask) == req_mask
        )

    def apply_bitmask(
        self,
        scores: Mapping[str, float],
        ctx: EnvironmentContext,
        lattice: DomainLattice | None = None,
    ) -> dict[str, float]:
        """Zero out scores for tools failing environment/OS/priceability/port checks."""
        eligible = self.eligible_tools(ctx, lattice)
        return {
            name: (float(score) if name in eligible else 0.0)
            for name, score in scores.items()
        }


# --------------------------------------------------------------------------- #
# 2. Hierarchical Tool Clustering & Coarse-to-Fine Routing
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class ToolCluster:
    cluster_id: str
    tools: tuple[str, ...]
    in_domains: frozenset[str]
    out_ports: tuple[PortSpec, ...]

    @property
    def category(self) -> str:
        return self.cluster_id.split(":", 1)[0]


@dataclass(frozen=True)
class CoarseToFineResult:
    selected_clusters: tuple[str, ...]
    ranked_tools: tuple[str, ...]
    excluded_tools: frozenset[str]
    bitmask_zeroed: frozenset[str]
    tool_scores: dict[str, float] = field(default_factory=dict)


def _domain_family(dom: str, lattice: DomainLattice) -> str:
    if dom in (TOP_DOMAIN, "artifact", "findings"):
        return dom
    cur: str | None = dom
    seen: set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        if cur.startswith("family:"):
            return cur
        if cur == "findings":
            return "findings"
        parent = lattice._parent_of(cur)
        if parent is None:
            break
        if parent == "artifact" and cur != "artifact":
            return cur if cur.startswith("family:") else dom
        cur = parent
    return dom


def _is_path_leaf(leaf: Any) -> bool:
    return leaf is ArtifactPath or leaf is str


def _is_json_doc_leaf(leaf: Any) -> bool:
    return isinstance(leaf, type) and issubclass(leaf, JsonDoc)


def _classify_node(
    node: Node,
    lattice: DomainLattice,
    category_overrides: Mapping[str, str] | None = None,
) -> tuple[str, str, str]:
    in_leaves = [normalize(t)[0] for t in node.ins]
    out_leaf, _, _ = normalize(node.out)
    single_path_in = len(in_leaves) == 1 and _is_path_leaf(in_leaves[0])

    if category_overrides and node.name in category_overrides:
        category = category_overrides[node.name]
    elif node.kind == "adapter":
        category = "adapter"
    elif node.execution_tier != "fast_static":
        category = "heavy_analysis"
    elif out_leaf is VerdictDoc:
        category = "verdict_gate"
    elif out_leaf is FindingsDoc and not single_path_in:
        category = "vertical_audit"
    elif single_path_in and out_leaf is ArtifactPath:
        category = "container_transform"
    elif single_path_in and (
        out_leaf in (TextDoc, PackingDoc, SignaturesDoc) or _is_json_doc_leaf(out_leaf)
    ):
        category = "static_extractor"
    else:
        category = "general_tool"

    if node.ins:
        in_ports = [parse_port(t) for t in node.ins]
        primary_dom = next(
            (p.dom for p in in_ports if p.dom != TOP_DOMAIN),
            in_ports[0].dom,
        )
        primary_in_family = _domain_family(primary_dom, lattice)
    else:
        primary_in_family = TOP_DOMAIN

    out_lane_or_py = type_name(node.out)
    return category, primary_in_family, out_lane_or_py


def _known_lattice_domains(registry: Registry, lattice: DomainLattice) -> tuple[str, ...]:
    doms: set[str] = set(lattice.parent.keys())
    for node in registry.nodes.values():
        for t in node.ins:
            doms.add(parse_port(t).dom)
        doms.add(parse_port(node.out).dom)
        if node.out_dom_rule is not None and node.out_dom_rule.allowed is not None:
            doms.update(node.out_dom_rule.allowed)
    doms.discard(TOP_DOMAIN)
    return tuple(sorted(doms))


def _expand_node_out_ports(
    node: Node,
    lattice: DomainLattice,
    known_domains: Sequence[str],
) -> tuple[PortSpec, ...]:
    base = parse_port(node.out)
    if node.out_dom_rule is None:
        return (base,)
    ports: list[PortSpec] = []
    seen: set[str] = set()
    rule = node.out_dom_rule
    if rule.allowed is not None:
        for dom in sorted(rule.allowed):
            p = PortSpec(base.py, dom)
            if str(p) not in seen:
                seen.add(str(p))
                ports.append(p)
    if node.ins:
        in0 = parse_port(node.ins[0])
        for dom in known_domains:
            if not lattice.is_subtype(dom, in0.dom):
                continue
            cand_in = (PortSpec(in0.py, dom),) + tuple(parse_port(t) for t in node.ins[1:])
            resolved = resolve_out_port(node, cand_in)
            if rule.allowed is not None and resolved.dom not in rule.allowed:
                continue
            if resolved.dom != TOP_DOMAIN and (
                resolved.dom in lattice.parent or ":" in resolved.dom
            ) and str(resolved) not in seen:
                seen.add(str(resolved))
                ports.append(resolved)
    if not ports:
        ports.append(base)
    return tuple(ports)


def build_tool_clusters(
    registry: Registry,
    lattice: DomainLattice,
    category_overrides: Mapping[str, str] | None = None,
) -> dict[str, ToolCluster]:
    """Deterministically partition 100% of registry nodes into formal ToolClusters."""
    known_domains = _known_lattice_domains(registry, lattice)
    grouped_tools: dict[str, list[str]] = defaultdict(list)
    grouped_in_doms: dict[str, set[str]] = defaultdict(set)
    grouped_out_ports: dict[str, dict[str, PortSpec]] = defaultdict(dict)

    for name in sorted(registry.nodes):
        node = registry.nodes[name]
        category, primary_family, out_lane = _classify_node(
            node, lattice, category_overrides
        )
        cluster_id = f"{category}:{primary_family}:{out_lane}"
        grouped_tools[cluster_id].append(name)
        for t in node.ins:
            grouped_in_doms[cluster_id].add(parse_port(t).dom)
        for out_p in _expand_node_out_ports(node, lattice, known_domains):
            grouped_out_ports[cluster_id].setdefault(str(out_p), out_p)

    clusters: dict[str, ToolCluster] = {}
    for cid in sorted(grouped_tools):
        out_tuple = tuple(grouped_out_ports[cid][k] for k in sorted(grouped_out_ports[cid]))
        clusters[cid] = ToolCluster(
            cluster_id=cid,
            tools=tuple(grouped_tools[cid]),
            in_domains=frozenset(grouped_in_doms[cid]),
            out_ports=out_tuple,
        )
    return clusters


def _default_tool_cost(name: str) -> float:
    p90 = cost_model.measured_p90(name)
    if p90 is None or not cost_model.is_priceable(name):
        raise ValueError(f"unmeasured_p90:{name}")
    return cost_model.derive_cost(p90)


def _node_outputs_for_ports(
    node: Node,
    avail_ports: Sequence[PortSpec],
    lattice: DomainLattice,
) -> list[PortSpec]:
    if not node.ins:
        return [parse_port(node.out)]
    ins = tuple(parse_port(t) for t in node.ins)
    per_slot: list[list[PortSpec]] = []
    for want in ins:
        matches = [p for p in avail_ports if product_is_subtype(p, want, lattice)]
        if not matches:
            return []
        per_slot.append(matches)
    if node.out_dom_rule is None:
        return [parse_port(node.out)]
    outs: list[PortSpec] = []
    seen: set[str] = set()
    # Dependent output domains depend on bound input ports (typically in0).
    for p0 in per_slot[0]:
        combo = (p0,) + tuple(slot[0] for slot in per_slot[1:])
        resolved = resolve_out_port(node, combo)
        if node.out_dom_rule.allowed is not None and resolved.dom not in node.out_dom_rule.allowed:
            continue
        if str(resolved) not in seen:
            seen.add(str(resolved))
            outs.append(resolved)
    return outs


def _node_outputs_requiring_derived(
    node: Node,
    derived_ports: Sequence[PortSpec],
    all_ports: Sequence[PortSpec],
    lattice: DomainLattice,
) -> list[PortSpec]:
    """Resolve outputs when at least one input slot is bound from `derived_ports`."""
    if not node.ins:
        return []
    ins = tuple(parse_port(t) for t in node.ins)
    per_slot_all: list[list[PortSpec]] = []
    per_slot_derived: list[list[PortSpec]] = []
    for want in ins:
        all_m = [p for p in all_ports if product_is_subtype(p, want, lattice)]
        if not all_m:
            return []
        per_slot_all.append(all_m)
        per_slot_derived.append([p for p in derived_ports if product_is_subtype(p, want, lattice)])

    if not any(per_slot_derived):
        return []

    if node.out_dom_rule is None:
        return [parse_port(node.out)]

    outs: list[PortSpec] = []
    seen: set[str] = set()
    for slot_idx, d_matches in enumerate(per_slot_derived):
        if not d_matches:
            continue
        p0_candidates = d_matches if slot_idx == 0 else per_slot_all[0]
        for p0 in p0_candidates:
            combo = tuple(
                (p0 if i == 0 else (d_matches[0] if i == slot_idx else per_slot_all[i][0]))
                for i in range(len(ins))
            )
            resolved = resolve_out_port(node, combo)
            if node.out_dom_rule.allowed is not None and resolved.dom not in node.out_dom_rule.allowed:
                continue
            if str(resolved) not in seen:
                seen.add(str(resolved))
                outs.append(resolved)
    return outs


def _reachable_goals_from_outputs(
    initial_outputs: Sequence[PortSpec],
    seed_ports: Sequence[PortSpec],
    goal_ports: Sequence[PortSpec],
    registry: Registry,
    lattice: DomainLattice,
    env_ctx: EnvironmentContext,
    bitmask_index: ConstraintBitmaskIndex,
) -> int:
    """Count goal_ports reachable directly or transitively from initial_outputs."""
    if not initial_outputs or not goal_ports:
        return 0

    # Tools eligible modulo input ports (respecting OS, approval, ban, priceability).
    open_ctx = EnvironmentContext(
        os_name=env_ctx.os_name,
        approved=env_ctx.approved,
        capabilities=env_ctx.capabilities,
        available_ports=(),
        banned_tools=env_ctx.banned_tools,
        require_priceable=env_ctx.require_priceable,
    )
    open_mask = bitmask_index.context_mask(open_ctx, lattice)
    env_ok_tools: set[str] = set()
    for name in registry.nodes:
        if name in env_ctx.banned_tools:
            continue
        req = bitmask_index.tool_masks[name]
        env_req = req
        for pkey in bitmask_index._port_specs:
            env_req &= ~(1 << bitmask_index.bit_positions[pkey])
        if (open_mask & env_req) == env_req:
            env_ok_tools.add(name)

    derived: dict[str, PortSpec] = {str(p): p for p in initial_outputs}
    seed_map: dict[str, PortSpec] = {str(p): p for p in seed_ports}

    changed = True
    while changed:
        changed = False
        derived_list = list(derived.values())
        all_ports_map = {**seed_map, **derived}
        all_ports_list = list(all_ports_map.values())
        for spec in registry.adapters.values():
            for p in derived_list:
                applied = spec.apply(p, lattice)
                if applied is not None and str(applied) not in derived:
                    derived[str(applied)] = applied
                    changed = True
        for name in env_ok_tools:
            node = registry.nodes[name]
            if node.kind != "tool":
                continue
            for out_p in _node_outputs_requiring_derived(
                node, derived_list, all_ports_list, lattice
            ):
                if str(out_p) not in derived:
                    derived[str(out_p)] = out_p
                    changed = True

    reached = list(derived.values())
    return sum(
        1
        for goal in goal_ports
        if any(product_is_subtype(p, goal, lattice) for p in reached)
    )


def coarse_to_fine_route(
    seed_ports: Sequence[PortSpec],
    goal_ports: Sequence[PortSpec],
    env_ctx: EnvironmentContext,
    registry: Registry,
    lattice: DomainLattice,
    *,
    cost_fn: Any = None,
    tool_constraints: Mapping[str, Mapping[str, Any]] | None = None,
    category_overrides: Mapping[str, str] | None = None,
) -> CoarseToFineResult:
    """Bitmask -> Coarse Group Selection -> Fine Intra-Group Scoring ONLY."""
    price_fn = cost_fn if cost_fn is not None else _default_tool_cost

    # Step 1: Bitmask filtering (O(1) per tool).
    effective_ports = env_ctx.available_ports if env_ctx.available_ports else tuple(seed_ports)
    effective_ctx = EnvironmentContext(
        os_name=env_ctx.os_name,
        approved=env_ctx.approved,
        capabilities=env_ctx.capabilities,
        available_ports=effective_ports,
        banned_tools=env_ctx.banned_tools,
        require_priceable=env_ctx.require_priceable,
    )
    index = ConstraintBitmaskIndex(registry, lattice, tool_constraints=tool_constraints)
    eligible = index.eligible_tools(effective_ctx, lattice)
    all_nodes = frozenset(registry.nodes)
    bitmask_zeroed = all_nodes - eligible

    # Step 2: Coarse group selection (never calls price_fn on non-selected clusters).
    clusters = build_tool_clusters(registry, lattice, category_overrides=category_overrides)
    avail_for_outputs = effective_ports

    candidate_clusters: list[tuple[int, float, str, list[str], dict[str, float]]] = []
    for cid, cluster in clusters.items():
        elig_in_cluster = [t for t in cluster.tools if t in eligible]
        if not elig_in_cluster:
            continue

        direct_outs: list[PortSpec] = []
        seen_out: set[str] = set()
        for t in elig_in_cluster:
            for out_p in _node_outputs_for_ports(registry.nodes[t], avail_for_outputs, lattice):
                if str(out_p) not in seen_out:
                    seen_out.add(str(out_p))
                    direct_outs.append(out_p)

        if not direct_outs:
            continue

        direct_goal_hit = any(
            product_is_subtype(out_p, goal, lattice)
            for out_p in direct_outs
            for goal in goal_ports
        )
        produces_novel_type = any(
            not any(product_is_subtype(out_p, sp, lattice) for sp in seed_ports)
            for out_p in direct_outs
        )
        if not direct_goal_hit and not produces_novel_type:
            continue

        coverage = _reachable_goals_from_outputs(
            direct_outs,
            seed_ports,
            goal_ports,
            registry,
            lattice,
            effective_ctx,
            index,
        )
        if coverage <= 0:
            continue

        # Score ONLY tools inside this qualifying cluster.
        cluster_costs: dict[str, float] = {}
        for t in elig_in_cluster:
            node = registry.nodes[t]
            if cost_fn is None and node.kind == "tool" and not cost_model.is_priceable(t):
                continue
            try:
                cluster_costs[t] = float(price_fn(t))
            except ValueError:
                continue

        if not cluster_costs:
            continue

        min_cost = min(cluster_costs.values())
        candidate_clusters.append((coverage, min_cost, cid, list(cluster_costs), cluster_costs))

    candidate_clusters.sort(key=lambda item: (-item[0], item[1], item[2]))

    selected_clusters = tuple(item[2] for item in candidate_clusters)

    # Step 3: Fine intra-group ranking ONLY inside selected clusters.
    scored_entries: list[tuple[int, float, str]] = []
    tool_scores: dict[str, float] = {}
    for coverage, _min_cost, _cid, _tlist, c_costs in candidate_clusters:
        for t, cval in c_costs.items():
            tool_scores[t] = cval
            scored_entries.append((coverage, cval, t))

    scored_entries.sort(key=lambda item: (-item[0], item[1], item[2]))
    ranked_tools = tuple(item[2] for item in scored_entries)
    excluded_tools = all_nodes - frozenset(ranked_tools)

    return CoarseToFineResult(
        selected_clusters=selected_clusters,
        ranked_tools=ranked_tools,
        excluded_tools=excluded_tools,
        bitmask_zeroed=bitmask_zeroed,
        tool_scores=tool_scores,
    )


# --------------------------------------------------------------------------- #
# 3. Tool Knowledge Graph (TKG) & Personalized PageRank (PPR)
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class TKGEdge:
    src: str
    dst: str
    kind: str
    cost: float


@dataclass(frozen=True)
class TKGChain:
    tools: tuple[str, ...]
    data_hops: tuple[str, ...]
    states: tuple[str, ...]
    total_cost: float
    ppr_score: float


class ToolKnowledgeGraph:
    """Heterogeneous typed directed graph over data, tool, and state nodes."""

    def __init__(self, lattice: DomainLattice) -> None:
        self.lattice = lattice
        self.nodes: dict[str, str] = {}  # node_id -> "data" | "tool" | "state"
        self.edges: list[TKGEdge] = []
        self.out_edges: dict[str, list[TKGEdge]] = defaultdict(list)
        self.in_edges: dict[str, list[TKGEdge]] = defaultdict(list)
        self.data_ports: dict[str, PortSpec] = {}
        self.tool_names: dict[str, str] = {}
        self.tool_in_ports: dict[str, tuple[PortSpec, ...]] = {}
        self.out_dom_rules: dict[str, OutDomain] = {}
        self._edge_index: dict[tuple[str, str, str], int] = {}

    def add_node(self, node_id: str, kind: str) -> None:
        self.nodes[node_id] = kind

    def add_edge(self, src: str, dst: str, kind: str, cost: float) -> None:
        key = (src, dst, kind)
        existing_idx = self._edge_index.get(key)
        if existing_idx is not None:
            if cost < self.edges[existing_idx].cost:
                updated = TKGEdge(src, dst, kind, cost)
                self.edges[existing_idx] = updated
                for lst in (self.out_edges[src], self.in_edges[dst]):
                    for i, e in enumerate(lst):
                        if (e.src, e.dst, e.kind) == key:
                            lst[i] = updated
            return
        edge = TKGEdge(src, dst, kind, cost)
        self._edge_index[key] = len(self.edges)
        self.edges.append(edge)
        self.out_edges[src].append(edge)
        self.in_edges[dst].append(edge)


def _state_label_for_out(node: Node, out_port: PortSpec) -> str:
    out_leaf, _, _ = normalize(node.out)
    if out_leaf is VerdictDoc:
        return "state:verified"
    if out_leaf is FindingsDoc:
        return "state:findings"
    if out_leaf is SignaturesDoc:
        return "state:signatures"
    if out_port.dom not in (TOP_DOMAIN, "artifact"):
        return f"state:{out_port.dom.split(':', 1)[0]}"
    return f"state:{type_name(node.out).lower()}"


def build_tkg(
    registry: Registry,
    lattice: DomainLattice,
    *,
    domains: Sequence[str] | None = None,
    require_priceable: bool = True,
    adapter_stats: AdapterStats | None = None,
) -> ToolKnowledgeGraph:
    """Build a heterogeneous ToolKnowledgeGraph from registry and lattice."""
    tkg_cache_key: tuple[int, int, str, bool, tuple[str, ...] | None] | None = None
    if adapter_stats is None:
        dom_key = tuple(domains) if domains is not None else None
        tkg_cache_key = (
            id(registry),
            id(lattice),
            plan_cache.graph_fingerprint(registry.nodes),
            bool(require_priceable),
            dom_key,
        )
        with _RS_CACHE_LOCK:
            cached_tkg = _TKG_CACHE.get(tkg_cache_key)
        if cached_tkg is not None:
            return cached_tkg
    tkg = ToolKnowledgeGraph(lattice)

    def ensure_data_node(port: PortSpec) -> str:
        did = str(port)
        tkg.add_node(did, "data")
        tkg.data_ports.setdefault(did, port)
        return did

    included_tools: list[tuple[str, Node, float]] = []
    for name in sorted(registry.nodes):
        node = registry.nodes[name]
        if node.kind != "tool":
            continue
        p90 = cost_model.measured_p90(name)
        priceable = cost_model.is_priceable(name)
        if require_priceable and (p90 is None or not priceable):
            continue
        tool_cost = cost_model.derive_cost(p90) if (p90 is not None and priceable) else math.inf
        included_tools.append((name, node, tool_cost))
        tid = f"tool:{name}"
        tkg.add_node(tid, "tool")
        tkg.tool_names[tid] = name
        tkg.tool_in_ports[tid] = tuple(parse_port(t) for t in node.ins)
        if node.out_dom_rule is not None:
            tkg.out_dom_rules[tid] = node.out_dom_rule

    # Seed data ports from tools, adapters, and OutDomain expansions.
    for _name, node, _cost in included_tools:
        for t in node.ins:
            ensure_data_node(parse_port(t))
        if node.out_dom_rule is None:
            ensure_data_node(parse_port(node.out))
        elif node.out_dom_rule.allowed is not None:
            base = parse_port(node.out)
            for dom in sorted(node.out_dom_rule.allowed):
                ensure_data_node(PortSpec(base.py, dom))

    for spec in registry.adapters.values():
        ensure_data_node(PortSpec(spec.py_in, spec.dom_req or TOP_DOMAIN))
        if spec.dom_out != KEEP:
            ensure_data_node(PortSpec(spec.py_out, spec.dom_out))
        elif spec.dom_req is not None:
            ensure_data_node(PortSpec(spec.py_out, spec.dom_req))
        else:
            ensure_data_node(PortSpec(spec.py_out, TOP_DOMAIN))

    known_domains = set(_known_lattice_domains(registry, lattice))
    if domains is not None:
        known_domains.update(domains)
    known_domains.discard(TOP_DOMAIN)

    # Expand OutDomain ports across known compatible input domains.
    for _name, node, _cost in included_tools:
        if node.out_dom_rule is None or not node.ins:
            continue
        in0 = parse_port(node.ins[0])
        rest = tuple(parse_port(t) for t in node.ins[1:])
        for dom in sorted(known_domains):
            if not lattice.is_subtype(dom, in0.dom):
                continue
            resolved = resolve_out_port(node, (PortSpec(in0.py, dom),) + rest)
            if node.out_dom_rule.allowed is not None and resolved.dom not in node.out_dom_rule.allowed:
                continue
            if resolved.dom == TOP_DOMAIN or resolved.dom in lattice.parent or ":" in resolved.dom:
                ensure_data_node(resolved)

    # Expand adapter outputs from known data ports.
    for spec in registry.adapters.values():
        for p in list(tkg.data_ports.values()):
            out_p = spec.apply(p, lattice)
            if out_p is not None:
                ensure_data_node(out_p)

    # Wire data <-> tool edges and state <-> tool edges.
    all_ports = list(tkg.data_ports.items())
    for name, node, tool_cost in included_tools:
        tid = f"tool:{name}"
        in_specs = [parse_port(t) for t in node.ins]
        for want in in_specs:
            for did, avail_port in all_ports:
                if product_is_subtype(avail_port, want, lattice):
                    tkg.add_edge(did, tid, "input", 0.0)
            if want.dom not in (TOP_DOMAIN, "artifact"):
                s_pre = f"state:{want.dom.split(':', 1)[0]}"
                tkg.add_node(s_pre, "state")
                tkg.add_edge(s_pre, tid, "state_pre", 0.0)

        if node.execution_tier != "fast_static":
            tkg.add_node("state:approved", "state")
            tkg.add_edge("state:approved", tid, "state_pre", 0.0)

        if node.out_dom_rule is None:
            out_p = parse_port(node.out)
            out_did = ensure_data_node(out_p)
            tkg.add_edge(tid, out_did, "output", tool_cost)
            s_post = _state_label_for_out(node, out_p)
            tkg.add_node(s_post, "state")
            tkg.add_edge(tid, s_post, "state_post", 0.0)
        else:
            for out_p in _expand_node_out_ports(node, lattice, sorted(known_domains)):
                out_did = ensure_data_node(out_p)
                tkg.add_edge(tid, out_did, "output", tool_cost)
                s_post = _state_label_for_out(node, out_p)
                tkg.add_node(s_post, "state")
                tkg.add_edge(tid, s_post, "state_post", 0.0)

    # Wire data -> data subtype and adapter edges.
    port_items = list(tkg.data_ports.items())
    for src_id, src_port in port_items:
        for dst_id, dst_port in port_items:
            if src_id != dst_id and product_is_subtype(src_port, dst_port, lattice):
                tkg.add_edge(src_id, dst_id, "subtype", 0.0)
        for spec in registry.adapters.values():
            out_p = spec.apply(src_port, lattice)
            if out_p is not None:
                dst_id = ensure_data_node(out_p)
                if dst_id != src_id:
                    adapter_cost = (
                        adapter_stats.cost_multiplier(spec.name)
                        if adapter_stats is not None
                        else 1.0
                    )
                    tkg.add_edge(src_id, dst_id, "adapter", adapter_cost)

    if tkg_cache_key is not None:
        with _RS_CACHE_LOCK:
            if len(_TKG_CACHE) >= 64:
                _TKG_CACHE.clear()
            _TKG_CACHE[tkg_cache_key] = tkg
    return tkg


def _resolve_seed_node_id(tkg: ToolKnowledgeGraph, seed: Any) -> str | None:
    s = str(seed)
    if s in tkg.nodes:
        return s
    if f"tool:{s}" in tkg.nodes:
        return f"tool:{s}"
    if f"state:{s}" in tkg.nodes:
        return f"state:{s}"
    return None


def personalized_pagerank(
    tkg: ToolKnowledgeGraph,
    seed_nodes: Sequence[Any],
    *,
    damping: float = 0.85,
    max_iter: int = 100,
    tol: float = 1e-9,
    allowed_tools: frozenset[str] | None = None,
) -> dict[str, float]:
    """Pure power-iteration PPR with uniform transitions and dangling-mass teleportation."""
    if (
        not isinstance(damping, (int, float))
        or isinstance(damping, bool)
        or not math.isfinite(damping)
        or not (0.0 <= damping <= 1.0)
    ):
        raise ValueError(f"damping must be finite in [0.0, 1.0], got {damping!r}")
    if not isinstance(max_iter, int) or isinstance(max_iter, bool) or max_iter < 0:
        raise ValueError(f"max_iter must be a non-negative int, got {max_iter!r}")

    if not tkg.nodes:
        return {}

    active_nodes = [
        nid
        for nid, kind in tkg.nodes.items()
        if kind != "tool" or allowed_tools is None or tkg.tool_names[nid] in allowed_tools
    ]
    active_set = set(active_nodes)

    valid_seeds: list[str] = []
    seen_seeds: set[str] = set()
    for raw in seed_nodes:
        nid = _resolve_seed_node_id(tkg, raw)
        if nid is not None and nid in active_set and nid not in seen_seeds:
            seen_seeds.add(nid)
            valid_seeds.append(nid)

    if not valid_seeds:
        raise ValueError("no valid seed nodes present in TKG")

    seed_weight = 1.0 / len(valid_seeds)
    s: dict[str, float] = {nid: seed_weight for nid in valid_seeds}

    adj: dict[str, list[str]] = {}
    for nid in active_nodes:
        targets = [e.dst for e in tkg.out_edges.get(nid, ()) if e.dst in active_set]
        adj[nid] = targets

    ranks: dict[str, float] = {nid: s.get(nid, 0.0) for nid in active_nodes}
    teleport = 1.0 - damping

    for _ in range(max_iter):
        dangling_mass = sum(ranks[nid] for nid in active_nodes if not adj[nid])
        base_factor = teleport + damping * dangling_mass
        next_ranks: dict[str, float] = {
            nid: base_factor * s.get(nid, 0.0) for nid in active_nodes
        }
        for nid in active_nodes:
            nbrs = adj[nid]
            if nbrs:
                share = damping * ranks[nid] / len(nbrs)
                for dst in nbrs:
                    next_ranks[dst] += share
        diff = sum(abs(next_ranks[nid] - ranks[nid]) for nid in active_nodes)
        ranks = next_ranks
        if diff <= tol:
            break

    return ranks


def _tool_post_states(tkg: ToolKnowledgeGraph, tool_id: str) -> tuple[str, ...]:
    return tuple(
        sorted({e.dst for e in tkg.out_edges.get(tool_id, ()) if e.kind == "state_post"})
    )


def _match_tool_inputs(
    req_ins: tuple[PortSpec, ...],
    cur_port: PortSpec | None,
    avail_ports: Sequence[PortSpec],
    lattice: DomainLattice,
) -> tuple[PortSpec, ...] | None:
    """Verify every required input port is satisfied and return a matched tuple."""
    if not req_ins:
        return ()
    if cur_port is not None and not any(
        product_is_subtype(cur_port, want, lattice) for want in req_ins
    ):
        return None
    matched: list[PortSpec] = []
    for want in req_ins:
        if cur_port is not None and product_is_subtype(cur_port, want, lattice):
            matched.append(cur_port)
            continue
        hit = next((p for p in avail_ports if product_is_subtype(p, want, lattice)), None)
        if hit is None:
            return None
        matched.append(hit)
    return tuple(matched)


def discover_tkg_chains(
    tkg: ToolKnowledgeGraph,
    seed_ports: Sequence[PortSpec],
    goal_ports: Sequence[PortSpec],
    *,
    allowed_tools: frozenset[str] | None = None,
    max_hops: int = 6,
) -> list[TKGChain]:
    """Discover ordered bridging chains over TKG via Dijkstra + PPR relevance."""
    if not seed_ports or not goal_ports or not tkg.data_ports:
        return []

    start_nodes: list[str] = []
    for sp in seed_ports:
        sid = str(sp)
        if sid in tkg.data_ports and sid not in start_nodes:
            start_nodes.append(sid)
        for did, dport in sorted(tkg.data_ports.items()):
            if product_is_subtype(sp, dport, tkg.lattice) and did not in start_nodes:
                start_nodes.append(did)

    if not start_nodes:
        return []

    ppr = personalized_pagerank(tkg, start_nodes, allowed_tools=allowed_tools)

    # Build a lookup of each seed port's original domain to keep OutDomain steps sound.
    seed_domain_map: dict[str, str] = {}
    for sp in seed_ports:
        seed_domain_map[str(sp)] = sp.dom
        for did, dport in tkg.data_ports.items():
            if product_is_subtype(sp, dport, tkg.lattice):
                seed_domain_map.setdefault(did, sp.dom)

    initial_avail: tuple[PortSpec, ...] = tuple({str(sp): sp for sp in seed_ports}.values())

    def is_goal_data(did: str) -> bool:
        dport = tkg.data_ports.get(did)
        if dport is None:
            return False
        return any(product_is_subtype(dport, g, tkg.lattice) for g in goal_ports)

    # Dijkstra over (cost, hop_count, counter, node_id, tools, data_hops, states, concrete_dom, avail_ports)
    pq: list[
        tuple[
            float,
            int,
            int,
            str,
            tuple[str, ...],
            tuple[str, ...],
            tuple[str, ...],
            str,
            tuple[PortSpec, ...],
        ]
    ] = []
    counter = 0
    for sid in start_nodes:
        s_port = tkg.data_ports.get(sid)
        avail = initial_avail
        if s_port is not None and all(str(s_port) != str(p) for p in avail):
            avail = avail + (s_port,)
        heapq.heappush(
            pq,
            (
                0.0,
                0,
                counter,
                sid,
                (),
                (sid,),
                (),
                seed_domain_map.get(sid, TOP_DOMAIN),
                avail,
            ),
        )
        counter += 1

    best_cost_by_sig: dict[tuple[str, tuple[str, ...]], float] = {}
    discovered: dict[tuple[str, ...], TKGChain] = {}

    while pq:
        cost, hops, _cnt, cur_id, tools, data_hops, states, cur_dom, avail_ports = heapq.heappop(pq)

        if is_goal_data(cur_id):
            if tools not in discovered or cost < discovered[tools].total_cost:
                score = (
                    sum(ppr.get(f"tool:{t}", 0.0) for t in tools)
                    + sum(ppr.get(d, 0.0) for d in data_hops)
                    + sum(ppr.get(st, 0.0) for st in states)
                )
                discovered[tools] = TKGChain(
                    tools=tools,
                    data_hops=data_hops,
                    states=states,
                    total_cost=cost,
                    ppr_score=score,
                )
            continue

        if hops >= max_hops:
            continue

        cur_port_obj = tkg.data_ports.get(cur_id)
        if cur_port_obj is not None and cur_dom not in (TOP_DOMAIN, "artifact"):
            effective_cur_port: PortSpec | None = PortSpec(cur_port_obj.py, cur_dom)
        else:
            effective_cur_port = cur_port_obj

        for edge in tkg.out_edges.get(cur_id, ()):
            if not math.isfinite(edge.cost):
                continue

            if edge.kind in ("subtype", "adapter"):
                nxt_did = edge.dst
                if nxt_did in data_hops:
                    continue
                nxt_dom = cur_dom
                dst_port = tkg.data_ports.get(nxt_did)
                if edge.kind == "adapter" and dst_port is not None and dst_port.dom != TOP_DOMAIN:
                    nxt_dom = dst_port.dom
                nxt_avail = avail_ports
                if dst_port is not None and all(str(dst_port) != str(p) for p in nxt_avail):
                    nxt_avail = nxt_avail + (dst_port,)
                nxt_cost = cost + edge.cost
                nxt_hops = hops + (1 if edge.kind == "adapter" else 0)
                sig = (nxt_did, tools)
                if nxt_cost < best_cost_by_sig.get(sig, float("inf")):
                    best_cost_by_sig[sig] = nxt_cost
                    heapq.heappush(
                        pq,
                        (
                            nxt_cost,
                            nxt_hops,
                            counter,
                            nxt_did,
                            tools,
                            data_hops + (nxt_did,),
                            states,
                            nxt_dom,
                            nxt_avail,
                        ),
                    )
                    counter += 1

            elif edge.kind == "input":
                tid = edge.dst
                tname = tkg.tool_names.get(tid)
                if tname is None:
                    continue
                if allowed_tools is not None and tname not in allowed_tools:
                    continue
                if tname in tools:
                    continue

                req_ins = tkg.tool_in_ports.get(tid, ())
                if req_ins:
                    matched_ins = _match_tool_inputs(
                        req_ins, effective_cur_port, avail_ports, tkg.lattice
                    )
                    if matched_ins is None:
                        continue
                else:
                    matched_ins = ()

                out_rule = tkg.out_dom_rules.get(tid)
                expected_dom: str | None = None
                if out_rule is not None and matched_ins:
                    resolved_dom = out_rule.resolve(matched_ins)
                    if (
                        (out_rule.allowed is None or resolved_dom in out_rule.allowed)
                        and resolved_dom != TOP_DOMAIN
                        and (resolved_dom in tkg.lattice.parent or ":" in resolved_dom)
                    ):
                        expected_dom = resolved_dom

                post_states = _tool_post_states(tkg, tid)
                for out_e in tkg.out_edges.get(tid, ()):
                    if out_e.kind != "output" or not math.isfinite(out_e.cost):
                        continue
                    out_did = out_e.dst
                    if out_did in data_hops:
                        continue
                    out_port = tkg.data_ports.get(out_did)
                    if expected_dom is not None and out_port is not None and out_port.dom != expected_dom:
                        continue
                    nxt_tools = tools + (tname,)
                    nxt_cost = cost + edge.cost + out_e.cost
                    nxt_states = tuple(dict.fromkeys(states + post_states))
                    nxt_dom = (
                        out_port.dom
                        if (out_port is not None and out_port.dom != TOP_DOMAIN)
                        else cur_dom
                    )
                    nxt_avail = avail_ports
                    if out_port is not None and all(str(out_port) != str(p) for p in nxt_avail):
                        nxt_avail = nxt_avail + (out_port,)
                    sig = (out_did, nxt_tools)
                    if nxt_cost < best_cost_by_sig.get(sig, float("inf")):
                        best_cost_by_sig[sig] = nxt_cost
                        heapq.heappush(
                            pq,
                            (
                                nxt_cost,
                                hops + 1,
                                counter,
                                out_did,
                                nxt_tools,
                                data_hops + (out_did,),
                                nxt_states,
                                nxt_dom,
                                nxt_avail,
                            ),
                        )
                        counter += 1

    chains = list(discovered.values())
    chains.sort(key=lambda c: (c.total_cost, -c.ppr_score, len(c.tools), c.tools))
    return chains
