"""graph_visualizer.py -- Zero-dependency Mermaid flowchart & JSON topology exporter.

Inspects the live `REG` tool-graph (`typed_graph.REG`, `DomainLattice`, and
empirical `cost_model.measured_p90` / `derive_cost`) to export:
  1. `export_topology_stats()`: exact counts of nodes, domains, subtype edges,
     connected nodes, dead-end sinks, empirical p90 distribution, and acyclic
     DAG max depth.
  2. `export_mermaid_dag()`: valid, quoted-label Mermaid `flowchart LR`/`TD`
     in O(E) bipartite Port -> Tool -> Port form (optionally filtered by domain).
  3. `export_topology_json()`: compact JSON topology export.

Pure Python stdlib + existing repo modules only. Zero hardcoded TOOL_P90 floats,
zero hand-tuned weights.

    python graph_visualizer.py [--format mermaid|json] [--domain pe] [--direction LR]
"""
from __future__ import annotations

import argparse
import json
import re
from collections import deque
from statistics import median
from typing import Any

__all__ = [
    "export_mermaid_dag",
    "export_topology_json",
    "export_topology_stats",
    "main",
]

_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_]")


def _sanitize_id(prefix: str, raw: str) -> str:
    cleaned = _SAFE_ID_RE.sub("_", raw).strip("_")
    return f"{prefix}_{cleaned or 'node'}"


def _quote_label(text: str) -> str:
    return text.replace('"', "'").replace("\n", " ")


def _format_p90(p90_s: float | None) -> str:
    if p90_s is None:
        return "unmeasured"
    if p90_s < 0.001:
        return f"{p90_s * 1e6:.0f}us"
    if p90_s < 1.0:
        return f"{p90_s * 1e3:.1f}ms"
    return f"{p90_s:.2f}s"


def _resolve_graph(registry: Any = None, lattice: Any = None) -> tuple[Any, Any]:
    if registry is not None and lattice is not None:
        return registry, lattice
    import planner_runtime as P  # noqa: PLC0415
    from typed_graph import REG  # noqa: PLC0415

    return (registry if registry is not None else REG), (lattice if lattice is not None else P.LAT)


def _compute_dag_max_depth(
    node_names: list[str],
    adj: dict[str, set[str]],
) -> int:
    """Longest simple path length over the Tarjan-condensed DAG (handles self/2-cycles)."""
    if not node_names:
        return 0

    # Tarjan SCC so cyclic pairs (e.g. pe -> upx_unpack -> pe) collapse cleanly.
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    comp_of: dict[str, int] = {}
    comp_size: list[int] = []

    def _strongconnect(start: str) -> None:
        nonlocal index_counter
        call_stack: list[tuple[str, Any]] = [(start, iter(sorted(adj.get(start, ()))))]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, it = call_stack[-1]
            try:
                w = next(it)
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, iter(sorted(adj.get(w, ())))))
                elif w in on_stack and indices[w] < lowlink[v]:
                    lowlink[v] = indices[w]
            except StopIteration:
                call_stack.pop()
                if lowlink[v] == indices[v]:
                    cid = len(comp_size)
                    sz = 0
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        comp_of[w] = cid
                        sz += 1
                        if w == v:
                            break
                    comp_size.append(sz)
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]

    for n in node_names:
        if n not in indices:
            _strongconnect(n)

    num_c = len(comp_size)
    c_adj: list[set[int]] = [set() for _ in range(num_c)]
    indeg = [0] * num_c
    for u in node_names:
        cu = comp_of[u]
        for v in adj.get(u, ()):
            cv = comp_of[v]
            if cu != cv and cv not in c_adj[cu]:
                c_adj[cu].add(cv)
                indeg[cv] += 1

    # Longest path in condensed DAG (each SCC contributes 1 hop)
    q: deque[int] = deque(c for c in range(num_c) if indeg[c] == 0)
    dist = [1] * num_c
    while q:
        u = q.popleft()
        for v in c_adj[u]:
            if dist[u] + 1 > dist[v]:
                dist[v] = dist[u] + 1
            indeg[v] -= 1
            if indeg[v] == 0:
                q.append(v)

    return max(dist, default=0)


def export_topology_stats(
    registry: Any = None,
    lattice: Any = None,
    *,
    include_unpriceable: bool = True,
) -> dict[str, Any]:
    """Inspect live `REG` graph and return structured topology & empirical p90 statistics."""
    import cost_model  # noqa: PLC0415
    from typed_graph import parse_port, product_is_subtype  # noqa: PLC0415

    reg, lat = _resolve_graph(registry, lattice)

    selected: list[tuple[str, Any, tuple[Any, ...], Any, float | None, float | None]] = []
    unpriceable_nodes: list[str] = []
    tool_count = 0
    adapter_count = 0
    domains_used: set[str] = set()

    for name in sorted(reg.nodes):
        node = reg.nodes[name]
        if node.kind not in ("tool", "adapter"):
            continue
        p90 = cost_model.measured_p90(name)
        priceable = cost_model.is_priceable(name)
        cost_val: float | None = None
        if priceable and p90 is not None:
            try:
                cost_val = cost_model.derive_cost(p90)
            except ValueError:
                cost_val = None
        if not priceable:
            unpriceable_nodes.append(name)
            if not include_unpriceable:
                continue
        if node.kind == "tool":
            tool_count += 1
        else:
            adapter_count += 1
        in_ports = tuple(parse_port(t) for t in node.ins)
        out_port = parse_port(node.out)
        for p in in_ports:
            domains_used.add(p.dom)
        domains_used.add(out_port.dom)
        selected.append((name, node, in_ports, out_port, p90, cost_val))

    # Build directed tool->tool dependency graph via port subtyping
    adj: dict[str, set[str]] = {name: set() for name, *_ in selected}
    in_deg: dict[str, int] = {name: 0 for name, *_ in selected}
    for src_name, _sn, _sins, sout, _sp, _sc in selected:
        for dst_name, _dn, dins, _dout, _dp, _dc in selected:
            if src_name == dst_name:
                continue
            if any(product_is_subtype(sout, want, lat) for want in dins):
                adj[src_name].add(dst_name)
                in_deg[dst_name] += 1

    node_names = [name for name, *_ in selected]
    connected_nodes = [n for n in node_names if in_deg[n] > 0 or len(adj[n]) > 0]
    dead_end_nodes = sorted(n for n in node_names if len(adj[n]) == 0)
    isolated_nodes = sorted(n for n in node_names if in_deg[n] == 0 and len(adj[n]) == 0)
    max_depth = _compute_dag_max_depth(node_names, adj)

    measured_pairs = [(p90, name) for name, _n, _i, _o, p90, _c in selected if p90 is not None]
    measured_pairs.sort()
    p90_vals = [p for p, _ in measured_pairs]
    p90_summary: dict[str, Any] = {
        "measured_count": len(p90_vals),
        "min_p90_s": round(p90_vals[0], 6) if p90_vals else None,
        "median_p90_s": round(float(median(p90_vals)), 6) if p90_vals else None,
        "max_p90_s": round(p90_vals[-1], 6) if p90_vals else None,
        "fastest_tool": measured_pairs[0][1] if measured_pairs else None,
        "slowest_tool": measured_pairs[-1][1] if measured_pairs else None,
    }

    lattice_domains = set(lat.parent.keys()) | set(lat.parent.values())
    nodes_meta = [
        {
            "name": name,
            "kind": node.kind,
            "tier": getattr(node, "execution_tier", "fast_static"),
            "inputs": [str(p) for p in in_ports],
            "output": str(out_port),
            "p90_s": round(p90, 6) if p90 is not None else None,
            "cost": round(cost_val, 6) if cost_val is not None else None,
            "in_degree": in_deg[name],
            "out_degree": len(adj[name]),
        }
        for name, node, in_ports, out_port, p90, cost_val in selected
    ]

    return {
        "total_nodes": len(selected),
        "tool_count": tool_count,
        "adapter_count": adapter_count,
        "priceable_count": sum(1 for _, _, _, _, _, c in selected if c is not None),
        "unpriceable_count": len(unpriceable_nodes),
        "unpriceable_nodes": sorted(unpriceable_nodes),
        "domains_referenced": len(domains_used),
        "domains": sorted(domains_used),
        "lattice_domains": len(lattice_domains),
        "subtype_edges": len(lat.parent),
        "connected_count": len(connected_nodes),
        "dead_end_count": len(dead_end_nodes),
        "dead_end_nodes": dead_end_nodes,
        "isolated_count": len(isolated_nodes),
        "isolated_nodes": isolated_nodes,
        "max_depth": max_depth,
        "p90_summary": p90_summary,
        "nodes": nodes_meta,
    }


def export_mermaid_dag(
    registry: Any = None,
    lattice: Any = None,
    *,
    direction: str = "LR",
    domain_filter: str | None = None,
    include_unpriceable: bool = False,
    max_nodes: int | None = None,
) -> str:
    """Export the live `REG` graph as a valid O(E) bipartite Mermaid flowchart."""
    if direction not in ("LR", "TD", "TB", "RL", "BT"):
        raise ValueError(f"unsupported Mermaid direction: {direction!r}")

    import cost_model  # noqa: PLC0415
    from typed_graph import parse_port  # noqa: PLC0415

    reg, lat = _resolve_graph(registry, lattice)

    entries: list[tuple[str, Any, tuple[Any, ...], Any, float | None]] = []
    for name in sorted(reg.nodes):
        node = reg.nodes[name]
        if node.kind not in ("tool", "adapter"):
            continue
        if not include_unpriceable and not cost_model.is_priceable(name):
            continue
        in_ports = tuple(parse_port(t) for t in node.ins)
        out_port = parse_port(node.out)
        if domain_filter is not None:
            dom_hit = (
                out_port.dom == domain_filter
                or lat.is_subtype(out_port.dom, domain_filter)
                or any(
                    p.dom == domain_filter
                    or lat.is_subtype(domain_filter, p.dom)
                    or lat.is_subtype(p.dom, domain_filter)
                    for p in in_ports
                )
            )
            if not dom_hit:
                continue
        p90 = cost_model.measured_p90(name)
        entries.append((name, node, in_ports, out_port, p90))

    if max_nodes is not None and max_nodes >= 0:
        entries = entries[:max_nodes]

    lines: list[str] = [f"flowchart {direction}"]
    port_ids: dict[str, str] = {}
    edge_set: set[tuple[str, str]] = set()

    def _ensure_port(port_str: str) -> str:
        pid = port_ids.get(port_str)
        if pid is None:
            pid = _sanitize_id("p", f"{len(port_ids)}_{port_str}")
            port_ids[port_str] = pid
            lines.append(f'    {pid}(["{_quote_label(port_str)}"])')
        return pid

    for name, node, in_ports, out_port, p90 in entries:
        tid = _sanitize_id("t" if node.kind == "tool" else "a", name)
        label = _quote_label(f"{name} ({_format_p90(p90)})")
        if node.kind == "adapter":
            lines.append(f'    {tid}{{{{"{label}"}}}}')
        else:
            lines.append(f'    {tid}["{label}"]')

        out_pid = _ensure_port(str(out_port))
        for inp in in_ports:
            in_pid = _ensure_port(str(inp))
            if (in_pid, tid) not in edge_set:
                edge_set.add((in_pid, tid))
                lines.append(f"    {in_pid} --> {tid}")
        if (tid, out_pid) not in edge_set:
            edge_set.add((tid, out_pid))
            lines.append(f"    {tid} --> {out_pid}")

    return "\n".join(lines) + "\n"


def export_topology_json(
    registry: Any = None,
    lattice: Any = None,
    *,
    include_unpriceable: bool = True,
) -> str:
    """Return compact JSON representation of `export_topology_stats(...)`."""
    stats = export_topology_stats(
        registry=registry,
        lattice=lattice,
        include_unpriceable=include_unpriceable,
    )
    try:
        import fast_serializer  # noqa: PLC0415

        return fast_serializer.fast_dumps_str(stats)
    except ImportError:
        return json.dumps(stats, ensure_ascii=False, indent=2, default=str)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export tool-graph topology as Mermaid or JSON.")
    parser.add_argument("--format", choices=("mermaid", "json"), default="mermaid")
    parser.add_argument("--direction", choices=("LR", "TD", "TB", "RL", "BT"), default="LR")
    parser.add_argument("--domain", default=None, help="Filter Mermaid flowchart to a domain (e.g. pe, apk).")
    parser.add_argument("--include-unpriceable", action="store_true")
    parser.add_argument("--max-nodes", type=int, default=None)
    args = parser.parse_args(argv)

    if args.format == "json":
        print(export_topology_json(include_unpriceable=args.include_unpriceable or True))
    else:
        print(
            export_mermaid_dag(
                direction=args.direction,
                domain_filter=args.domain,
                include_unpriceable=args.include_unpriceable,
                max_nodes=args.max_nodes,
            ),
            end="",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
