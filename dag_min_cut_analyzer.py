"""dag_min_cut_analyzer.py -- Exact Edmonds-Karp Max-Flow / Min-Cut & Menger's Theorem Analyzer.

Computes exact internal vertex-connectivity, minimum vertex cut (single points of failure),
and explicit vertex-disjoint tool chains over the live 126-tool DAG using vertex-splitting
Edmonds-Karp BFS max-flow (zero hand-tuned weights, zero hardcoded TOOL_P90 floats, zero PII):
  * `analyze_dag_min_cut(nodes, edges, source, sink)` -> exact Menger vertex connectivity,
    minimal disconnecting `min_vertex_cut`, and explicit `vertex_disjoint_paths`.
  * `analyze_domain_resilience(*, domain="pe", sink="evaluate_verdict")` -> live 126-tool
    resilience from virtual `domain:<domain>` seed to `evaluate_verdict`.

    python dag_min_cut_analyzer.py [--domain pe] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import deque
from collections.abc import Iterable, Sequence
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "analyze_dag_min_cut",
    "analyze_domain_resilience",
    "main",
]

SCHEMA_VERSION = "rewb.dag_mincut.v1"


class _Edge:
    __slots__ = ("to", "rev", "cap", "orig_cap")

    def __init__(self, to: int, rev: int, cap: int) -> None:
        self.to = to
        self.rev = rev
        self.cap = cap
        self.orig_cap = cap


def _add_edge(graph: list[list[_Edge]], u: int, v: int, cap: int) -> None:
    fwd = _Edge(v, len(graph[v]), cap)
    bwd = _Edge(u, len(graph[u]), 0)
    graph[u].append(fwd)
    graph[v].append(bwd)


def _edmonds_karp(graph: list[list[_Edge]], src: int, dst: int) -> int:
    n = len(graph)
    max_flow = 0
    while True:
        parent_node = [-1] * n
        parent_edge: list[_Edge | None] = [None] * n
        parent_node[src] = src
        q: deque[int] = deque([src])
        while q and parent_node[dst] == -1:
            u = q.popleft()
            for edge in graph[u]:
                if edge.cap > 0 and parent_node[edge.to] == -1:
                    parent_node[edge.to] = u
                    parent_edge[edge.to] = edge
                    if edge.to == dst:
                        break
                    q.append(edge.to)
        if parent_node[dst] == -1:
            break

        bottleneck = sys.maxsize
        cur = dst
        while cur != src:
            e = parent_edge[cur]
            assert e is not None
            if e.cap < bottleneck:
                bottleneck = e.cap
            cur = parent_node[cur]

        cur = dst
        while cur != src:
            e = parent_edge[cur]
            assert e is not None
            prev = parent_node[cur]
            e.cap -= bottleneck
            graph[e.to][e.rev].cap += bottleneck
            cur = prev
        max_flow += bottleneck

    return max_flow


def _residual_reachable(graph: list[list[_Edge]], src: int) -> set[int]:
    seen: set[int] = {src}
    q: deque[int] = deque([src])
    while q:
        u = q.popleft()
        for edge in graph[u]:
            if edge.cap > 0 and edge.to not in seen:
                seen.add(edge.to)
                q.append(edge.to)
    return seen


def _is_reachable_after_removal(
    adj: dict[str, list[str]],
    source: str,
    sink: str,
    removed: set[str],
) -> bool:
    if source in removed or sink in removed:
        return False
    seen: set[str] = {source}
    q: deque[str] = deque([source])
    while q:
        u = q.popleft()
        if u == sink:
            return True
        for v in adj.get(u, ()):
            if v not in removed and v not in seen:
                seen.add(v)
                q.append(v)
    return False


def analyze_dag_min_cut(
    nodes: Iterable[str],
    edges: Sequence[tuple[str, str]],
    source: str,
    sink: str,
) -> dict[str, Any]:
    """Compute exact Menger vertex-connectivity, min vertex cut, and disjoint paths."""
    started = time.perf_counter()
    if source == sink:
        raise ValueError("source and sink must be distinct")

    node_set: set[str] = {str(n) for n in nodes}
    node_set.add(source)
    node_set.add(sink)
    sorted_nodes = sorted(node_set)
    idx_of = {name: i for i, name in enumerate(sorted_nodes)}
    n = len(sorted_nodes)
    inf_cap = n + 1

    adj_set: dict[str, set[str]] = {name: set() for name in sorted_nodes}
    direct_edge = False
    for raw_u, raw_v in edges:
        u, v = str(raw_u), str(raw_v)
        if u == v or u not in idx_of or v not in idx_of:
            continue
        if u == source and v == sink:
            direct_edge = True
            continue
        adj_set[u].add(v)
    adj = {name: sorted(adj_set[name]) for name in sorted_nodes}
    edge_count = sum(len(vs) for vs in adj.values())

    # Vertex-splitting flow network: v_in = 2*i, v_out = 2*i + 1.
    graph: list[list[_Edge]] = [[] for _ in range(2 * n)]
    for i, name in enumerate(sorted_nodes):
        cap = inf_cap if name in (source, sink) else 1
        _add_edge(graph, 2 * i, 2 * i + 1, cap)
    for u, vs in adj.items():
        u_out = 2 * idx_of[u] + 1
        for v in vs:
            v_in = 2 * idx_of[v]
            _add_edge(graph, u_out, v_in, inf_cap)

    src_out = 2 * idx_of[source] + 1
    dst_in = 2 * idx_of[sink]
    max_flow = _edmonds_karp(graph, src_out, dst_in)

    # Exact minimum vertex cut from residual graph reachability.
    reachable = _residual_reachable(graph, src_out)
    min_vertex_cut: list[str] = []
    for i, name in enumerate(sorted_nodes):
        if name in (source, sink):
            continue
        if (2 * i) in reachable and (2 * i + 1) not in reachable:
            min_vertex_cut.append(name)

    # Decompose integral flow into explicit internally vertex-disjoint paths.
    # Build mutable positive-flow adjacency: f(a -> b) = orig_cap - cap > 0.
    flow_adj: list[list[list[int]]] = [[] for _ in range(2 * n)]
    for u_idx in range(2 * n):
        for edge in graph[u_idx]:
            used = edge.orig_cap - edge.cap
            if edge.orig_cap > 0 and used > 0:
                flow_adj[u_idx].append([edge.to, used])

    disjoint_paths: list[list[str]] = []
    for _ in range(max_flow):
        path_nodes: list[str] = [source]
        cur = src_out
        visited_in_walk: set[int] = {cur}
        while cur != dst_in:
            advanced = False
            for entry in flow_adj[cur]:
                nxt, rem = entry
                if rem > 0 and nxt not in visited_in_walk:
                    entry[1] -= 1
                    visited_in_walk.add(nxt)
                    if nxt % 2 == 0:
                        path_nodes.append(sorted_nodes[nxt // 2])
                    cur = nxt
                    advanced = True
                    break
            if not advanced:
                break
        if path_nodes[-1] == sink:
            disjoint_paths.append(path_nodes)

    disjoint_paths.sort()
    cut_verified = not _is_reachable_after_removal(adj, source, sink, set(min_vertex_cut))

    return {
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "sink": sink,
        "node_count": n,
        "edge_count": edge_count,
        "direct_source_sink_edge": direct_edge,
        "vertex_connectivity": max_flow,
        "fault_tolerance": max(0, max_flow - 1),
        "single_point_of_failure": len(min_vertex_cut) == 1,
        "min_vertex_cut": min_vertex_cut,
        "cut_disconnect_verified": cut_verified,
        "vertex_disjoint_paths": disjoint_paths,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_domain_resilience(
    *,
    domain: str = "pe",
    sink: str = "evaluate_verdict",
    include_slow: bool = True,
) -> dict[str, Any]:
    """Run exact Menger vertex-connectivity from virtual `domain:<domain>` to `sink` on live DAG."""
    import cost_model  # noqa: PLC0415
    import dag_critical_path  # noqa: PLC0415
    import dag_dot_exporter  # noqa: PLC0415
    import planner_runtime as pr  # noqa: PLC0415
    import tools_re  # noqa: PLC0415
    from typed_graph import REG, PortSpec, is_subtype, parse_port  # noqa: PLC0415

    snap = dag_dot_exporter.build_dag_snapshot()
    priceable_tools = [
        row
        for row in (snap.get("tools") or [])
        if cost_model.measured_p90(str(row["id"])) is not None
        and (include_slow or row.get("tier") == "fast_static")
    ]
    priceable_ids = {str(row["id"]) for row in priceable_tools}
    filtered_snap = {**snap, "tools": priceable_tools}
    tool_edges = dag_critical_path._extract_tool_edges_from_snapshot(filtered_snap, pr.LAT, REG)  # noqa: SLF001

    virtual_source = f"domain:{domain}"
    seed_port = PortSpec(tools_re.ArtifactPath, domain)
    seed_edges: list[tuple[str, str]] = []
    for tid in sorted(priceable_ids):
        node = REG.nodes.get(tid)
        if node is None:
            continue
        for raw_in in node.ins:
            in_spec = parse_port(raw_in)
            if is_subtype(seed_port.py, in_spec.py) and (
                seed_port.dom == in_spec.dom or pr.LAT.is_subtype(seed_port.dom, in_spec.dom)
            ):
                seed_edges.append((virtual_source, tid))
                break

    all_nodes = sorted(priceable_ids | {virtual_source, sink})
    all_edges = seed_edges + tool_edges
    res = analyze_dag_min_cut(all_nodes, all_edges, virtual_source, sink)
    res["domain"] = domain
    res["include_slow"] = include_slow
    res["seed_entry_tools"] = len(seed_edges)
    return res


def _verify_disjoint_paths(paths: list[list[str]], source: str, sink: str) -> bool:
    used_internal: set[str] = set()
    for p in paths:
        if not p or p[0] != source or p[-1] != sink:
            return False
        for node in p[1:-1]:
            if node in used_internal:
                return False
            used_internal.add(node)
    return True


def _run_self_check() -> dict[str, Any]:
    # 1. Synthetic 1-cut bottleneck graph
    g1 = analyze_dag_min_cut(
        ["S", "A1", "A2", "M", "B1", "B2", "T"],
        [("S", "A1"), ("S", "A2"), ("A1", "M"), ("A2", "M"), ("M", "B1"), ("M", "B2"), ("B1", "T"), ("B2", "T")],
        "S",
        "T",
    )
    assert g1["vertex_connectivity"] == 1
    assert g1["min_vertex_cut"] == ["M"]
    assert g1["single_point_of_failure"] is True
    assert g1["cut_disconnect_verified"] is True
    assert len(g1["vertex_disjoint_paths"]) == 1
    assert _verify_disjoint_paths(g1["vertex_disjoint_paths"], "S", "T")

    # 2. Synthetic 2-parallel-path graph
    g2 = analyze_dag_min_cut(
        ["S", "A", "B", "C", "D", "T"],
        [("S", "A"), ("A", "C"), ("C", "T"), ("S", "B"), ("B", "D"), ("D", "T"), ("A", "D")],
        "S",
        "T",
    )
    assert g2["vertex_connectivity"] == 2
    assert len(g2["min_vertex_cut"]) == 2
    assert g2["cut_disconnect_verified"] is True
    assert len(g2["vertex_disjoint_paths"]) == 2
    assert _verify_disjoint_paths(g2["vertex_disjoint_paths"], "S", "T")

    # 3. Synthetic 3-parallel-path graph
    g3 = analyze_dag_min_cut(
        ["S", "A1", "A2", "A3", "B1", "B2", "B3", "T"],
        [
            ("S", "A1"), ("S", "A2"), ("S", "A3"),
            ("A1", "B1"), ("A2", "B2"), ("A3", "B3"),
            ("A1", "B2"), ("A2", "B3"),
            ("B1", "T"), ("B2", "T"), ("B3", "T"),
        ],
        "S",
        "T",
    )
    assert g3["vertex_connectivity"] == 3
    assert len(g3["min_vertex_cut"]) == 3
    assert g3["fault_tolerance"] == 2
    assert g3["cut_disconnect_verified"] is True
    assert len(g3["vertex_disjoint_paths"]) == 3
    assert _verify_disjoint_paths(g3["vertex_disjoint_paths"], "S", "T")

    # 4. Live PE DAG resilience check
    pe_res = analyze_domain_resilience(domain="pe")
    assert pe_res["vertex_connectivity"] >= 1
    assert len(pe_res["min_vertex_cut"]) == pe_res["vertex_connectivity"]
    assert pe_res["cut_disconnect_verified"] is True
    assert len(pe_res["vertex_disjoint_paths"]) == pe_res["vertex_connectivity"]
    assert _verify_disjoint_paths(pe_res["vertex_disjoint_paths"], "domain:pe", "evaluate_verdict")

    return {
        "schema_version": SCHEMA_VERSION,
        "self_check": "PASS",
        "menger_1cut_ok": True,
        "menger_2path_ok": True,
        "menger_3path_ok": True,
        "live_pe_vertex_connectivity": pe_res["vertex_connectivity"],
        "live_pe_fault_tolerance": pe_res["fault_tolerance"],
        "live_pe_min_vertex_cut": pe_res["min_vertex_cut"],
        "live_pe_disjoint_path_count": len(pe_res["vertex_disjoint_paths"]),
        "live_pe_elapsed_ms": pe_res["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dag_min_cut_analyzer",
        description="Exact Edmonds-Karp Max-Flow/Min-Cut & Menger's Theorem DAG Resilience Analyzer.",
    )
    parser.add_argument("--domain", default="pe", help="Artifact domain to analyze (default: pe).")
    parser.add_argument("--sink", default="evaluate_verdict", help="Target sink tool (default: evaluate_verdict).")
    parser.add_argument("--compact", action="store_true", help="Omit explicit vertex_disjoint_paths list.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in Menger & live PE self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    report = analyze_domain_resilience(domain=args.domain, sink=args.sink)
    if args.compact:
        report = {k: v for k, v in report.items() if k != "vertex_disjoint_paths"}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
