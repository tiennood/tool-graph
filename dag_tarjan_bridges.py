"""dag_tarjan_bridges.py -- Iterative Linear O(V+E) Tarjan Articulation Points, Bridges & Biconnected Components.

Analyzes structural cut-vertices, cut-edges (bridges), and maximal biconnected clusters
on the undirected projection of the live 126-tool DAG using a strictly iterative Tarjan DFS
(zero recursion-limit risk, zero hand-tuned weights, zero hardcoded floats, zero PII):
  * `analyze_biconnected(nodes, edges)` -> exact `articulation_points`, `bridges`,
    `biconnected_components`, `largest_biconnected_size`, `connected_component_count`.
  * `analyze_dag_articulation(*, domain_filter=None)` -> runs over the live 126-tool DAG.

    python dag_tarjan_bridges.py [--domain pe] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Iterable, Sequence
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "analyze_biconnected",
    "analyze_dag_articulation",
    "main",
]

SCHEMA_VERSION = "rewb.dag_biconnected.v1"


def analyze_biconnected(
    nodes: Iterable[str],
    edges: Sequence[tuple[str, str]],
) -> dict[str, Any]:
    """Iterative O(V + E) Tarjan articulation points, bridges, and biconnected components."""
    started = time.perf_counter()

    sorted_nodes = sorted({str(n) for n in nodes})
    node_set = set(sorted_nodes)

    adj_set: dict[str, set[str]] = {u: set() for u in sorted_nodes}
    for raw_u, raw_v in edges:
        u, v = str(raw_u), str(raw_v)
        if u != v and u in node_set and v in node_set:
            adj_set[u].add(v)
            adj_set[v].add(u)
    adj = {u: sorted(adj_set[u]) for u in sorted_nodes}
    undirected_edge_count = sum(len(vs) for vs in adj.values()) // 2

    disc: dict[str, int] = {}
    low: dict[str, int] = {}
    timer = 0
    connected_components = 0
    art_points: set[str] = set()
    bridge_set: set[tuple[str, str]] = set()
    bcc_list: list[dict[str, Any]] = []

    for root in sorted_nodes:
        if root in disc:
            continue
        connected_components += 1
        disc[root] = low[root] = timer
        timer += 1
        root_children = 0
        edge_stack: list[tuple[str, str]] = []
        # Frame: [node, parent, next_neighbor_idx]
        call_stack: list[list[Any]] = [[root, None, 0]]

        while call_stack:
            frame = call_stack[-1]
            u: str = frame[0]
            parent: str | None = frame[1]
            nb_idx: int = frame[2]
            nbrs = adj[u]

            if nb_idx < len(nbrs):
                frame[2] = nb_idx + 1
                w = nbrs[nb_idx]
                if w == parent:
                    continue
                if w not in disc:
                    if u == root:
                        root_children += 1
                    disc[w] = low[w] = timer
                    timer += 1
                    edge_stack.append((u, w))
                    call_stack.append([w, u, 0])
                elif disc[w] < disc[u]:
                    edge_stack.append((u, w))
                    if disc[w] < low[u]:
                        low[u] = disc[w]
            else:
                call_stack.pop()
                if parent is not None:
                    if low[u] < low[parent]:
                        low[parent] = low[u]
                    if low[u] > disc[parent]:
                        bridge_set.add((min(parent, u), max(parent, u)))
                    if (parent == root and root_children > 1) or (
                        parent != root and low[u] >= disc[parent]
                    ):
                        art_points.add(parent)
                    if low[u] >= disc[parent]:
                        comp_edges: list[list[str]] = []
                        comp_nodes: set[str] = set()
                        while edge_stack:
                            a, b = edge_stack.pop()
                            comp_nodes.add(a)
                            comp_nodes.add(b)
                            comp_edges.append([min(a, b), max(a, b)])
                            if a == parent and b == u:
                                break
                        comp_edges.sort()
                        bcc_list.append({
                            "nodes": sorted(comp_nodes),
                            "node_count": len(comp_nodes),
                            "edge_count": len(comp_edges),
                            "edges": comp_edges,
                        })

        if edge_stack:
            comp_edges = []
            comp_nodes = set()
            while edge_stack:
                a, b = edge_stack.pop()
                comp_nodes.add(a)
                comp_nodes.add(b)
                comp_edges.append([min(a, b), max(a, b)])
            comp_edges.sort()
            bcc_list.append({
                "nodes": sorted(comp_nodes),
                "node_count": len(comp_nodes),
                "edge_count": len(comp_edges),
                "edges": comp_edges,
            })

    bcc_list.sort(key=lambda c: (-c["node_count"], c["nodes"]))
    largest_bcc = max((c["node_count"] for c in bcc_list), default=(1 if sorted_nodes else 0))
    bridges = [[a, b] for a, b in sorted(bridge_set)]
    articulation_points = sorted(art_points)

    return {
        "schema_version": SCHEMA_VERSION,
        "node_count": len(sorted_nodes),
        "undirected_edge_count": undirected_edge_count,
        "connected_component_count": connected_components,
        "articulation_point_count": len(articulation_points),
        "articulation_points": articulation_points,
        "bridge_count": len(bridges),
        "bridges": bridges,
        "biconnected_component_count": len(bcc_list),
        "largest_biconnected_size": largest_bcc,
        "biconnected_components": bcc_list,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_dag_articulation(*, domain_filter: str | None = None) -> dict[str, Any]:
    """Run iterative Tarjan articulation/bridge/biconnected analysis on the live 126-tool DAG."""
    import cost_model  # noqa: PLC0415
    import dag_critical_path  # noqa: PLC0415
    import dag_dot_exporter  # noqa: PLC0415
    import planner_runtime as pr  # noqa: PLC0415
    from typed_graph import REG  # noqa: PLC0415

    snap = dag_dot_exporter.build_dag_snapshot(domain_filter=domain_filter)
    priceable_tools: list[dict[str, Any]] = []
    skipped_unpriceable: list[str] = []
    for row in snap.get("tools") or []:
        tid = str(row["id"])
        if cost_model.measured_p90(tid) is None:
            skipped_unpriceable.append(tid)
            continue
        priceable_tools.append(row)

    filtered_snap = {**snap, "tools": priceable_tools}
    edges = dag_critical_path._extract_tool_edges_from_snapshot(filtered_snap, pr.LAT, REG)  # noqa: SLF001
    res = analyze_biconnected([str(row["id"]) for row in priceable_tools], edges)
    res["domain_filter"] = domain_filter
    res["skipped_unpriceable"] = sorted(skipped_unpriceable)
    return res


def _run_self_check() -> dict[str, Any]:
    # 1. Bridge-Dumbbell: K3(A,B,C) --bridge-- K3(D,E,F)
    db = analyze_biconnected(
        ["A", "B", "C", "D", "E", "F"],
        [("A", "B"), ("B", "C"), ("C", "A"), ("C", "D"), ("D", "E"), ("E", "F"), ("F", "D")],
    )
    assert db["articulation_points"] == ["C", "D"]
    assert db["bridges"] == [["C", "D"]]
    assert db["biconnected_component_count"] == 3
    assert db["largest_biconnected_size"] == 3
    assert db["connected_component_count"] == 1

    # 2. Cycle C_5: 0-1-2-3-4-0
    c5 = analyze_biconnected(
        ["0", "1", "2", "3", "4"],
        [("0", "1"), ("1", "2"), ("2", "3"), ("3", "4"), ("4", "0")],
    )
    assert c5["articulation_points"] == []
    assert c5["bridges"] == []
    assert c5["biconnected_component_count"] == 1
    assert c5["largest_biconnected_size"] == 5

    # 3. Star K_{1,4}: center connected to L0..L3
    st = analyze_biconnected(
        ["center", "L0", "L1", "L2", "L3"],
        [("center", f"L{i}") for i in range(4)],
    )
    assert st["articulation_points"] == ["center"]
    assert st["bridge_count"] == 4
    assert st["biconnected_component_count"] == 4
    assert st["largest_biconnected_size"] == 2

    # 4. Live PE & Full 126-tool DAGs
    pe = analyze_dag_articulation(domain_filter="pe")
    full = analyze_dag_articulation()
    assert pe["node_count"] > 0 and full["node_count"] >= pe["node_count"]

    return {
        "schema_version": SCHEMA_VERSION,
        "self_check": "PASS",
        "dumbbell_ok": True,
        "cycle_c5_ok": True,
        "star_k1_4_ok": True,
        "live_pe_nodes": pe["node_count"],
        "live_pe_articulation_points": pe["articulation_point_count"],
        "live_pe_bridges": pe["bridge_count"],
        "live_pe_largest_bcc": pe["largest_biconnected_size"],
        "live_full_nodes": full["node_count"],
        "live_full_articulation_points": full["articulation_point_count"],
        "live_full_bridges": full["bridge_count"],
        "live_full_largest_bcc": full["largest_biconnected_size"],
        "live_full_elapsed_ms": full["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dag_tarjan_bridges",
        description="Iterative Linear O(V+E) Tarjan Articulation Points, Bridges & Biconnected Components Analyzer.",
    )
    parser.add_argument("--domain", default=None, help="Optional domain filter (e.g. pe, elf, pdf).")
    parser.add_argument("--compact", action="store_true", help="Omit full biconnected_components list.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in Tarjan & live-DAG self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    report = analyze_dag_articulation(domain_filter=args.domain)
    if args.compact:
        report = {k: v for k, v in report.items() if k != "biconnected_components"}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
