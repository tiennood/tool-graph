"""dag_betweenness_centrality.py -- Exact Brandes Betweenness Centrality Analyzer over the Tool-Graph DAG.

Implements Ulrik Brandes' (2001) exact betweenness centrality algorithm for directed graphs:
  * Unweighted (`weights=None`): O(V * E) BFS shortest-path dependency accumulation.
  * Weighted (`weights` from `cost_model.derive_cost(p90) = log2(1 + p90)`): O(V * (E + V log V))
    Dijkstra shortest-path dependency accumulation (zero hand-tuned weights, zero hardcoded floats).
  * `compute_brandes_centrality(nodes, edges, *, weights=None, normalized=True)` -> exact per-node
    betweenness, sorted `top_hubs`, and `max_centrality_node`.
  * `analyze_dag_centrality(*, domain_filter=None, weighted=False, normalized=True)` -> live
    126-tool DAG hub & bottleneck centrality analysis.

    python dag_betweenness_centrality.py [--domain pe] [--weighted] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import heapq
import json
import math
import sys
import time
from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "analyze_dag_centrality",
    "compute_brandes_centrality",
    "main",
]

SCHEMA_VERSION = "rewb.dag_centrality.v1"
_DIST_EPS = 1e-12


def _resolve_edge_weight(
    u: str,
    v: str,
    weights: Mapping[Any, float],
) -> float:
    raw = weights.get((u, v))
    if raw is None:
        raw = weights.get(v)
    if raw is None:
        raise KeyError(f"missing weight for edge ({u!r}, {v!r})")
    val = float(raw)
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"edge weight for ({u!r}, {v!r}) must be finite and >= 0, got {raw!r}")
    return val


def compute_brandes_centrality(
    nodes: Iterable[str],
    edges: Sequence[tuple[str, str]],
    *,
    weights: Mapping[Any, float] | None = None,
    normalized: bool = True,
    top_k: int = 15,
) -> dict[str, Any]:
    """Compute exact Brandes betweenness centrality on a directed graph."""
    started = time.perf_counter()

    sorted_nodes = sorted({str(n) for n in nodes})
    node_set = set(sorted_nodes)
    n = len(sorted_nodes)

    adj_set: dict[str, set[str]] = {u: set() for u in sorted_nodes}
    for raw_u, raw_v in edges:
        u, v = str(raw_u), str(raw_v)
        if u != v and u in node_set and v in node_set:
            adj_set[u].add(v)
    adj = {u: sorted(adj_set[u]) for u in sorted_nodes}
    edge_count = sum(len(vs) for vs in adj.values())

    raw_cb: dict[str, float] = {u: 0.0 for u in sorted_nodes}

    if weights is None:
        for s in sorted_nodes:
            stack: list[str] = []
            preds: dict[str, list[str]] = {v: [] for v in sorted_nodes}
            sigma: dict[str, float] = {v: 0.0 for v in sorted_nodes}
            sigma[s] = 1.0
            dist: dict[str, int] = {v: -1 for v in sorted_nodes}
            dist[s] = 0
            q: deque[str] = deque([s])
            while q:
                v = q.popleft()
                stack.append(v)
                d_next = dist[v] + 1
                for w in adj[v]:
                    if dist[w] < 0:
                        dist[w] = d_next
                        q.append(w)
                    if dist[w] == d_next:
                        sigma[w] += sigma[v]
                        preds[w].append(v)

            delta: dict[str, float] = {v: 0.0 for v in sorted_nodes}
            while stack:
                w = stack.pop()
                coeff = (1.0 + delta[w]) / sigma[w] if sigma[w] > 0.0 else 0.0
                for v in preds[w]:
                    delta[v] += sigma[v] * coeff
                if w != s:
                    raw_cb[w] += delta[w]
    else:
        edge_w: dict[tuple[str, str], float] = {
            (u, v): _resolve_edge_weight(u, v, weights)
            for u, vs in adj.items()
            for v in vs
        }
        for s in sorted_nodes:
            stack = []
            preds = {v: [] for v in sorted_nodes}
            sigma = {v: 0.0 for v in sorted_nodes}
            sigma[s] = 1.0
            fdist: dict[str, float] = {v: float("inf") for v in sorted_nodes}
            fdist[s] = 0.0
            pq: list[tuple[float, str]] = [(0.0, s)]
            settled: set[str] = set()
            while pq:
                d_v, v = heapq.heappop(pq)
                if v in settled:
                    continue
                settled.add(v)
                stack.append(v)
                for w in adj[v]:
                    alt = d_v + edge_w[(v, w)]
                    cur_w = fdist[w]
                    if alt < cur_w - _DIST_EPS:
                        fdist[w] = alt
                        sigma[w] = sigma[v]
                        preds[w] = [v]
                        heapq.heappush(pq, (alt, w))
                    elif abs(alt - cur_w) <= _DIST_EPS:
                        sigma[w] += sigma[v]
                        preds[w].append(v)

            delta = {v: 0.0 for v in sorted_nodes}
            while stack:
                w = stack.pop()
                coeff = (1.0 + delta[w]) / sigma[w] if sigma[w] > 0.0 else 0.0
                for v in preds[w]:
                    delta[v] += sigma[v] * coeff
                if w != s:
                    raw_cb[w] += delta[w]

    scale = 1.0 / ((n - 1) * (n - 2)) if (normalized and n > 2) else 1.0
    betweenness = {u: round(raw_cb[u] * scale, 6) for u in sorted_nodes}
    ranked = sorted(sorted_nodes, key=lambda u: (-raw_cb[u], u))
    top_hubs = [
        {
            "node": u,
            "betweenness": betweenness[u],
            "raw_betweenness": round(raw_cb[u], 6),
        }
        for u in ranked[: max(1, int(top_k))]
        if raw_cb[u] > 0.0
    ]
    max_node = ranked[0] if ranked and raw_cb[ranked[0]] > 0.0 else (ranked[0] if ranked else None)
    max_score = betweenness[max_node] if max_node is not None else 0.0

    return {
        "schema_version": SCHEMA_VERSION,
        "node_count": n,
        "edge_count": edge_count,
        "weighted": weights is not None,
        "normalized": normalized,
        "max_centrality_node": max_node,
        "max_centrality_score": max_score,
        "top_hubs": top_hubs,
        "betweenness": betweenness,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_dag_centrality(
    *,
    domain_filter: str | None = None,
    weighted: bool = False,
    normalized: bool = True,
    top_k: int = 15,
) -> dict[str, Any]:
    """Run exact Brandes betweenness centrality over the live 126-tool DAG."""
    import cost_model  # noqa: PLC0415
    import dag_critical_path  # noqa: PLC0415
    import dag_dot_exporter  # noqa: PLC0415
    import planner_runtime as pr  # noqa: PLC0415
    from typed_graph import REG  # noqa: PLC0415

    snap = dag_dot_exporter.build_dag_snapshot(domain_filter=domain_filter)
    priceable_tools: list[dict[str, Any]] = []
    skipped_unpriceable: list[str] = []
    node_costs: dict[str, float] = {}
    for row in snap.get("tools") or []:
        tid = str(row["id"])
        p90 = cost_model.measured_p90(tid)
        if p90 is None:
            skipped_unpriceable.append(tid)
            continue
        priceable_tools.append(row)
        node_costs[tid] = cost_model.derive_cost(p90)

    filtered_snap = {**snap, "tools": priceable_tools}
    edges = dag_critical_path._extract_tool_edges_from_snapshot(filtered_snap, pr.LAT, REG)  # noqa: SLF001
    res = compute_brandes_centrality(
        list(node_costs),
        edges,
        weights=node_costs if weighted else None,
        normalized=normalized,
        top_k=top_k,
    )
    res["domain_filter"] = domain_filter
    res["skipped_unpriceable"] = sorted(skipped_unpriceable)
    return res


def _run_self_check() -> dict[str, Any]:
    # 1. Directed Star Graph K_{1,3}: 3 inputs -> center -> 3 outputs (n=7, raw=9.0, norm=9/30=0.3)
    star_nodes = ["in0", "in1", "in2", "center", "out0", "out1", "out2"]
    star_edges = [(f"in{i}", "center") for i in range(3)] + [("center", f"out{i}") for i in range(3)]
    star_raw = compute_brandes_centrality(star_nodes, star_edges, normalized=False)
    star_norm = compute_brandes_centrality(star_nodes, star_edges, normalized=True)
    assert abs(star_raw["betweenness"]["center"] - 9.0) < 1e-6
    assert abs(star_norm["betweenness"]["center"] - 0.3) < 1e-6
    assert star_norm["max_centrality_node"] == "center"
    assert all(star_raw["betweenness"][n] == 0.0 for n in star_nodes if n != "center")

    # 2. Directed Path Graph P_5: 0 -> 1 -> 2 -> 3 -> 4 (raw = [0, 3, 4, 3, 0])
    p5_nodes = ["0", "1", "2", "3", "4"]
    p5_edges = [("0", "1"), ("1", "2"), ("2", "3"), ("3", "4")]
    p5_raw = compute_brandes_centrality(p5_nodes, p5_edges, normalized=False)
    assert [p5_raw["betweenness"][str(i)] for i in range(5)] == [0.0, 3.0, 4.0, 3.0, 0.0]
    assert p5_raw["max_centrality_node"] == "2"

    # 3. Directed Diamond Graph: S -> A -> T, S -> B -> T (raw A=B=0.5; weighted A=1.0, B=0.0)
    dia_nodes = ["S", "A", "B", "T"]
    dia_edges = [("S", "A"), ("A", "T"), ("S", "B"), ("B", "T")]
    dia_unw = compute_brandes_centrality(dia_nodes, dia_edges, normalized=False)
    assert abs(dia_unw["betweenness"]["A"] - 0.5) < 1e-6
    assert abs(dia_unw["betweenness"]["B"] - 0.5) < 1e-6
    dia_w = compute_brandes_centrality(
        dia_nodes,
        dia_edges,
        weights={"S": 0.0, "A": 1.0, "B": 10.0, "T": 1.0},
        normalized=False,
    )
    assert abs(dia_w["betweenness"]["A"] - 1.0) < 1e-6
    assert abs(dia_w["betweenness"]["B"] - 0.0) < 1e-6

    # 4. Live PE DAG (unweighted + log2(1+p90) weighted)
    pe_unw = analyze_dag_centrality(domain_filter="pe", weighted=False)
    pe_w = analyze_dag_centrality(domain_filter="pe", weighted=True)
    assert pe_unw["node_count"] > 0 and pe_unw["max_centrality_node"] is not None
    assert pe_w["node_count"] == pe_unw["node_count"] and pe_w["weighted"] is True

    return {
        "schema_version": SCHEMA_VERSION,
        "self_check": "PASS",
        "star_k1_3_ok": True,
        "path_p5_ok": True,
        "diamond_unweighted_and_weighted_ok": True,
        "live_pe_nodes": pe_unw["node_count"],
        "live_pe_top_hub_unweighted": pe_unw["max_centrality_node"],
        "live_pe_top_hub_weighted": pe_w["max_centrality_node"],
        "live_pe_unweighted_ms": pe_unw["elapsed_ms"],
        "live_pe_weighted_ms": pe_w["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dag_betweenness_centrality",
        description="Exact Brandes Betweenness Centrality Analyzer over the Tool-Graph DAG.",
    )
    parser.add_argument("--domain", default=None, help="Optional domain filter (e.g. pe, elf, pdf).")
    parser.add_argument("--weighted", action="store_true", help="Weight edges by empirical log2(1 + p90).")
    parser.add_argument("--unnormalized", action="store_true", help="Report raw unnormalized betweenness.")
    parser.add_argument("--compact", action="store_true", help="Omit full per-node betweenness map.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in analytical & live self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    report = analyze_dag_centrality(
        domain_filter=args.domain,
        weighted=args.weighted,
        normalized=not args.unnormalized,
    )
    if args.compact:
        report = {k: v for k, v in report.items() if k != "betweenness"}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
