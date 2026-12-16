"""dag_spectral_analysis.py -- Exact Algebraic Graph Theory Spectral Analyzer over the Tool-Graph DAG.

Computes exact combinatorial Laplacian L = D - A and adjacency A spectra on the largest
connected component of the undirected tool-graph projection (zero hand-tuned weights,
zero hardcoded TOOL_P90 floats, zero PII):
  * Uses `numpy.linalg.eigh` when NumPy is installed, with an exact pure-stdlib symmetric
    Jacobi eigensolver fallback so it works with zero external dependencies.
  * Computes exact `algebraic_connectivity` (Fiedler value lambda_2 of L), deterministic
    `fiedler_partition` (`partition_a`, `partition_b`, `cut_edge_count`), `spectral_radius`
    (rho(A)), `largest_laplacian_eigenvalue` (lambda_max(L)), and `graph_energy` (sum |lambda_i(A)|).
  * `analyze_dag_spectrum(*, domain_filter=None)` -> runs over the live 126-tool DAG.

    python dag_spectral_analysis.py [--domain pe] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections import deque
from collections.abc import Iterable, Sequence
from typing import Any

__all__ = [
    "SCHEMA_VERSION",
    "analyze_dag_spectrum",
    "analyze_graph_spectrum",
    "main",
]

SCHEMA_VERSION = "rewb.dag_spectral.v1"
_JACOBI_EPS = 1e-12
_JACOBI_MAX_SWEEPS = 100


def _jacobi_eigh(matrix: list[list[float]]) -> tuple[list[float], list[list[float]]]:
    """Pure-stdlib exact symmetric cyclic Jacobi eigensolver returning ascending (vals, vecs)."""
    n = len(matrix)
    if n == 0:
        return [], []
    if n == 1:
        return [float(matrix[0][0])], [[1.0]]

    a = [list(map(float, row)) for row in matrix]
    v = [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]

    for _ in range(_JACOBI_MAX_SWEEPS):
        max_off = 0.0
        for p in range(n - 1):
            row_p = a[p]
            for q in range(p + 1, n):
                apq = row_p[q]
                abs_apq = abs(apq)
                if abs_apq > max_off:
                    max_off = abs_apq
                if abs_apq <= _JACOBI_EPS:
                    continue
                app = a[p][p]
                aqq = a[q][q]
                tau = (aqq - app) / (2.0 * apq)
                t = (1.0 / (tau + math.hypot(1.0, tau))) if tau >= 0.0 else (-1.0 / (-tau + math.hypot(1.0, tau)))
                c = 1.0 / math.hypot(1.0, t)
                s = t * c

                a[p][p] = app - t * apq
                a[q][q] = aqq + t * apq
                a[p][q] = 0.0
                a[q][p] = 0.0

                for r in range(n):
                    if r in (p, q):
                        continue
                    arp = a[r][p]
                    arq = a[r][q]
                    nrp = c * arp - s * arq
                    nrq = s * arp + c * arq
                    a[r][p] = a[p][r] = nrp
                    a[r][q] = a[q][r] = nrq

                for r in range(n):
                    vrp = v[r][p]
                    vrq = v[r][q]
                    v[r][p] = c * vrp - s * vrq
                    v[r][q] = s * vrp + c * vrq
        if max_off <= _JACOBI_EPS:
            break

    order = sorted(range(n), key=lambda i: a[i][i])
    vals = [a[i][i] for i in order]
    vecs = [[v[r][i] for i in order] for r in range(n)]
    return vals, vecs


def _symmetric_eigh(
    matrix: list[list[float]],
    *,
    use_numpy: bool = True,
) -> tuple[list[float], list[list[float]], str]:
    if use_numpy:
        try:
            import numpy as np  # noqa: PLC0415

            arr = np.asarray(matrix, dtype=np.float64)
            vals_np, vecs_np = np.linalg.eigh(arr)
            return vals_np.tolist(), vecs_np.tolist(), "numpy"
        except ImportError:
            pass
    vals, vecs = _jacobi_eigh(matrix)
    return vals, vecs, "stdlib_jacobi"


def _connected_components(nodes: list[str], adj: dict[str, list[str]]) -> list[list[str]]:
    seen: set[str] = set()
    comps: list[list[str]] = []
    for start in nodes:
        if start in seen:
            continue
        comp: list[str] = []
        seen.add(start)
        q: deque[str] = deque([start])
        while q:
            u = q.popleft()
            comp.append(u)
            for w in adj[u]:
                if w not in seen:
                    seen.add(w)
                    q.append(w)
        comp.sort()
        comps.append(comp)
    comps.sort(key=lambda c: (-len(c), c))
    return comps


def analyze_graph_spectrum(
    nodes: Iterable[str],
    edges: Sequence[tuple[str, str]],
    *,
    use_numpy: bool = True,
) -> dict[str, Any]:
    """Compute exact Laplacian & adjacency spectra + Fiedler partition on largest connected component."""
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
    total_edges = sum(len(vs) for vs in adj.values()) // 2

    comps = _connected_components(sorted_nodes, adj)
    if not comps:
        return {
            "schema_version": SCHEMA_VERSION,
            "node_count": 0,
            "undirected_edge_count": 0,
            "connected_component_count": 0,
            "largest_component_size": 0,
            "backend": "none",
            "algebraic_connectivity": 0.0,
            "largest_laplacian_eigenvalue": 0.0,
            "spectral_radius": 0.0,
            "graph_energy": 0.0,
            "fiedler_partition": {
                "partition_a": [],
                "partition_b": [],
                "size_a": 0,
                "size_b": 0,
                "cut_edge_count": 0,
            },
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    lcc = comps[0]
    m = len(lcc)
    idx_of = {name: i for i, name in enumerate(lcc)}

    if m == 1:
        return {
            "schema_version": SCHEMA_VERSION,
            "node_count": len(sorted_nodes),
            "undirected_edge_count": total_edges,
            "connected_component_count": len(comps),
            "largest_component_size": 1,
            "backend": "trivial",
            "algebraic_connectivity": 0.0,
            "largest_laplacian_eigenvalue": 0.0,
            "spectral_radius": 0.0,
            "graph_energy": 0.0,
            "fiedler_partition": {
                "partition_a": list(lcc),
                "partition_b": [],
                "size_a": 1,
                "size_b": 0,
                "cut_edge_count": 0,
            },
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    adj_mat = [[0.0] * m for _ in range(m)]
    lap_mat = [[0.0] * m for _ in range(m)]
    lcc_edges: list[tuple[str, str]] = []
    for u in lcc:
        iu = idx_of[u]
        deg = 0
        for v in adj[u]:
            iv = idx_of.get(v)
            if iv is not None:
                adj_mat[iu][iv] = 1.0
                lap_mat[iu][iv] = -1.0
                deg += 1
                if iu < iv:
                    lcc_edges.append((u, v))
        lap_mat[iu][iu] = float(deg)

    adj_vals, _adj_vecs, backend = _symmetric_eigh(adj_mat, use_numpy=use_numpy)
    lap_vals, lap_vecs, _ = _symmetric_eigh(lap_mat, use_numpy=use_numpy)

    spectral_radius = max(abs(x) for x in adj_vals)
    graph_energy = sum(abs(x) for x in adj_vals)
    alg_conn = max(0.0, lap_vals[1])
    max_lap = max(0.0, lap_vals[-1])

    # Deterministic Fiedler eigenvector v_2 (column 1 of lap_vecs).
    v2 = [lap_vecs[r][1] for r in range(m)]
    for val in v2:
        if abs(val) > 1e-12:
            if val < 0.0:
                v2 = [-x for x in v2]
            break

    part_a = sorted(lcc[i] for i in range(m) if v2[i] >= 0.0)
    part_b = sorted(lcc[i] for i in range(m) if v2[i] < 0.0)
    if not part_a or not part_b:
        order = sorted(range(m), key=lambda i: (v2[i], lcc[i]))
        mid = m // 2
        part_b = sorted(lcc[i] for i in order[:mid])
        part_a = sorted(lcc[i] for i in order[mid:])

    set_a = set(part_a)
    cut_edges = sum(1 for u, v in lcc_edges if (u in set_a) != (v in set_a))

    return {
        "schema_version": SCHEMA_VERSION,
        "node_count": len(sorted_nodes),
        "undirected_edge_count": total_edges,
        "connected_component_count": len(comps),
        "largest_component_size": m,
        "backend": backend,
        "algebraic_connectivity": round(alg_conn, 6),
        "largest_laplacian_eigenvalue": round(max_lap, 6),
        "spectral_radius": round(spectral_radius, 6),
        "graph_energy": round(graph_energy, 6),
        "fiedler_partition": {
            "partition_a": part_a,
            "partition_b": part_b,
            "size_a": len(part_a),
            "size_b": len(part_b),
            "cut_edge_count": cut_edges,
        },
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_dag_spectrum(*, domain_filter: str | None = None) -> dict[str, Any]:
    """Run exact spectral analysis over the live 126-tool DAG."""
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
    res = analyze_graph_spectrum([str(row["id"]) for row in priceable_tools], edges)
    res["domain_filter"] = domain_filter
    res["skipped_unpriceable"] = sorted(skipped_unpriceable)
    return res


def _run_self_check() -> dict[str, Any]:
    # 1. Complete graph K_4: lambda_2(L)=4, lambda_max(L)=4, rho(A)=3, E(K_4)=6 (both numpy & Jacobi)
    k4_nodes = ["0", "1", "2", "3"]
    k4_edges = [(str(i), str(j)) for i in range(4) for j in range(i + 1, 4)]
    for use_np in (True, False):
        k4 = analyze_graph_spectrum(k4_nodes, k4_edges, use_numpy=use_np)
        assert abs(k4["algebraic_connectivity"] - 4.0) < 1e-5
        assert abs(k4["largest_laplacian_eigenvalue"] - 4.0) < 1e-5
        assert abs(k4["spectral_radius"] - 3.0) < 1e-5
        assert abs(k4["graph_energy"] - 6.0) < 1e-5

    # 2. Path graph P_4: lambda_2(L)=2-sqrt(2), lambda_max(L)=2+sqrt(2), rho(A)=(1+sqrt(5))/2, cut=1
    p4_nodes = ["0", "1", "2", "3"]
    p4_edges = [("0", "1"), ("1", "2"), ("2", "3")]
    exp_l2 = 2.0 - math.sqrt(2.0)
    exp_lmax = 2.0 + math.sqrt(2.0)
    exp_rho = (1.0 + math.sqrt(5.0)) / 2.0
    for use_np in (True, False):
        p4 = analyze_graph_spectrum(p4_nodes, p4_edges, use_numpy=use_np)
        assert abs(p4["algebraic_connectivity"] - exp_l2) < 1e-5
        assert abs(p4["largest_laplacian_eigenvalue"] - exp_lmax) < 1e-5
        assert abs(p4["spectral_radius"] - exp_rho) < 1e-5
        assert p4["fiedler_partition"]["cut_edge_count"] == 1

    # 3. Live PE & Full 126-tool DAGs
    pe = analyze_dag_spectrum(domain_filter="pe")
    full = analyze_dag_spectrum()
    assert pe["largest_component_size"] > 1 and pe["algebraic_connectivity"] > 0.0
    assert full["largest_component_size"] > 1 and full["algebraic_connectivity"] > 0.0

    return {
        "schema_version": SCHEMA_VERSION,
        "self_check": "PASS",
        "k4_numpy_and_jacobi_ok": True,
        "p4_numpy_and_jacobi_ok": True,
        "live_pe_lcc": pe["largest_component_size"],
        "live_pe_algebraic_connectivity": pe["algebraic_connectivity"],
        "live_pe_spectral_radius": pe["spectral_radius"],
        "live_full_lcc": full["largest_component_size"],
        "live_full_algebraic_connectivity": full["algebraic_connectivity"],
        "live_full_spectral_radius": full["spectral_radius"],
        "live_full_graph_energy": full["graph_energy"],
        "live_full_cut_edges": full["fiedler_partition"]["cut_edge_count"],
        "live_full_elapsed_ms": full["elapsed_ms"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dag_spectral_analysis",
        description="Exact Algebraic Graph Theory Spectral Analyzer over the Tool-Graph DAG.",
    )
    parser.add_argument("--domain", default=None, help="Optional domain filter (e.g. pe, elf, pdf).")
    parser.add_argument("--compact", action="store_true", help="Omit explicit Fiedler partition node lists.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in K4/P4 & live-DAG self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _run_self_check()
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    report = analyze_dag_spectrum(domain_filter=args.domain)
    if args.compact:
        fp = report["fiedler_partition"]
        report = {
            **report,
            "fiedler_partition": {
                "size_a": fp["size_a"],
                "size_b": fp["size_b"],
                "cut_edge_count": fp["cut_edge_count"],
            },
        }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
