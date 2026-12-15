"""corpus_threat_graph.py -- Exact Bipartite Artifact <-> Behavioral-DNA <-> MITRE Threat Graph.

Constructs a deterministic bipartite threat graph from `analyze_batch` results
or `behavioral_index.db`, computes:
  * Exact connected components (multi-artifact threat campaigns)
  * Exact O(|V| + |E|) iterative Tarjan articulation points identifying critical
    pivot IOCs / ImpHashes / YARA rules / MITRE techniques bridging sub-campaigns
  * Cytoscape-ready JSON (`nodes`, `edges`, `campaigns`, `pivot_tokens`)
  * Mermaid `flowchart LR` visualization (`export_threat_graph_mermaid`)

Zero hand-tuned weights, zero neural embeddings, zero local PII.
"""
import argparse
import json
import sqlite3
from collections import defaultdict, deque
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import behavioral_index

__all__ = [
    "SCHEMA_VERSION",
    "build_threat_graph",
    "export_threat_graph_mermaid",
]

SCHEMA_VERSION = "rewb.threat_graph.v1"
_PIVOT_PREFIXES = ("imphash:", "rich:", "yara:", "killchain:", "ioc_host:", "ctph_shingle:")
_HIGH_SIGNAL_PREFIXES = (*_PIVOT_PREFIXES, "mitre:")


def _safe_basename(raw: str) -> str:
    if not raw:
        return "unknown"
    return Path(raw).name or "unknown"


def _load_from_sqlite(db_path: Path) -> list[dict[str, Any]]:
    if not db_path.is_file():
        return []
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    try:
        art_rows = conn.execute(
            "SELECT artifact_sha256, label, domain, decision FROM artifacts ORDER BY artifact_sha256"
        ).fetchall()
        post_rows = conn.execute(
            "SELECT artifact_sha256, token FROM token_postings ORDER BY artifact_sha256, token"
        ).fetchall()
    finally:
        conn.close()

    tokens_by_sha: dict[str, set[str]] = defaultdict(set)
    for sha, tok in post_rows:
        tokens_by_sha[str(sha)].add(str(tok))

    records: list[dict[str, Any]] = []
    for sha, label, domain, decision in art_rows:
        sha_s = str(sha)
        records.append({
            "id": f"art:{sha_s}",
            "sha256": sha_s,
            "label": _safe_basename(str(label)) if label else sha_s[:12],
            "domain": str(domain or "unknown"),
            "decision": str(decision or "inconclusive"),
            "tokens": frozenset(tokens_by_sha.get(sha_s, ())),
        })
    return records


def _load_from_results(items: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        if not isinstance(item, Mapping):
            continue
        raw_path = str(item.get("path") or item.get("label") or f"artifact_{idx}")
        label = _safe_basename(raw_path)
        sha = str(item.get("artifact_sha256") or item.get("sha256") or "").strip().lower()
        node_id = f"art:{sha}" if sha else f"art:{idx}:{label}"
        route = item.get("route") if isinstance(item.get("route"), Mapping) else {}
        verdict = item.get("verdict") if isinstance(item.get("verdict"), Mapping) else {}
        tokens = behavioral_index.extract_behavioral_tokens(dict(item))
        records.append({
            "id": node_id,
            "sha256": sha,
            "label": label,
            "domain": str(route.get("domain") or "unknown"),
            "decision": str(verdict.get("decision") or "inconclusive"),
            "tokens": tokens,
        })
    return records


def _normalize_records(
    batch_or_state_dir: Mapping[str, Any] | Sequence[Mapping[str, Any]] | str | Path | None,
) -> list[dict[str, Any]]:
    if batch_or_state_dir is None or isinstance(batch_or_state_dir, (str, Path)):
        db_path = behavioral_index.resolve_db_path(batch_or_state_dir)
        return _load_from_sqlite(db_path)
    if isinstance(batch_or_state_dir, Mapping):
        if isinstance(batch_or_state_dir.get("results"), list):
            return _load_from_results(batch_or_state_dir["results"])
        return _load_from_results([batch_or_state_dir])
    if isinstance(batch_or_state_dir, Sequence):
        return _load_from_results(batch_or_state_dir)
    raise TypeError(f"unsupported threat graph input: {type(batch_or_state_dir).__name__}")


def _tarjan_articulation_points(adj: Mapping[str, set[str]]) -> set[str]:
    """Iterative O(|V| + |E|) Tarjan articulation-point algorithm (recursion-limit safe)."""
    disc: dict[str, int] = {}
    low: dict[str, int] = {}
    parent: dict[str, str | None] = {}
    child_count: dict[str, int] = defaultdict(int)
    articulation: set[str] = set()
    timer = 0

    for root in sorted(adj):
        if root in disc:
            continue
        parent[root] = None
        disc[root] = low[root] = timer
        timer += 1
        stack: list[tuple[str, Any]] = [(root, iter(sorted(adj[root])))]

        while stack:
            u, nbr_iter = stack[-1]
            try:
                v = next(nbr_iter)
            except StopIteration:
                stack.pop()
                p = parent.get(u)
                if p is not None:
                    if low[u] < low[p]:
                        low[p] = low[u]
                    if parent.get(p) is None:
                        if child_count[p] >= 2:
                            articulation.add(p)
                    elif low[u] >= disc[p]:
                        articulation.add(p)
                continue

            if v not in disc:
                parent[v] = u
                child_count[u] += 1
                disc[v] = low[v] = timer
                timer += 1
                stack.append((v, iter(sorted(adj[v]))))
            elif v != parent.get(u) and disc[v] < low[u]:
                low[u] = disc[v]

    return articulation


def _connected_components(nodes: Sequence[str], adj: Mapping[str, set[str]]) -> list[list[str]]:
    visited: set[str] = set()
    comps: list[list[str]] = []
    for start in sorted(nodes):
        if start in visited:
            continue
        comp: list[str] = []
        queue: deque[str] = deque([start])
        visited.add(start)
        while queue:
            cur = queue.popleft()
            comp.append(cur)
            for nxt in sorted(adj.get(cur, ())):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        comp.sort()
        comps.append(comp)
    comps.sort(key=lambda c: (-len(c), c[0]))
    return comps


def build_threat_graph(
    batch_or_state_dir: Mapping[str, Any] | Sequence[Mapping[str, Any]] | str | Path | None = None,
    *,
    min_shared_tokens: int = 1,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Build exact bipartite Artifact <-> Behavioral-DNA <-> MITRE threat graph + Tarjan pivots."""
    if isinstance(min_shared_tokens, bool) or not isinstance(min_shared_tokens, int) or min_shared_tokens < 1:
        raise ValueError(f"min_shared_tokens must be an int >= 1, got {min_shared_tokens!r}")

    source = state_dir if (batch_or_state_dir is None and state_dir is not None) else batch_or_state_dir
    records = _normalize_records(source)
    if not records:
        return {
            "schema_version": SCHEMA_VERSION,
            "summary": {
                "artifacts": 0,
                "tokens": 0,
                "mitre_nodes": 0,
                "edges": 0,
                "campaigns": 0,
                "pivot_tokens": 0,
            },
            "nodes": [],
            "edges": [],
            "campaigns": [],
            "pivot_tokens": [],
        }

    # Map token -> set of artifact IDs
    token_to_arts: dict[str, set[str]] = defaultdict(set)
    rec_by_id: dict[str, dict[str, Any]] = {}
    for rec in records:
        aid = rec["id"]
        rec_by_id[aid] = rec
        for tok in rec["tokens"]:
            token_to_arts[tok].add(aid)

    # Select included tokens: specific DNA / MITRE tokens (avoiding generic rule:* noise
    # that would falsely bridge unrelated campaigns or mask true pivot indicators).
    included_tokens: set[str] = set()
    for tok, arts in token_to_arts.items():
        if not tok.startswith(_HIGH_SIGNAL_PREFIXES):
            continue
        if len(arts) >= 2 or min_shared_tokens == 1:
            included_tokens.add(tok)

    # Build undirected bipartite adjacency for Tarjan articulation points (specific DNA pivots)
    bipartite_adj: dict[str, set[str]] = defaultdict(set)
    pivot_adj: dict[str, set[str]] = defaultdict(set)
    for aid in rec_by_id:
        bipartite_adj[aid]
        pivot_adj[aid]
    edges: list[dict[str, Any]] = []
    edge_idx = 0
    for tok in sorted(included_tokens):
        tid = f"tok:{tok}"
        is_mitre = tok.startswith("mitre:")
        is_pivot_eligible = tok.startswith(_PIVOT_PREFIXES)
        edge_kind = "mitre_technique" if is_mitre else "has_token"
        for aid in sorted(token_to_arts[tok]):
            bipartite_adj[aid].add(tid)
            bipartite_adj[tid].add(aid)
            if is_pivot_eligible:
                pivot_adj[aid].add(tid)
                pivot_adj[tid].add(aid)
            edges.append({
                "id": f"e{edge_idx}",
                "source": aid,
                "target": tid,
                "kind": edge_kind,
                "data": {"id": f"e{edge_idx}", "source": aid, "target": tid, "kind": edge_kind},
            })
            edge_idx += 1

    # Exact Tarjan articulation points over the specific-DNA bipartite graph
    art_points = _tarjan_articulation_points(pivot_adj)
    pivot_tokens: list[dict[str, Any]] = []
    for tid in sorted(art_points):
        if not tid.startswith("tok:"):
            continue
        tok = tid[4:]
        connected_arts = sorted(token_to_arts[tok])
        pivot_tokens.append({
            "id": tid,
            "token": tok,
            "token_type": tok.split(":", 1)[0] if ":" in tok else "token",
            "artifact_count": len(connected_arts),
            "artifacts": [rec_by_id[a]["label"] for a in connected_arts],
        })
    pivot_tokens.sort(key=lambda p: (-p["artifact_count"], p["token"]))
    pivot_ids = {p["id"] for p in pivot_tokens}

    # Build artifact campaign projection (edge iff |specific_dna(u) & specific_dna(v)| >= min_shared_tokens)
    pair_shared: dict[tuple[str, str], int] = defaultdict(int)
    for tok, arts in token_to_arts.items():
        if not tok.startswith(_PIVOT_PREFIXES) or len(arts) < 2:
            continue
        art_list = sorted(arts)
        for i in range(len(art_list)):
            for j in range(i + 1, len(art_list)):
                pair_shared[(art_list[i], art_list[j])] += 1

    art_adj: dict[str, set[str]] = defaultdict(set)
    for (u, v), cnt in pair_shared.items():
        if cnt >= min_shared_tokens:
            art_adj[u].add(v)
            art_adj[v].add(u)

    art_comps = _connected_components(list(rec_by_id.keys()), art_adj)
    campaigns: list[dict[str, Any]] = []
    for c_idx, comp in enumerate(art_comps, start=1):
        if len(comp) < 2:
            continue
        comp_set = set(comp)
        shared_in_comp = sorted(
            tok for tok, arts in token_to_arts.items() if len(arts & comp_set) >= 2
        )
        pivots_in_comp = sorted(
            p["token"] for p in pivot_tokens if len(token_to_arts[p["token"]] & comp_set) >= 2
        )
        campaigns.append({
            "campaign_id": f"campaign-{c_idx}",
            "size": len(comp),
            "artifacts": [
                {"id": a, "label": rec_by_id[a]["label"], "domain": rec_by_id[a]["domain"], "decision": rec_by_id[a]["decision"]}
                for a in comp
            ],
            "shared_tokens": shared_in_comp,
            "pivot_tokens": pivots_in_comp,
        })

    # Cytoscape-ready node list
    nodes: list[dict[str, Any]] = []
    for aid in sorted(rec_by_id):
        rec = rec_by_id[aid]
        deg = len(bipartite_adj[aid])
        node_data = {
            "id": aid,
            "label": rec["label"],
            "kind": "artifact",
            "domain": rec["domain"],
            "decision": rec["decision"],
            "degree": deg,
        }
        nodes.append({**node_data, "data": node_data})

    mitre_count = 0
    for tok in sorted(included_tokens):
        tid = f"tok:{tok}"
        is_mitre = tok.startswith("mitre:")
        if is_mitre:
            mitre_count += 1
        kind = "mitre" if is_mitre else "token"
        node_data = {
            "id": tid,
            "label": tok,
            "kind": kind,
            "token_type": tok.split(":", 1)[0] if ":" in tok else "token",
            "is_pivot": tid in pivot_ids,
            "degree": len(bipartite_adj[tid]),
        }
        nodes.append({**node_data, "data": node_data})

    return {
        "schema_version": SCHEMA_VERSION,
        "summary": {
            "artifacts": len(rec_by_id),
            "tokens": len(included_tokens) - mitre_count,
            "mitre_nodes": mitre_count,
            "edges": len(edges),
            "campaigns": len(campaigns),
            "pivot_tokens": len(pivot_tokens),
        },
        "nodes": nodes,
        "edges": edges,
        "campaigns": campaigns,
        "pivot_tokens": pivot_tokens,
    }


def _mermaid_id(raw_id: str, idx_map: dict[str, str]) -> str:
    existing = idx_map.get(raw_id)
    if existing is not None:
        return existing
    prefix = "A" if raw_id.startswith("art:") else "T"
    mid = f"{prefix}{len(idx_map)}"
    idx_map[raw_id] = mid
    return mid


def _escape_mermaid_label(text: str) -> str:
    return text.replace("\\", "/").replace('"', "'").replace("\n", " ").replace("\r", " ")


def export_threat_graph_mermaid(
    graph: Mapping[str, Any],
    *,
    max_nodes: int = 80,
    max_edges: int = 120,
) -> str:
    """Export a `rewb.threat_graph.v1` dict as a valid Mermaid `flowchart LR` string."""
    lines: list[str] = ["flowchart LR"]
    raw_nodes = list(graph.get("nodes") or [])[:max_nodes]
    kept_ids = {str(n["id"]) for n in raw_nodes if isinstance(n, Mapping) and "id" in n}
    id_map: dict[str, str] = {}

    for node in raw_nodes:
        nid = str(node["id"])
        mid = _mermaid_id(nid, id_map)
        lbl = _escape_mermaid_label(str(node.get("label") or nid))
        kind = str(node.get("kind") or "token")
        if kind == "artifact":
            dec = str(node.get("decision") or "unknown")
            lines.append(f'    {mid}["{lbl} ({dec})"]')
        elif node.get("is_pivot"):
            lines.append(f'    {mid}(["PIVOT: {lbl}"])')
        elif kind == "mitre":
            lines.append(f'    {mid}{{"{lbl}"}}')
        else:
            lines.append(f'    {mid}("{lbl}")')

    emitted_edges = 0
    for edge in graph.get("edges") or []:
        if emitted_edges >= max_edges:
            break
        src = str(edge.get("source") or "")
        dst = str(edge.get("target") or "")
        if src in kept_ids and dst in kept_ids:
            lines.append(f"    {id_map[src]} --> {id_map[dst]}")
            emitted_edges += 1

    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build bipartite artifact/DNA/MITRE threat graph.")
    parser.add_argument("--state-dir", default=None, help="State directory containing behavioral_index.db")
    parser.add_argument("--format", choices=("json", "mermaid"), default="json")
    parser.add_argument("--min-shared", type=int, default=1)
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args(argv)
    if args.self_check:
        return _run_self_check()
    graph = build_threat_graph(state_dir=args.state_dir, min_shared_tokens=args.min_shared)
    if args.format == "mermaid":
        print(export_threat_graph_mermaid(graph), end="")
    else:
        print(json.dumps(graph, indent=2, ensure_ascii=False))
    return 0


def _run_self_check() -> int:
    import statistics
    import tempfile
    import time

    # Construct a 2-subcampaign bowtie graph bridged by ONE critical pivot IOC:
    #   (a1, a2) share imphash:1111; (a3, a4) share imphash:2222;
    #   a2 and a3 share ioc_host:pivot.c2.invalid -> exact Tarjan articulation point!
    batch = {
        "results": [
            {
                "path": "dropper_a1.exe",
                "route": {"domain": "pe"},
                "verdict": {"decision": "block"},
                "findings": [
                    {"rule": "yaraforge.LoaderA", "severity": "high", "evidence": {"imphash": "1111aaaa", "mitre": ["T1055"]}},
                ],
            },
            {
                "path": "dropper_a2.exe",
                "route": {"domain": "pe"},
                "verdict": {"decision": "block"},
                "findings": [
                    {"rule": "yaraforge.LoaderA", "severity": "high", "evidence": {"imphash": "1111aaaa"}},
                    {"rule": "ioc.c2_url", "severity": "high", "evidence": {"urls": ["https://pivot.c2.invalid/gate"]}},
                ],
            },
            {
                "path": "implant_b1.elf",
                "route": {"domain": "elf"},
                "verdict": {"decision": "block"},
                "findings": [
                    {"rule": "ioc.c2_url", "severity": "high", "evidence": {"urls": ["https://pivot.c2.invalid/check"]}},
                    {"rule": "yaraforge.ImplantB", "severity": "high", "evidence": {"rich_md5": "2222bbbb"}},
                ],
            },
            {
                "path": "implant_b2.elf",
                "route": {"domain": "elf"},
                "verdict": {"decision": "block"},
                "findings": [
                    {"rule": "yaraforge.ImplantB", "severity": "high", "evidence": {"rich_md5": "2222bbbb"}},
                ],
            },
        ]
    }

    graph = build_threat_graph(batch, min_shared_tokens=1)
    pivot_names = {p["token"] for p in graph["pivot_tokens"]}
    mermaid = export_threat_graph_mermaid(graph)

    # Also verify SQLite behavioral_index.db ingestion
    with tempfile.TemporaryDirectory() as td:
        for idx, item in enumerate(batch["results"]):
            behavioral_index.index_scan_result(
                item, artifact_sha256=f"{idx + 1:064x}", label=item["path"], state_dir=td
            )
        db_graph = build_threat_graph(td, min_shared_tokens=1)
        db_pivots = {p["token"] for p in db_graph["pivot_tokens"]}

    times_ms = []
    for _ in range(100):
        t0 = time.perf_counter()
        _ = build_threat_graph(batch)
        times_ms.append((time.perf_counter() - t0) * 1e3)

    ok = (
        graph["schema_version"] == SCHEMA_VERSION
        and graph["summary"]["artifacts"] == 4
        and graph["summary"]["campaigns"] == 1
        and "ioc_host:pivot.c2.invalid" in pivot_names
        and "ioc_host:pivot.c2.invalid" in db_pivots
        and mermaid.startswith("flowchart LR\n")
        and "PIVOT: ioc_host:pivot.c2.invalid" in mermaid
    )
    print(
        f"SUMMARY={graph['summary']} | PIVOTS={sorted(pivot_names)} | "
        f"med={statistics.median(times_ms):.3f}ms min={min(times_ms):.3f}ms PASS={ok}"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
