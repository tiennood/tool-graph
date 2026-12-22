"""behavioral_index.py -- Persistent Zero-Weight Cross-Architecture Behavioral DNA Index.

Maintains a SQLite WAL-mode inverted index (`<REWB_STATE_DIR>/behavioral_index.db`)
mapping deterministic behavioral feature tokens (`imphash:*`, `rich:*`, `yara:*`,
`killchain:*`, `rule:*`, `ioc_host:*`, `ctph_shingle:*`, `mitre:*`, `api:*`) to
indexed artifacts.

Computes exact set-theoretic Jaccard and containment similarity in `< 2 ms`
without neural embeddings, hand-tuned weights, or local PII.
"""
import os
import sqlite3
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..core._paths import TOOLGRAPH_ROOT

__all__ = [
    "DB_FILENAME",
    "DEFAULT_STATE_DIR",
    "SCHEMA_VERSION",
    "extract_behavioral_tokens",
    "index_scan_result",
    "index_stats",
    "query_similar",
    "remove_artifact",
    "resolve_db_path",
]

SCHEMA_VERSION = "rewb.behavioral_index.v1"
DEFAULT_STATE_DIR = TOOLGRAPH_ROOT / ".rewb_state"
DB_FILENAME = "behavioral_index.db"
_MAX_SQL_BIND_VARS = 500
_CTPH_SHINGLE_LEN = 4

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS artifacts (
    artifact_sha256 TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT 'unknown',
    decision TEXT NOT NULL DEFAULT 'inconclusive',
    token_count INTEGER NOT NULL DEFAULT 0,
    indexed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS token_postings (
    token TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL,
    PRIMARY KEY (token, artifact_sha256),
    FOREIGN KEY (artifact_sha256) REFERENCES artifacts(artifact_sha256) ON DELETE CASCADE
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_postings_sha ON token_postings(artifact_sha256);
"""


def resolve_db_path(state_dir: str | Path | None = None) -> Path:
    """Resolve `<state_dir>/behavioral_index.db` honoring `REWB_STATE_DIR`."""
    if state_dir is not None:
        target = Path(state_dir)
        return target if target.suffix == ".db" else (target / DB_FILENAME)
    override = os.environ.get("REWB_STATE_DIR")
    base = Path(override) if override else DEFAULT_STATE_DIR
    return base / DB_FILENAME


def _open_db(db_path: Path, *, create: bool = True) -> sqlite3.Connection:
    if create:
        db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    if create:
        conn.executescript(_SCHEMA_SQL)
    return conn


def _normalize_host(raw: str) -> str | None:
    text = raw.strip().lower()
    if not text:
        return None
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").strip().lower()
    else:
        host = text.split("/", 1)[0].split(":", 1)[0].strip().lower()
    if not host or len(host) > 253 or any(ch.isspace() for ch in host):
        return None
    return host


def _add_ctph_shingles(tokens: set[str], raw_ctph: str) -> None:
    cleaned = raw_ctph.strip()
    if not cleaned:
        return
    # Split standard chunk:sig1:sig2 CTPH format if present.
    parts = cleaned.split(":")
    body = parts[1] if len(parts) >= 2 and parts[1] else cleaned
    if len(body) < _CTPH_SHINGLE_LEN:
        tokens.add(f"ctph_shingle:{body}")
        return
    for idx in range(0, min(len(body) - _CTPH_SHINGLE_LEN + 1, 64)):
        tokens.add(f"ctph_shingle:{body[idx : idx + _CTPH_SHINGLE_LEN]}")


def extract_behavioral_tokens(result: dict[str, Any]) -> frozenset[str]:
    """Extract deterministic, PII-free behavioral DNA tokens from a scan result."""
    tokens: set[str] = set()
    if not isinstance(result, dict):
        return frozenset()

    # Optional top-level binary correlation fields
    for key, prefix in (("imphash", "imphash"), ("rich_hash", "rich"), ("rich_md5", "rich")):
        val = result.get(key)
        if isinstance(val, str) and val.strip():
            tokens.add(f"{prefix}:{val.strip().lower()}")
    if isinstance(result.get("ctph"), str):
        _add_ctph_shingles(tokens, result["ctph"])
    if isinstance(result.get("ctph_shingles"), (list, tuple, set, frozenset)):
        for sh in result["ctph_shingles"]:
            if isinstance(sh, str) and sh.strip():
                tokens.add(f"ctph_shingle:{sh.strip()}")

    raw_findings = result.get("findings") or []
    for item in raw_findings:
        if hasattr(item, "model_dump"):
            row = item.model_dump()
        elif isinstance(item, dict):
            row = item
        else:
            continue

        rule = str(row.get("rule") or "").strip()
        if rule:
            tokens.add(f"rule:{rule}")
            if rule.startswith("killchain."):
                tokens.add(f"killchain:{rule}")
            elif rule.startswith(("yara.", "yarax.", "yaraforge.")):
                tokens.add(f"yara:{rule}")

        ev = row.get("evidence")
        if not isinstance(ev, dict):
            continue

        for k, prefix in (("imphash", "imphash"), ("rich_hash", "rich"), ("rich_md5", "rich")):
            val = ev.get(k)
            if isinstance(val, str) and val.strip():
                tokens.add(f"{prefix}:{val.strip().lower()}")

        if isinstance(ev.get("ctph"), str):
            _add_ctph_shingles(tokens, ev["ctph"])
        if isinstance(ev.get("ctph_shingles"), (list, tuple, set)):
            for sh in ev["ctph_shingles"]:
                if isinstance(sh, str) and sh.strip():
                    tokens.add(f"ctph_shingle:{sh.strip()}")

        for host_key in ("urls", "hosts", "domains", "ips", "c2", "webhooks", "onions"):
            vals = ev.get(host_key)
            if isinstance(vals, str):
                vals = [vals]
            if isinstance(vals, (list, tuple, set)):
                for entry in vals:
                    if isinstance(entry, str):
                        host = _normalize_host(entry)
                        if host:
                            tokens.add(f"ioc_host:{host}")

        for api_key in ("apis", "imports", "suspicious_imports"):
            vals = ev.get(api_key)
            if isinstance(vals, (list, tuple, set)):
                for api in vals:
                    if isinstance(api, str) and api.strip():
                        tokens.add(f"api:{api.strip()}")

        mitre_vals = ev.get("mitre")
        if isinstance(mitre_vals, (list, tuple, set)):
            for tid in mitre_vals:
                if isinstance(tid, str) and tid.strip():
                    tokens.add(f"mitre:{tid.strip().upper()}")

    return frozenset(tokens)


def index_scan_result(
    result: dict[str, Any],
    *,
    artifact_sha256: str,
    label: str | None = None,
    domain: str | None = None,
    state_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Index a scan result's behavioral DNA tokens into SQLite WAL inverted index."""
    sha = str(artifact_sha256).strip().lower()
    if not sha:
        raise ValueError("artifact_sha256 must be a non-empty string")
    safe_label = Path(label).name if label else ""
    route = result.get("route") if isinstance(result.get("route"), dict) else {}
    verdict = result.get("verdict") if isinstance(result.get("verdict"), dict) else {}
    eff_domain = str(domain) if domain else str(route.get("domain") or "unknown")
    decision = str(verdict.get("decision") or "inconclusive")
    tokens = sorted(extract_behavioral_tokens(result))
    now_iso = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

    db_path = resolve_db_path(state_dir)
    conn = _open_db(db_path, create=True)
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO artifacts (artifact_sha256, label, domain, decision, token_count, indexed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(artifact_sha256) DO UPDATE SET
                    label = excluded.label,
                    domain = excluded.domain,
                    decision = excluded.decision,
                    token_count = excluded.token_count,
                    indexed_at = excluded.indexed_at
                """,
                (sha, safe_label, eff_domain, decision, len(tokens), now_iso),
            )
            conn.execute("DELETE FROM token_postings WHERE artifact_sha256 = ?", (sha,))
            if tokens:
                conn.executemany(
                    "INSERT INTO token_postings (token, artifact_sha256) VALUES (?, ?)",
                    [(tok, sha) for tok in tokens],
                )
    finally:
        conn.close()

    return {
        "schema": SCHEMA_VERSION,
        "artifact_sha256": sha,
        "label": safe_label,
        "domain": eff_domain,
        "decision": decision,
        "token_count": len(tokens),
        "tokens": tokens,
        "db_path": str(db_path),
    }


def query_similar(
    result_or_tokens: dict[str, Any] | Iterable[str],
    *,
    top_k: int = 10,
    min_jaccard: float = 0.0,
    exclude_sha256: str | None = None,
    state_dir: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Query exact set-theoretic Jaccard & containment matches from the behavioral index."""
    if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
        raise ValueError(f"top_k must be an int >= 1, got {top_k!r}")
    if isinstance(result_or_tokens, dict):
        query_tokens = extract_behavioral_tokens(result_or_tokens)
    elif isinstance(result_or_tokens, str):
        query_tokens = frozenset({result_or_tokens}) if result_or_tokens.strip() else frozenset()
    else:
        query_tokens = frozenset(str(t).strip() for t in result_or_tokens if isinstance(t, str) and t.strip())
    if not query_tokens:
        return []

    db_path = resolve_db_path(state_dir)
    if not db_path.is_file():
        return []

    q_list = sorted(query_tokens)
    q_len = len(q_list)
    excl = exclude_sha256.strip().lower() if exclude_sha256 else None

    conn = _open_db(db_path, create=False)
    try:
        # Aggregate shared token counts in bounded IN-clause batches.
        shared_counts: dict[str, int] = {}
        for start in range(0, q_len, _MAX_SQL_BIND_VARS):
            chunk = q_list[start : start + _MAX_SQL_BIND_VARS]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT artifact_sha256, COUNT(*) FROM token_postings "
                f"WHERE token IN ({placeholders}) GROUP BY artifact_sha256",
                chunk,
            ).fetchall()
            for sha, cnt in rows:
                if excl and sha == excl:
                    continue
                shared_counts[sha] = shared_counts.get(sha, 0) + int(cnt)

        if not shared_counts:
            return []

        cand_shas = list(shared_counts.keys())
        meta_by_sha: dict[str, tuple[str, str, str, int]] = {}
        for start in range(0, len(cand_shas), _MAX_SQL_BIND_VARS):
            chunk = cand_shas[start : start + _MAX_SQL_BIND_VARS]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT artifact_sha256, label, domain, decision, token_count "
                f"FROM artifacts WHERE artifact_sha256 IN ({placeholders})",
                chunk,
            ).fetchall()
            for sha, lbl, dom, dec, tcnt in rows:
                meta_by_sha[sha] = (str(lbl), str(dom), str(dec), int(tcnt))

        scored: list[tuple[float, float, int, str, str, str, str, int]] = []
        for sha, shared_n in shared_counts.items():
            meta = meta_by_sha.get(sha)
            if meta is None:
                continue
            lbl, dom, dec, c_len = meta
            union_n = q_len + c_len - shared_n
            jaccard = (shared_n / union_n) if union_n > 0 else 0.0
            if jaccard < min_jaccard:
                continue
            min_n = min(q_len, c_len)
            containment = (shared_n / min_n) if min_n > 0 else 0.0
            scored.append((jaccard, containment, shared_n, sha, lbl, dom, dec, c_len))

        scored.sort(key=lambda row: (-row[0], -row[1], -row[2], row[3]))
        top = scored[:top_k]

        out: list[dict[str, Any]] = []
        for jaccard, containment, shared_n, sha, lbl, dom, dec, c_len in top:
            shared_toks: list[str] = []
            for start in range(0, q_len, _MAX_SQL_BIND_VARS):
                chunk = q_list[start : start + _MAX_SQL_BIND_VARS]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT token FROM token_postings "
                    f"WHERE artifact_sha256 = ? AND token IN ({placeholders})",
                    [sha, *chunk],
                ).fetchall()
                shared_toks.extend(str(r[0]) for r in rows)
            shared_toks.sort()
            out.append({
                "artifact_sha256": sha,
                "label": lbl,
                "domain": dom,
                "decision": dec,
                "jaccard": round(jaccard, 6),
                "containment": round(containment, 6),
                "shared_count": shared_n,
                "query_tokens": q_len,
                "candidate_tokens": c_len,
                "shared_tokens": shared_toks,
            })
        return out
    finally:
        conn.close()


def remove_artifact(artifact_sha256: str, *, state_dir: str | Path | None = None) -> bool:
    """Remove an artifact and its postings from the behavioral index."""
    db_path = resolve_db_path(state_dir)
    if not db_path.is_file():
        return False
    conn = _open_db(db_path, create=False)
    try:
        with conn:
            cur = conn.execute(
                "DELETE FROM artifacts WHERE artifact_sha256 = ?",
                (artifact_sha256.strip().lower(),),
            )
            return cur.rowcount > 0
    finally:
        conn.close()


def index_stats(state_dir: str | Path | None = None) -> dict[str, int]:
    """Return integer counts of indexed artifacts, postings, and distinct tokens."""
    db_path = resolve_db_path(state_dir)
    if not db_path.is_file():
        return {"artifacts": 0, "postings": 0, "distinct_tokens": 0}
    conn = _open_db(db_path, create=False)
    try:
        n_art = int(conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0])
        n_post = int(conn.execute("SELECT COUNT(*) FROM token_postings").fetchone()[0])
        n_tok = int(conn.execute("SELECT COUNT(DISTINCT token) FROM token_postings").fetchone()[0])
        return {"artifacts": n_art, "postings": n_post, "distinct_tokens": n_tok}
    finally:
        conn.close()


if __name__ == "__main__":
    import statistics
    import tempfile
    import time

    pe_implant = {
        "verdict": {"decision": "block"},
        "route": {"domain": "pe"},
        "findings": [
            {
                "rule": "killchain.pe.packed_injector",
                "severity": "high",
                "evidence": {
                    "apis": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
                    "mitre": ["T1055", "T1027"],
                },
            },
            {
                "rule": "ioc.c2_url",
                "severity": "high",
                "evidence": {"urls": ["https://c2.evil-example.invalid/beacon"]},
            },
            {
                "rule": "pe.rich_header",
                "severity": "info",
                "evidence": {"rich_md5": "deadbeef0123456789abcdef01234567"},
            },
            {
                "rule": "yaraforge.APT_Beacon",
                "severity": "high",
                "evidence": {"imphash": "00112233445566778899aabbccddeeff"},
            },
        ],
    }
    elf_variant = {
        "verdict": {"decision": "block"},
        "route": {"domain": "elf"},
        "findings": [
            {
                "rule": "ioc.c2_url",
                "severity": "high",
                "evidence": {"urls": ["https://c2.evil-example.invalid/stage2"]},
            },
            {
                "rule": "yaraforge.APT_Beacon",
                "severity": "high",
                "evidence": {"mitre": ["T1055"]},
            },
        ],
    }
    clean_pe = {
        "verdict": {"decision": "allow"},
        "route": {"domain": "pe"},
        "findings": [
            {"rule": "pe.authenticode.signed", "severity": "info", "evidence": {}},
        ],
    }

    with tempfile.TemporaryDirectory() as td:
        r1 = index_scan_result(pe_implant, artifact_sha256="a" * 64, label="implant_win.exe", state_dir=td)
        r2 = index_scan_result(clean_pe, artifact_sha256="b" * 64, label="clean.exe", state_dir=td)
        # Seed 100 background noise artifacts to benchmark realistic inverted-index query latency
        for i in range(100):
            bg = {
                "verdict": {"decision": "allow"},
                "route": {"domain": "pe"},
                "findings": [{"rule": f"bg.rule_{i}", "severity": "info", "evidence": {"rich_md5": f"{i:032x}"}}],
            }
            index_scan_result(bg, artifact_sha256=f"{i:064x}", label=f"bg_{i}.exe", state_dir=td)

        # Query cross-architecture ELF variant against indexed Windows PE implant
        hits = query_similar(elf_variant, top_k=5, min_jaccard=0.1, state_dir=td)
        assert hits and hits[0]["artifact_sha256"] == "a" * 64
        assert "ioc_host:c2.evil-example.invalid" in hits[0]["shared_tokens"]
        assert "yara:yaraforge.APT_Beacon" in hits[0]["shared_tokens"]
        assert hits[0]["containment"] > 0.5

        q_ms: list[float] = []
        for _ in range(100):
            t0 = time.perf_counter()
            _ = query_similar(elf_variant, top_k=10, state_dir=td)
            q_ms.append((time.perf_counter() - t0) * 1e3)

        st = index_stats(state_dir=td)
        removed = remove_artifact("b" * 64, state_dir=td)
        ok = (
            r1["token_count"] > 5
            and r2["token_count"] == 1
            and hits[0]["artifact_sha256"] == "a" * 64
            and st["artifacts"] == 102
            and removed
        )
        print(
            f"INDEX_STATS={st} | TOP_HIT=({hits[0]['label']}, jaccard={hits[0]['jaccard']}, "
            f"containment={hits[0]['containment']}) | query_med={statistics.median(q_ms):.3f}ms "
            f"min={min(q_ms):.3f}ms PASS={ok}"
        )
        if not ok:
            raise SystemExit(1)
