"""evidence_transparency_log.py -- Append-Only Cryptographic Transparency Log (`rewb.tlog.v1`).

Pure Python stdlib SQLite WAL (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL`)
hash-chained transparency log for tamper-evident triage audit trails:
  * Chained entry hash:
      `entry_hash = SHA-256(b"rewb.tlog.v1\\x00" + seq_8B_be + prev_hash + payload_sha256)`
  * Genesis `prev_hash = "0" * 64`
  * O(N) full-chain cryptographic verification (`verify_chain`) catching any
    1-byte payload tamper, `entry_hash` tamper, `prev_hash` break, or deleted /
    missing sequence number
  * Explicit `conn.close()` in `finally:` for immediate Windows `unlink()`.

Zero third-party dependencies, zero hand-tuned weights, zero local PII.
"""
import argparse
import hashlib
import json
import os
import sqlite3
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..core._paths import TOOLGRAPH_ROOT

__all__ = [
    "DB_FILENAME",
    "DEFAULT_STATE_DIR",
    "GENESIS_HASH",
    "SCHEMA_VERSION",
    "TransparencyLog",
    "canonical_json_str",
    "compute_entry_hash",
]

SCHEMA_VERSION = "rewb.tlog.v1"
GENESIS_HASH = "0" * 64
DEFAULT_STATE_DIR = TOOLGRAPH_ROOT / ".rewb_state"
DB_FILENAME = "transparency_log.sqlite"
_CHAIN_DOMAIN = b"rewb.tlog.v1\x00"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tlog_entries (
    seq INTEGER PRIMARY KEY,
    recorded_at TEXT NOT NULL,
    artifact_sha256 TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


def canonical_json_str(payload: Any) -> str:
    """Serialize `payload` to deterministic compact canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def compute_entry_hash(seq: int, prev_hash: str, payload_sha256: str) -> str:
    """Compute domain-separated SHA-256 hash chaining `(seq, prev_hash, payload_sha256)`."""
    seq_bytes = int(seq).to_bytes(8, "big", signed=False)
    return hashlib.sha256(
        _CHAIN_DOMAIN + seq_bytes + prev_hash.encode("ascii") + payload_sha256.encode("ascii")
    ).hexdigest()


def _resolve_db_path(db_path: str | Path | None = None) -> Path:
    if db_path is not None:
        target = Path(db_path)
        return target if target.suffix else (target / DB_FILENAME)
    override = os.environ.get("REWB_STATE_DIR")
    base = Path(override) if override else DEFAULT_STATE_DIR
    return base / DB_FILENAME


class TransparencyLog:
    """Append-only SQLite WAL hash-chained cryptographic transparency log."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = _resolve_db_path(db_path)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_SCHEMA_SQL)
        finally:
            conn.close()

    def append(
        self,
        payload: dict[str, Any],
        *,
        artifact_sha256: str = "",
        verdict: str = "",
        recorded_at: str | None = None,
    ) -> dict[str, Any]:
        """Atomically append a canonical payload entry to the hash chain."""
        if not isinstance(payload, dict):
            raise TypeError(f"TransparencyLog.append expected dict payload, got {type(payload).__name__}")
        canon = canonical_json_str(payload)
        payload_sha256 = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        sha_clean = str(artifact_sha256 or "").strip().lower()
        verdict_clean = str(verdict or "").strip().lower()
        ts = recorded_at or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT seq, entry_hash FROM tlog_entries ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if row is None:
                    seq = 1
                    prev_hash = GENESIS_HASH
                else:
                    seq = int(row[0]) + 1
                    prev_hash = str(row[1])
                entry_hash = compute_entry_hash(seq, prev_hash, payload_sha256)
                conn.execute(
                    """
                    INSERT INTO tlog_entries (
                        seq, recorded_at, artifact_sha256, verdict,
                        payload_json, payload_sha256, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (seq, ts, sha_clean, verdict_clean, canon, payload_sha256, prev_hash, entry_hash),
                )
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

        return {
            "schema_version": SCHEMA_VERSION,
            "seq": seq,
            "recorded_at": ts,
            "artifact_sha256": sha_clean,
            "verdict": verdict_clean,
            "payload_sha256": payload_sha256,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def get_entry(self, seq: int) -> dict[str, Any] | None:
        """Fetch a single entry by 1-based sequence number, or `None` if absent."""
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT seq, recorded_at, artifact_sha256, verdict,
                       payload_json, payload_sha256, prev_hash, entry_hash
                FROM tlog_entries WHERE seq = ?
                """,
                (seq,),
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        try:
            payload_obj = json.loads(row[4])
        except json.JSONDecodeError:
            payload_obj = row[4]
        return {
            "schema_version": SCHEMA_VERSION,
            "seq": int(row[0]),
            "recorded_at": str(row[1]),
            "artifact_sha256": str(row[2]),
            "verdict": str(row[3]),
            "payload": payload_obj,
            "payload_sha256": str(row[5]),
            "prev_hash": str(row[6]),
            "entry_hash": str(row[7]),
        }

    def stats(self) -> dict[str, Any]:
        """Return entry count, head sequence number, and head hash."""
        conn = self._connect()
        try:
            count = int(conn.execute("SELECT COUNT(*) FROM tlog_entries").fetchone()[0])
            head = conn.execute(
                "SELECT seq, entry_hash FROM tlog_entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        head_seq = int(head[0]) if head is not None else 0
        head_hash = str(head[1]) if head is not None else GENESIS_HASH
        return {
            "schema_version": SCHEMA_VERSION,
            "count": count,
            "head_seq": head_seq,
            "head_hash": head_hash,
        }

    def inclusion_proof(self, seq: int) -> dict[str, Any]:
        """Return inclusion proof binding `seq` to the current chain head."""
        entry = self.get_entry(seq)
        st = self.stats()
        if entry is None:
            return {
                "schema_version": SCHEMA_VERSION,
                "found": False,
                "seq": seq,
                "entry": None,
                "prev_hash": "",
                "entry_hash": "",
                "chain_head_seq": st["head_seq"],
                "chain_head_hash": st["head_hash"],
            }
        return {
            "schema_version": SCHEMA_VERSION,
            "found": True,
            "seq": entry["seq"],
            "entry": entry,
            "prev_hash": entry["prev_hash"],
            "entry_hash": entry["entry_hash"],
            "payload_sha256": entry["payload_sha256"],
            "chain_head_seq": st["head_seq"],
            "chain_head_hash": st["head_hash"],
        }

    def verify_chain(self) -> dict[str, Any]:
        """O(N) full-chain verification catching payload/hash tampers or missing sequence gaps."""
        errors: list[str] = []
        expected_seq = 1
        expected_prev = GENESIS_HASH
        head_seq = 0
        head_hash = GENESIS_HASH
        checked = 0

        conn = self._connect()
        try:
            cursor = conn.execute(
                """
                SELECT seq, payload_json, payload_sha256, prev_hash, entry_hash
                FROM tlog_entries ORDER BY seq ASC
                """
            )
            for row in cursor:
                seq = int(row[0])
                payload_json = str(row[1])
                stored_payload_sha = str(row[2])
                stored_prev = str(row[3])
                stored_entry_hash = str(row[4])
                checked += 1

                if seq != expected_seq:
                    errors.append(f"sequence_gap:expected_{expected_seq}_got_{seq}")
                if stored_prev != expected_prev:
                    errors.append(f"prev_hash_mismatch:seq={seq}")

                actual_payload_sha = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
                if actual_payload_sha != stored_payload_sha:
                    errors.append(f"payload_tampered:seq={seq}")

                expected_entry_hash = compute_entry_hash(seq, stored_prev, actual_payload_sha)
                if expected_entry_hash != stored_entry_hash:
                    errors.append(f"entry_hash_mismatch:seq={seq}")

                expected_seq = seq + 1
                expected_prev = stored_entry_hash
                head_seq = seq
                head_hash = stored_entry_hash
        finally:
            conn.close()

        return {
            "schema_version": SCHEMA_VERSION,
            "valid": len(errors) == 0,
            "checked_entries": checked,
            "head_seq": head_seq,
            "head_hash": head_hash,
            "errors": errors,
        }


def _run_self_check() -> int:
    import statistics
    import tempfile
    import time

    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "tlog.sqlite"
        tlog = TransparencyLog(db)

        # 1. Append 20 entries and measure append latency
        append_ms: list[float] = []
        for idx in range(20):
            t0 = time.perf_counter()
            rec = tlog.append(
                {"verdict": {"decision": "allow" if idx % 2 == 0 else "block"}, "idx": idx},
                artifact_sha256=f"{idx + 1:064x}",
                verdict="allow" if idx % 2 == 0 else "block",
            )
            append_ms.append((time.perf_counter() - t0) * 1e3)
            assert rec["seq"] == idx + 1

        st = tlog.stats()
        proof = tlog.inclusion_proof(10)
        ver_ms: list[float] = []
        for _ in range(20):
            t0 = time.perf_counter()
            v_ok = tlog.verify_chain()
            ver_ms.append((time.perf_counter() - t0) * 1e3)
            assert v_ok["valid"]

        # 2. Tamper 1 byte of payload_json in SQLite -> MUST catch!
        conn = sqlite3.connect(str(db))
        try:
            conn.execute("UPDATE tlog_entries SET payload_json = '{\"tampered\":true}' WHERE seq = 5")
            conn.commit()
        finally:
            conn.close()
        v_payload_tamper = tlog.verify_chain()

        # 3. Restore and test deleting middle sequence number -> MUST catch sequence gap + prev_hash break!
        db2 = Path(td) / "tlog_del.sqlite"
        tlog2 = TransparencyLog(db2)
        for idx in range(5):
            tlog2.append({"idx": idx}, verdict="allow")
        conn2 = sqlite3.connect(str(db2))
        try:
            conn2.execute("DELETE FROM tlog_entries WHERE seq = 3")
            conn2.commit()
        finally:
            conn2.close()
        v_deleted = tlog2.verify_chain()

        ok = (
            st["count"] == 20
            and st["head_seq"] == 20
            and proof["found"]
            and proof["chain_head_seq"] == 20
            and v_ok["valid"]
            and not v_payload_tamper["valid"]
            and any("payload_tampered:seq=5" in e for e in v_payload_tamper["errors"])
            and not v_deleted["valid"]
            and any("sequence_gap:expected_3_got_4" in e for e in v_deleted["errors"])
        )
        print(
            f"SCHEMA={SCHEMA_VERSION} entries={st['count']} "
            f"append_med={statistics.median(append_ms):.2f}ms verify20_med={statistics.median(ver_ms):.2f}ms "
            f"head={st['head_hash'][:16]} PASS={ok}"
        )
        return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Append-only cryptographic transparency log (rewb.tlog.v1).")
    parser.add_argument("--db", default=None, help="Path to SQLite transparency log database")
    parser.add_argument("--self-check", action="store_true", help="Run standalone self-checks")
    sub = parser.add_subparsers(dest="cmd")

    p_app = sub.add_parser("append", help="Append a JSON file to the transparency log")
    p_app.add_argument("json_file", help="Path to JSON payload file")
    p_app.add_argument("--sha256", default="", help="Optional artifact SHA-256")
    p_app.add_argument("--verdict", default="", help="Optional verdict label")

    sub.add_parser("verify", help="Verify full cryptographic hash chain")
    sub.add_parser("stats", help="Show transparency log head & entry count")

    p_proof = sub.add_parser("proof", help="Fetch inclusion proof for a sequence number")
    p_proof.add_argument("seq", type=int, help="1-based sequence number")

    args = parser.parse_args(argv)
    if args.self_check or args.cmd is None:
        return _run_self_check()

    tlog = TransparencyLog(args.db)
    if args.cmd == "append":
        data = json.loads(Path(args.json_file).read_text(encoding="utf-8"))
        out = tlog.append(data, artifact_sha256=args.sha256, verdict=args.verdict)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "verify":
        res = tlog.verify_chain()
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    if args.cmd == "stats":
        print(json.dumps(tlog.stats(), indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "proof":
        res = tlog.inclusion_proof(args.seq)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["found"] else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
