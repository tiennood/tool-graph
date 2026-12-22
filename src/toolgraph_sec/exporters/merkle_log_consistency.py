"""merkle_log_consistency.py -- Exact RFC 6962 Merkle Inclusion & Consistency Proofs (`rewb.merkle_consistency.v1`).

Pure Python stdlib implementation of RFC 6962 §2.1 domain-separated SHA-256
Merkle Trees (`0x00 || leaf`, `0x01 || left || right`, largest power-of-2 split
`k < n`) over `evidence_transparency_log.py` entries:
  * `merkle_tree_hash(leaves)` -> exact 32-byte RFC 6962 tree head
  * `generate_inclusion_proof` / `verify_inclusion_proof` -> O(log N) inclusion
  * `generate_consistency_proof` / `verify_consistency_proof` -> O(log N)
    append-only consistency proof (catches split-view / equivocation attacks)
  * Convenience wrappers `log_tree_head(db_path)` and
    `log_consistency_proof(db_path, first_size, second_size)` over SQLite WAL
    `TransparencyLog`.

Zero third-party dependencies, zero hand-tuned weights, zero local PII.
"""
import argparse
import hashlib
import json
import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import evidence_transparency_log as tlog_mod

__all__ = [
    "SCHEMA_VERSION",
    "generate_consistency_proof",
    "generate_inclusion_proof",
    "log_consistency_proof",
    "log_tree_head",
    "merkle_tree_hash",
    "verify_consistency_proof",
    "verify_inclusion_proof",
]

SCHEMA_VERSION = "rewb.merkle_consistency.v1"
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"
_EMPTY_HASH = hashlib.sha256(b"").digest()


def _hash_leaf(leaf: bytes) -> bytes:
    return hashlib.sha256(_LEAF_PREFIX + leaf).digest()


def _hash_children(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def _largest_pow2_less_than(n: int) -> int:
    """Return the largest power of 2 strictly less than `n` (for `n >= 2`)."""
    return 1 << ((n - 1).bit_length() - 1)


def _decode_hex_digest(raw: str) -> bytes | None:
    if not isinstance(raw, str) or len(raw) != 64:
        return None
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return None


def _mth_slice(leaves: Sequence[bytes], start: int, end: int) -> bytes:
    n = end - start
    if n <= 0:
        return _EMPTY_HASH
    if n == 1:
        return _hash_leaf(leaves[start])
    k = _largest_pow2_less_than(n)
    return _hash_children(_mth_slice(leaves, start, start + k), _mth_slice(leaves, start + k, end))


def merkle_tree_hash(leaves: Sequence[bytes]) -> bytes:
    """Compute the exact 32-byte RFC 6962 §2.1 Merkle Tree Hash `MTH(D[n])`."""
    return _mth_slice(leaves, 0, len(leaves))


def _inclusion_path(leaves: Sequence[bytes], start: int, end: int, index: int, out: list[bytes]) -> None:
    n = end - start
    if n <= 1:
        return
    k = _largest_pow2_less_than(n)
    if index < k:
        _inclusion_path(leaves, start, start + k, index, out)
        out.append(_mth_slice(leaves, start + k, end))
    else:
        _inclusion_path(leaves, start + k, end, index - k, out)
        out.append(_mth_slice(leaves, start, start + k))


def generate_inclusion_proof(leaves: Sequence[bytes], index: int) -> list[str]:
    """Generate an O(log N) RFC 6962 §2.1.1 Merkle inclusion proof (list of 64-hex digests)."""
    n = len(leaves)
    if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= n:
        raise ValueError(f"index {index!r} out of bounds for tree_size={n}")
    proof: list[bytes] = []
    _inclusion_path(leaves, 0, n, index, proof)
    return [h.hex() for h in proof]


def verify_inclusion_proof(
    leaf_bytes: bytes,
    index: int,
    tree_size: int,
    proof_hex: Sequence[str],
    root_hex: str,
) -> bool:
    """Verify an O(log N) RFC 6962 Merkle inclusion proof against `root_hex`."""
    if isinstance(index, bool) or isinstance(tree_size, bool):
        return False
    if not isinstance(index, int) or not isinstance(tree_size, int):
        return False
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False
    expected_root = _decode_hex_digest(root_hex)
    if expected_root is None:
        return False

    proof: list[bytes] = []
    for item in proof_hex:
        dig = _decode_hex_digest(item)
        if dig is None:
            return False
        proof.append(dig)

    fn = index
    sn = tree_size - 1
    r = _hash_leaf(leaf_bytes)
    for p_bytes in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _hash_children(p_bytes, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _hash_children(r, p_bytes)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == expected_root


def _subproof(
    leaves: Sequence[bytes],
    start: int,
    end: int,
    m: int,
    complete: bool,
    out: list[bytes],
) -> None:
    n = end - start
    if m == n:
        if not complete:
            out.append(_mth_slice(leaves, start, end))
        return
    k = _largest_pow2_less_than(n)
    if m <= k:
        _subproof(leaves, start, start + k, m, complete, out)
        out.append(_mth_slice(leaves, start + k, end))
    else:
        _subproof(leaves, start + k, end, m - k, False, out)
        out.append(_mth_slice(leaves, start, start + k))


def generate_consistency_proof(
    leaves: Sequence[bytes],
    first_size: int,
    second_size: int,
) -> list[str]:
    """Generate an O(log N) RFC 6962 §2.1.2 `SUBPROOF` consistency proof for `first_size <= second_size`."""
    if isinstance(first_size, bool) or isinstance(second_size, bool):
        raise ValueError("first_size and second_size must be integers")
    if first_size < 0 or second_size < first_size or second_size > len(leaves):
        raise ValueError(
            f"invalid sizes: first_size={first_size}, second_size={second_size}, len(leaves)={len(leaves)}"
        )
    if first_size == 0 or first_size == second_size:
        return []
    proof: list[bytes] = []
    _subproof(leaves, 0, second_size, first_size, True, proof)
    return [h.hex() for h in proof]


def verify_consistency_proof(
    first_size: int,
    second_size: int,
    first_root_hex: str,
    second_root_hex: str,
    proof_hex: Sequence[str],
) -> bool:
    """Verify an O(log N) RFC 6962 consistency proof proving `first_root` is an append-only prefix of `second_root`."""
    if isinstance(first_size, bool) or isinstance(second_size, bool):
        return False
    if not isinstance(first_size, int) or not isinstance(second_size, int):
        return False
    if first_size < 0 or second_size < first_size:
        return False

    first_root = _decode_hex_digest(first_root_hex)
    second_root = _decode_hex_digest(second_root_hex)
    if first_root is None or second_root is None:
        return False

    if first_size == 0:
        return len(proof_hex) == 0 and first_root == _EMPTY_HASH
    if first_size == second_size:
        return len(proof_hex) == 0 and first_root == second_root
    if not proof_hex:
        return False

    proof: list[bytes] = []
    for item in proof_hex:
        dig = _decode_hex_digest(item)
        if dig is None:
            return False
        proof.append(dig)

    nodes = [first_root, *proof] if (first_size & (first_size - 1)) == 0 else list(proof)
    fn = first_size - 1
    sn = second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = nodes[0]
    sr = nodes[0]
    for c in nodes[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = _hash_children(c, fr)
            sr = _hash_children(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _hash_children(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == first_root and sr == second_root


def _read_log_leaves(db_path: str | Path | None = None) -> list[bytes]:
    tlog = tlog_mod.TransparencyLog(db_path)
    conn = sqlite3.connect(str(tlog.db_path), timeout=30.0)
    try:
        rows = conn.execute(
            "SELECT entry_hash, payload_json FROM tlog_entries ORDER BY seq ASC"
        ).fetchall()
    finally:
        conn.close()
    # Canonical leaf binds entry_hash + canonical payload_json
    return [f"{row[0]}:{row[1]}".encode() for row in rows]


def log_tree_head(db_path: str | Path | None = None) -> dict[str, Any]:
    """Compute the RFC 6962 Signed-Tree-Head summary for a `TransparencyLog` database."""
    leaves = _read_log_leaves(db_path)
    root_hex = merkle_tree_hash(leaves).hex()
    return {
        "schema_version": SCHEMA_VERSION,
        "tree_size": len(leaves),
        "root_sha256": root_hex,
    }


def log_consistency_proof(
    db_path: str | Path | None,
    first_size: int,
    second_size: int,
) -> dict[str, Any]:
    """Generate and self-verify an RFC 6962 consistency proof between two sizes of `TransparencyLog`."""
    leaves = _read_log_leaves(db_path)
    if first_size < 0 or second_size < first_size or second_size > len(leaves):
        raise ValueError(
            f"invalid consistency bounds ({first_size}, {second_size}) for log size {len(leaves)}"
        )
    first_root = merkle_tree_hash(leaves[:first_size]).hex()
    second_root = merkle_tree_hash(leaves[:second_size]).hex()
    proof = generate_consistency_proof(leaves[:second_size], first_size, second_size)
    verified = verify_consistency_proof(first_size, second_size, first_root, second_root, proof)
    return {
        "schema_version": SCHEMA_VERSION,
        "first_size": first_size,
        "second_size": second_size,
        "first_root_sha256": first_root,
        "second_root_sha256": second_root,
        "proof_hex": proof,
        "proof_len": len(proof),
        "verified": verified,
    }


def _run_self_check() -> int:
    import statistics
    import tempfile
    import time

    leaves = [f"leaf-{i}".encode("ascii") for i in range(17)]

    # 1. Exhaustive inclusion proof check for all 1 <= n <= 17 and 0 <= i < n (153 cases)
    inc_cases = 0
    for n in range(1, 18):
        sub = leaves[:n]
        root = merkle_tree_hash(sub).hex()
        for idx in range(n):
            proof = generate_inclusion_proof(sub, idx)
            assert verify_inclusion_proof(sub[idx], idx, n, proof, root), f"inc failed n={n} i={idx}"
            # Tampered leaf must fail
            assert not verify_inclusion_proof(sub[idx] + b"X", idx, n, proof, root)
            inc_cases += 1

    # 2. Exhaustive consistency proof check for ALL 1 <= first <= second <= 17 (153 pairs)
    cons_cases = 0
    for second in range(1, 18):
        sub2 = leaves[:second]
        root2 = merkle_tree_hash(sub2).hex()
        for first in range(1, second + 1):
            root1 = merkle_tree_hash(leaves[:first]).hex()
            proof = generate_consistency_proof(sub2, first, second)
            assert verify_consistency_proof(first, second, root1, root2, proof), (
                f"cons failed first={first} second={second}"
            )
            cons_cases += 1

    # 3. Split-view / equivocation attack rejection: mutate leaf 2 in second tree!
    forked_leaves = list(leaves)
    forked_leaves[2] = b"EVIL-FORKED-LEAF-2"
    root_old = merkle_tree_hash(leaves[:7]).hex()
    root_forked = merkle_tree_hash(forked_leaves[:13]).hex()
    bad_proof = generate_consistency_proof(forked_leaves[:13], 7, 13)
    split_view_rejected = not verify_consistency_proof(7, 13, root_old, root_forked, bad_proof)

    # 4. TransparencyLog integration check (isolated temp SQLite WAL)
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "tlog.sqlite"
        tlog = tlog_mod.TransparencyLog(db)
        for i in range(12):
            tlog.append({"idx": i, "decision": "allow"}, verdict="allow")
        sth = log_tree_head(db)
        cproof = log_consistency_proof(db, 5, 12)
        tlog_ok = sth["tree_size"] == 12 and cproof["verified"] and cproof["second_root_sha256"] == sth["root_sha256"]

    # 5. Micro-benchmark on 256-leaf tree
    leaves_256 = [f"entry-{i}".encode("ascii") for i in range(256)]
    r1 = merkle_tree_hash(leaves_256[:129]).hex()
    r2 = merkle_tree_hash(leaves_256).hex()
    p256 = generate_consistency_proof(leaves_256, 129, 256)
    ver_us = []
    for _ in range(500):
        t0 = time.perf_counter()
        assert verify_consistency_proof(129, 256, r1, r2, p256)
        ver_us.append((time.perf_counter() - t0) * 1e6)

    ok = inc_cases == 153 and cons_cases == 153 and split_view_rejected and tlog_ok
    print(
        f"SCHEMA={SCHEMA_VERSION} inc_cases={inc_cases} cons_cases={cons_cases} "
        f"split_view_rejected={split_view_rejected} verify_256_med={statistics.median(ver_us):.1f}us PASS={ok}"
    )
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RFC 6962 Merkle inclusion & consistency proofs.")
    parser.add_argument("--db", default=None, help="Path to TransparencyLog SQLite database")
    parser.add_argument("--first-size", type=int, default=None, help="Earlier tree size")
    parser.add_argument("--second-size", type=int, default=None, help="Later tree size")
    parser.add_argument("--self-check", action="store_true", help="Run exhaustive RFC 6962 self-checks")
    args = parser.parse_args(argv)
    if args.self_check:
        return _run_self_check()
    if args.first_size is not None and args.second_size is not None:
        out = log_consistency_proof(args.db, args.first_size, args.second_size)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if out["verified"] else 1
    sth = log_tree_head(args.db)
    print(json.dumps(sth, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
