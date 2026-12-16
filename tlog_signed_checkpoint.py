"""tlog_signed_checkpoint.py -- C2SP Signed-Note / Ed25519 Signed Tree Head (`rewb.tlog_checkpoint.v1`).

Combines RFC 6962 Merkle Tree Heads (`merkle_log_consistency.py`), append-only
SQLite WAL transparency logs (`evidence_transparency_log.py`), and lazy Ed25519
cryptography (`ed25519_signer.py`) into C2SP `tlog-checkpoint` signed notes:
  * Exact 3-line C2SP checkpoint body:
      `<origin>\\n<tree_size>\\n<base64(32B root_hash)>\\n`
  * C2SP `signed-note` signature line:
      `\\u2014 <key_name> <base64(4B key_hash + 64B ed25519_sig)>\\n`
  * Offline `verify_log_checkpoint(...)` & `verify_checkpoint_evolution(...)`
    proving both Ed25519 authenticity and RFC 6962 append-only consistency.

Zero hand-tuned weights, zero local PII.
"""
import argparse
import base64
import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import ed25519_signer
import merkle_log_consistency as mlc

__all__ = [
    "DEFAULT_KEY_NAME",
    "DEFAULT_ORIGIN",
    "SCHEMA_VERSION",
    "format_checkpoint_body",
    "parse_checkpoint_note",
    "sign_log_checkpoint",
    "verify_checkpoint_evolution",
    "verify_log_checkpoint",
]

SCHEMA_VERSION = "rewb.tlog_checkpoint.v1"
DEFAULT_ORIGIN = "tool-graph.dev/tlog/v1"
DEFAULT_KEY_NAME = "tool-graph"
_EM_DASH_PREFIX = "\u2014 "


def format_checkpoint_body(origin: str, tree_size: int, root_hash_hex: str) -> str:
    """Format the exact 3-line C2SP Checkpoint body (`origin\\nsize\\nb64(root)\\n`)."""
    if not isinstance(origin, str) or not origin.strip() or "\n" in origin or "\r" in origin:
        raise ValueError(f"invalid checkpoint origin: {origin!r}")
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 0:
        raise ValueError(f"tree_size must be a non-negative int, got {tree_size!r}")
    if not isinstance(root_hash_hex, str) or len(root_hash_hex) != 64:
        raise ValueError("root_hash_hex must be a 64-character SHA-256 hex digest")
    root_raw = bytes.fromhex(root_hash_hex)
    root_b64 = base64.b64encode(root_raw).decode("ascii")
    return f"{origin}\n{tree_size}\n{root_b64}\n"


def _ed25519_key_hash_4b(key_name: str, public_key: Any, serialization: Any) -> bytes:
    raw_pub = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(f"{key_name}\n\x01".encode() + raw_pub).digest()[:4]


def parse_checkpoint_note(note_text: str) -> dict[str, Any]:
    """Parse a C2SP `signed-note` checkpoint string into body, origin, size, root, and signatures."""
    if not isinstance(note_text, str) or "\n\n" not in note_text:
        raise ValueError("signed-note must contain a blank line separating body and signatures")
    body_part, sig_part = note_text.split("\n\n", 1)
    body = body_part + "\n"
    lines = body_part.split("\n")
    if len(lines) < 3:
        raise ValueError(f"checkpoint body must have at least 3 lines, got {len(lines)}")
    origin = lines[0]
    try:
        tree_size = int(lines[1])
    except ValueError as exc:
        raise ValueError(f"invalid tree_size line: {lines[1]!r}") from exc
    if tree_size < 0:
        raise ValueError(f"negative tree_size: {tree_size}")
    try:
        root_raw = base64.b64decode(lines[2].encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"invalid base64 root hash: {exc}") from exc
    if len(root_raw) != 32:
        raise ValueError(f"expected 32-byte root hash, got {len(root_raw)} bytes")

    signatures: list[dict[str, Any]] = []
    for sig_line in sig_part.splitlines():
        if not sig_line.strip():
            continue
        if not sig_line.startswith(_EM_DASH_PREFIX):
            raise ValueError(f"malformed C2SP signature line: {sig_line!r}")
        rest = sig_line[len(_EM_DASH_PREFIX) :]
        parts = rest.split(" ", 1)
        if len(parts) != 2:
            raise ValueError(f"malformed C2SP signature fields: {sig_line!r}")
        kname, blob_b64 = parts[0], parts[1].strip()
        blob = base64.b64decode(blob_b64.encode("ascii"), validate=True)
        if len(blob) != 68:  # 4B key_hash + 64B Ed25519 signature
            raise ValueError(f"expected 68-byte C2SP Ed25519 signature blob, got {len(blob)}")
        signatures.append({
            "key_name": kname,
            "key_hash_hex": blob[:4].hex(),
            "signature_bytes": blob[4:],
            "signature_b64": base64.b64encode(blob[4:]).decode("ascii"),
        })
    if not signatures:
        raise ValueError("signed-note contains no signature lines")

    return {
        "origin": origin,
        "tree_size": tree_size,
        "root_hash": root_raw.hex(),
        "body": body,
        "signatures": signatures,
    }


def sign_log_checkpoint(
    db_path: str | Path | None,
    private_key_pem: str | bytes | Path,
    *,
    origin: str = DEFAULT_ORIGIN,
    key_name: str = DEFAULT_KEY_NAME,
) -> dict[str, Any]:
    """Compute live RFC 6962 `log_tree_head(db_path)` and sign as a C2SP Ed25519 checkpoint."""
    if not key_name or " " in key_name or "\n" in key_name:
        raise ValueError(f"invalid C2SP key_name: {key_name!r}")
    sth = mlc.log_tree_head(db_path)
    tree_size = int(sth["tree_size"])
    root_hash = str(sth["root_sha256"])
    body = format_checkpoint_body(origin, tree_size, root_hash)

    ed25519, serialization = ed25519_signer._load_crypto()
    priv = serialization.load_pem_private_key(ed25519_signer._read_pem_bytes(private_key_pem), password=None)
    if not isinstance(priv, ed25519.Ed25519PrivateKey):
        raise ValueError(f"expected Ed25519 private key, got {type(priv).__name__}")

    pub = priv.public_key()
    key_id = ed25519_signer._spki_fingerprint(pub, serialization)[:16]
    key_hash_4b = _ed25519_key_hash_4b(key_name, pub, serialization)
    sig_raw = priv.sign(body.encode("utf-8"))
    sig_b64 = base64.b64encode(sig_raw).decode("ascii")
    note_sig_b64 = base64.b64encode(key_hash_4b + sig_raw).decode("ascii")
    note = f"{body}\n{_EM_DASH_PREFIX}{key_name} {note_sig_b64}\n"

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "origin": origin,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "key_name": key_name,
        "key_id": key_id,
        "signature_b64": sig_b64,
        "note": note,
    }


def _coerce_checkpoint(checkpoint_or_note: dict[str, Any] | str | bytes | Path) -> tuple[dict[str, Any] | None, str]:
    if isinstance(checkpoint_or_note, dict):
        note = checkpoint_or_note.get("note")
        if not isinstance(note, str):
            raise ValueError("checkpoint dict missing string 'note' field")
        return checkpoint_or_note, note
    if isinstance(checkpoint_or_note, Path):
        raw = checkpoint_or_note.read_text(encoding="utf-8")
        if raw.lstrip().startswith("{"):
            obj = json.loads(raw)
            return obj, str(obj.get("note") or "")
        return None, raw
    if isinstance(checkpoint_or_note, bytes):
        raw = checkpoint_or_note.decode("utf-8")
        if raw.lstrip().startswith("{"):
            obj = json.loads(raw)
            return obj, str(obj.get("note") or "")
        return None, raw
    if isinstance(checkpoint_or_note, str):
        if checkpoint_or_note.lstrip().startswith("{"):
            obj = json.loads(checkpoint_or_note)
            return obj, str(obj.get("note") or "")
        cand = Path(checkpoint_or_note)
        if "\n" not in checkpoint_or_note and cand.is_file():
            return _coerce_checkpoint(cand)
        return None, checkpoint_or_note
    raise TypeError(f"unsupported checkpoint input type: {type(checkpoint_or_note).__name__}")


def verify_log_checkpoint(
    checkpoint_or_note: dict[str, Any] | str | bytes | Path,
    public_key_pem: str | bytes | Path,
    *,
    expected_origin: str | None = None,
) -> dict[str, Any]:
    """Verify a C2SP Ed25519 Signed Tree Head checkpoint offline (fail-closed)."""
    errors: list[str] = []
    try:
        meta_dict, note_text = _coerce_checkpoint(checkpoint_or_note)
        parsed = parse_checkpoint_note(note_text)
    except Exception as exc:
        return {
            "valid": False,
            "schema": SCHEMA_VERSION,
            "origin": "",
            "tree_size": -1,
            "root_hash": "",
            "key_id": "",
            "checks": {"format": False, "origin": False, "fields_match": False, "signature": False},
            "errors": [f"parse_error:{exc}"],
        }

    origin = str(parsed["origin"])
    tree_size = int(parsed["tree_size"])
    root_hash = str(parsed["root_hash"])
    body_bytes = str(parsed["body"]).encode("utf-8")

    origin_ok = expected_origin is None or origin == expected_origin
    if not origin_ok:
        errors.append(f"origin_mismatch:expected={expected_origin!r}_got={origin!r}")

    fields_ok = True
    if meta_dict is not None:
        if meta_dict.get("origin") is not None and meta_dict.get("origin") != origin:
            fields_ok = False
            errors.append("dict_origin_mismatch")
        if meta_dict.get("tree_size") is not None and meta_dict.get("tree_size") != tree_size:
            fields_ok = False
            errors.append("dict_tree_size_mismatch")
        if meta_dict.get("root_hash") is not None and meta_dict.get("root_hash") != root_hash:
            fields_ok = False
            errors.append("dict_root_hash_mismatch")
        if (
            meta_dict.get("signature_b64") is not None
            and meta_dict.get("signature_b64") != parsed["signatures"][0]["signature_b64"]
        ):
            fields_ok = False
            errors.append("dict_signature_mismatch")

    sig_ok = False
    key_id = ""
    try:
        ed25519, serialization = ed25519_signer._load_crypto()
        pub = serialization.load_pem_public_key(ed25519_signer._read_pem_bytes(public_key_pem))
        if not isinstance(pub, ed25519.Ed25519PublicKey):
            errors.append(f"invalid_public_key_type:{type(pub).__name__}")
        else:
            key_id = ed25519_signer._spki_fingerprint(pub, serialization)[:16]
            for sig_info in parsed["signatures"]:
                try:
                    pub.verify(sig_info["signature_bytes"], body_bytes)
                    sig_ok = True
                    break
                except Exception:
                    continue
            if not sig_ok:
                errors.append("ed25519_signature_invalid")
    except Exception as exc:
        errors.append(f"signature_error:{type(exc).__name__}")

    valid = origin_ok and fields_ok and sig_ok and not errors
    return {
        "valid": valid,
        "schema": SCHEMA_VERSION,
        "origin": origin,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "key_id": key_id,
        "checks": {
            "format": True,
            "origin": origin_ok,
            "fields_match": fields_ok,
            "signature": sig_ok,
        },
        "errors": errors,
    }


def verify_checkpoint_evolution(
    old_cp: dict[str, Any] | str | bytes | Path,
    new_cp: dict[str, Any] | str | bytes | Path,
    consistency_proof_hex: Sequence[str],
    public_key_pem: str | bytes | Path,
    *,
    expected_origin: str | None = None,
) -> dict[str, Any]:
    """Verify both Ed25519 checkpoints AND RFC 6962 append-only Merkle consistency between them."""
    v_old = verify_log_checkpoint(old_cp, public_key_pem, expected_origin=expected_origin)
    v_new = verify_log_checkpoint(new_cp, public_key_pem, expected_origin=expected_origin)
    errors: list[str] = []
    if not v_old["valid"]:
        errors.extend(f"old:{e}" for e in v_old["errors"])
    if not v_new["valid"]:
        errors.extend(f"new:{e}" for e in v_new["errors"])

    origin_same = bool(v_old["origin"]) and v_old["origin"] == v_new["origin"]
    if not origin_same:
        errors.append("checkpoint_origin_mismatch")

    old_size = int(v_old["tree_size"])
    new_size = int(v_new["tree_size"])
    size_ok = old_size >= 0 and new_size >= old_size
    if not size_ok:
        errors.append(f"tree_size_regression:{old_size}_to_{new_size}")

    cons_ok = False
    if v_old["valid"] and v_new["valid"] and origin_same and size_ok:
        cons_ok = mlc.verify_consistency_proof(
            old_size,
            new_size,
            v_old["root_hash"],
            v_new["root_hash"],
            consistency_proof_hex,
        )
        if not cons_ok:
            errors.append("rfc6962_consistency_proof_invalid")

    valid = v_old["valid"] and v_new["valid"] and origin_same and size_ok and cons_ok and not errors
    return {
        "valid": valid,
        "schema": SCHEMA_VERSION,
        "origin": v_new["origin"] or v_old["origin"],
        "old_size": old_size,
        "new_size": new_size,
        "old_verified": v_old["valid"],
        "new_verified": v_new["valid"],
        "consistency_verified": cons_ok,
        "errors": errors,
    }


def _run_self_check() -> int:
    import sqlite3
    import statistics
    import tempfile
    import time

    import evidence_transparency_log as tlog_mod

    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "tlog.sqlite"
        tlog = tlog_mod.TransparencyLog(db)
        kp = ed25519_signer.generate_keypair()
        kp_other = ed25519_signer.generate_keypair()

        # 1. Append 5 entries -> sign checkpoint 1
        for i in range(5):
            tlog.append({"idx": i, "decision": "allow"}, verdict="allow")
        cp1 = sign_log_checkpoint(db, kp["private_key_pem"])
        v1 = verify_log_checkpoint(cp1, kp["public_key_pem"], expected_origin=DEFAULT_ORIGIN)
        v1_note = verify_log_checkpoint(cp1["note"], kp["public_key_pem"], expected_origin=DEFAULT_ORIGIN)

        # 2. Append 7 more entries (total 12) -> sign checkpoint 2 -> verify RFC 6962 evolution!
        for i in range(5, 12):
            tlog.append({"idx": i, "decision": "block"}, verdict="block")
        cp2 = sign_log_checkpoint(db, kp["private_key_pem"])
        cproof = mlc.log_consistency_proof(db, 5, 12)
        evol_ok = verify_checkpoint_evolution(cp1, cp2, cproof["proof_hex"], kp["public_key_pem"])

        # 3. Tamper tests: 1-byte tamper in note, wrong origin, wrong public key
        tampered_note = cp1["note"].replace("\n5\n", "\n6\n", 1)
        v_tamper = verify_log_checkpoint(tampered_note, kp["public_key_pem"])
        v_wrong_origin = verify_log_checkpoint(cp1, kp["public_key_pem"], expected_origin="evil.invalid/log")
        v_wrong_key = verify_log_checkpoint(cp1, kp_other["public_key_pem"])

        # 4. Split-view attack: rewrite entry #2 in DB, sign forked checkpoint -> evolution MUST fail!
        conn = sqlite3.connect(str(db))
        try:
            conn.execute("UPDATE tlog_entries SET payload_json = '{\"idx\":999}' WHERE seq = 2")
            conn.commit()
        finally:
            conn.close()
        cp2_forked = sign_log_checkpoint(db, kp["private_key_pem"])
        bad_cproof = mlc.log_consistency_proof(db, 5, 12)
        evol_fork_rejected = not verify_checkpoint_evolution(
            cp1, cp2_forked, bad_cproof["proof_hex"], kp["public_key_pem"]
        )["valid"]

        # 5. Micro-benchmark verify_log_checkpoint + verify_checkpoint_evolution (200 reps)
        ver_us, evol_us = [], []
        for _ in range(200):
            t0 = time.perf_counter()
            assert verify_log_checkpoint(cp2, kp["public_key_pem"])["valid"]
            ver_us.append((time.perf_counter() - t0) * 1e6)
            t1 = time.perf_counter()
            assert verify_checkpoint_evolution(cp1, cp2, cproof["proof_hex"], kp["public_key_pem"])["valid"]
            evol_us.append((time.perf_counter() - t1) * 1e6)

    ok = (
        v1["valid"]
        and v1_note["valid"]
        and evol_ok["valid"]
        and not v_tamper["valid"]
        and not v_wrong_origin["valid"]
        and not v_wrong_key["valid"]
        and evol_fork_rejected
    )
    print(
        f"SCHEMA={SCHEMA_VERSION} verify_med={statistics.median(ver_us):.1f}us "
        f"evolution_med={statistics.median(evol_us):.1f}us split_view_rejected={evol_fork_rejected} PASS={ok}"
    )
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="C2SP Ed25519 Signed Tree Head checkpoints.")
    parser.add_argument("--db", default=None, help="Path to TransparencyLog SQLite database")
    parser.add_argument("--sign-key", default=None, help="Ed25519 private key PEM file to sign checkpoint")
    parser.add_argument("--origin", default=DEFAULT_ORIGIN, help="C2SP checkpoint origin string")
    parser.add_argument("--key-name", default=DEFAULT_KEY_NAME, help="C2SP signed-note key name")
    parser.add_argument("--verify", default=None, help="Verify checkpoint JSON or signed-note file")
    parser.add_argument("--verify-pub", default=None, help="Ed25519 public key PEM file for verification")
    parser.add_argument("--out", default=None, help="Optional output file for signed checkpoint JSON")
    parser.add_argument("--self-check", action="store_true", help="Run standalone self-checks")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()
    if args.verify:
        if not args.verify_pub:
            parser.error("--verify requires --verify-pub")
        res = verify_log_checkpoint(args.verify, args.verify_pub, expected_origin=args.origin)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    if args.sign_key:
        cp = sign_log_checkpoint(args.db, args.sign_key, origin=args.origin, key_name=args.key_name)
        text = json.dumps(cp, indent=2, ensure_ascii=False)
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
        print(text)
        return 0
    return _run_self_check()


if __name__ == "__main__":
    raise SystemExit(main())
