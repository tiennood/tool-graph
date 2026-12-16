"""oci_cosign_bundle.py -- Sigstore Bundle v0.3 / OCI Cosign Exporter & Offline Verifier.

Wraps SLSA in-toto v1 + DSSE v1 Ed25519 envelopes (`in_toto_statement.py`) into
OASIS/Sigstore Bundle v0.3 (`application/vnd.dev.sigstore.bundle.v0.3+json`)
with optional hash-chained transparency log inclusion proofs
(`evidence_transparency_log.py`) and fail-closed offline verification.

Pure Python stdlib + local repo `in_toto_statement` / `evidence_transparency_log`.
Zero local PII (basename-only subject names), zero hand-tuned weights.

    python oci_cosign_bundle.py <envelope.json> --sign-key PRIV.pem [--out bundle.json]
    python oci_cosign_bundle.py --verify bundle.json --verify-pub PUB.pem [--target FILE]
"""
from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import evidence_transparency_log
import in_toto_statement

__all__ = [
    "SIGSTORE_BUNDLE_MEDIA_TYPE",
    "TLOG_KIND",
    "TLOG_VERSION",
    "build_oci_bundle",
    "main",
    "verify_oci_bundle",
]

SIGSTORE_BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
TLOG_KIND = "rewb.tlog"
TLOG_VERSION = "1"
_TLOG_LOG_ID_B64 = base64.b64encode(hashlib.sha256(b"rewb.tlog.v1").digest()).decode("ascii")
_HASH_CHUNK = 1024 * 1024
_HEX64 = frozenset("0123456789abcdefABCDEF")


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX64 for ch in value)


def _safe_basename(raw: str | Path | None) -> str:
    if raw is None:
        return "unknown"
    text = str(raw).strip()
    if not text:
        return "unknown"
    norm = text.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1].strip()
    return name or "unknown"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _parse_unix_ts(iso_ts: Any) -> int:
    if isinstance(iso_ts, int) and not isinstance(iso_ts, bool):
        return max(0, iso_ts)
    if isinstance(iso_ts, str) and iso_ts.strip():
        text = iso_ts.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return max(0, int(datetime.fromisoformat(text).timestamp()))
        except ValueError:
            return 0
    return 0


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _encode_tlog_entry(proof: Mapping[str, Any]) -> dict[str, Any]:
    """Convert an `evidence_transparency_log.inclusion_proof` dict into a Sigstore v0.3 tlogEntry."""
    if not proof.get("found", True):
        raise ValueError("tlog_proof indicates entry was not found")

    entry = proof.get("entry") if isinstance(proof.get("entry"), Mapping) else {}
    seq_raw = proof.get("seq", entry.get("seq"))
    if isinstance(seq_raw, bool) or not isinstance(seq_raw, int) or seq_raw < 1:
        raise ValueError(f"invalid tlog_proof seq: {seq_raw!r}")

    prev_hash = str(proof.get("prev_hash") or entry.get("prev_hash") or "").strip().lower()
    entry_hash = str(proof.get("entry_hash") or entry.get("entry_hash") or "").strip().lower()
    payload_sha256 = str(proof.get("payload_sha256") or entry.get("payload_sha256") or "").strip().lower()
    chain_head_hash = str(proof.get("chain_head_hash") or entry_hash).strip().lower()
    chain_head_seq_raw = proof.get("chain_head_seq", seq_raw)
    if isinstance(chain_head_seq_raw, bool) or not isinstance(chain_head_seq_raw, int) or chain_head_seq_raw < seq_raw:
        raise ValueError(f"invalid tlog_proof chain_head_seq: {chain_head_seq_raw!r}")

    for label, digest in (
        ("prev_hash", prev_hash),
        ("entry_hash", entry_hash),
        ("payload_sha256", payload_sha256),
        ("chain_head_hash", chain_head_hash),
    ):
        if not _is_hex64(digest):
            raise ValueError(f"invalid tlog_proof {label}: expected 64-char hex")

    expected_entry = evidence_transparency_log.compute_entry_hash(seq_raw, prev_hash, payload_sha256)
    if expected_entry != entry_hash:
        raise ValueError("tlog_proof entry_hash does not match recomputed chain hash")

    integrated_time = _parse_unix_ts(entry.get("recorded_at") or proof.get("recorded_at"))
    canon_body = {
        "schema_version": evidence_transparency_log.SCHEMA_VERSION,
        "seq": seq_raw,
        "prev_hash": prev_hash,
        "payload_sha256": payload_sha256,
        "entry_hash": entry_hash,
        "chain_head_seq": chain_head_seq_raw,
        "chain_head_hash": chain_head_hash,
    }
    return {
        "logIndex": str(seq_raw),
        "logId": {"keyId": _TLOG_LOG_ID_B64},
        "kindVersion": {"kind": TLOG_KIND, "version": TLOG_VERSION},
        "integratedTime": str(integrated_time),
        "canonicalizedBody": base64.b64encode(_canonical_json_bytes(canon_body)).decode("ascii"),
        "inclusionProof": {
            "logIndex": str(seq_raw),
            "rootHash": base64.b64encode(bytes.fromhex(chain_head_hash)).decode("ascii"),
            "treeSize": str(chain_head_seq_raw),
            "hashes": [base64.b64encode(bytes.fromhex(prev_hash)).decode("ascii")],
            "checkpoint": {
                "envelope": f"{evidence_transparency_log.SCHEMA_VERSION}\n{chain_head_seq_raw}\n{chain_head_hash}\n",
            },
        },
    }


def _verify_tlog_entry(entry: Any, idx: int) -> list[str]:
    errs: list[str] = []
    if not isinstance(entry, Mapping):
        return [f"tlogEntries[{idx}] must be a dict"]

    kind_ver = entry.get("kindVersion")
    if not isinstance(kind_ver, Mapping) or kind_ver.get("kind") != TLOG_KIND:
        errs.append(f"tlogEntries[{idx}] unsupported kindVersion")

    body_b64 = entry.get("canonicalizedBody")
    if not isinstance(body_b64, str) or not body_b64:
        return [*errs, f"tlogEntries[{idx}] missing canonicalizedBody"]

    try:
        body = json.loads(base64.b64decode(body_b64, validate=True).decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return [*errs, f"tlogEntries[{idx}] invalid canonicalizedBody: {exc}"]

    if not isinstance(body, Mapping):
        return [*errs, f"tlogEntries[{idx}] canonicalizedBody must decode to object"]

    seq = body.get("seq")
    prev_hash = body.get("prev_hash")
    payload_sha256 = body.get("payload_sha256")
    entry_hash = body.get("entry_hash")
    head_seq = body.get("chain_head_seq")
    head_hash = body.get("chain_head_hash")

    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        errs.append(f"tlogEntries[{idx}] invalid seq")
        return errs
    if str(entry.get("logIndex")) != str(seq):
        errs.append(f"tlogEntries[{idx}] logIndex mismatch")
    if isinstance(head_seq, bool) or not isinstance(head_seq, int) or head_seq < seq:
        errs.append(f"tlogEntries[{idx}] invalid chain_head_seq")
    for label, digest in (
        ("prev_hash", prev_hash),
        ("payload_sha256", payload_sha256),
        ("entry_hash", entry_hash),
        ("chain_head_hash", head_hash),
    ):
        if not _is_hex64(digest):
            errs.append(f"tlogEntries[{idx}] invalid {label}")
            return errs

    recomputed = evidence_transparency_log.compute_entry_hash(seq, prev_hash.lower(), payload_sha256.lower())
    if recomputed != entry_hash.lower():
        errs.append(f"tlogEntries[{idx}] entry_hash mismatch")
    if seq == head_seq and entry_hash.lower() != head_hash.lower():
        errs.append(f"tlogEntries[{idx}] head entry_hash mismatch")

    inc = entry.get("inclusionProof")
    if not isinstance(inc, Mapping):
        errs.append(f"tlogEntries[{idx}] missing inclusionProof")
        return errs
    if str(inc.get("logIndex")) != str(seq):
        errs.append(f"tlogEntries[{idx}] inclusionProof.logIndex mismatch")
    if str(inc.get("treeSize")) != str(head_seq):
        errs.append(f"tlogEntries[{idx}] inclusionProof.treeSize mismatch")

    expected_root_b64 = base64.b64encode(bytes.fromhex(head_hash.lower())).decode("ascii")
    if inc.get("rootHash") != expected_root_b64:
        errs.append(f"tlogEntries[{idx}] inclusionProof.rootHash mismatch")

    hashes = inc.get("hashes")
    expected_prev_b64 = base64.b64encode(bytes.fromhex(prev_hash.lower())).decode("ascii")
    if not isinstance(hashes, list) or not hashes or hashes[0] != expected_prev_b64:
        errs.append(f"tlogEntries[{idx}] inclusionProof.hashes prev_hash mismatch")

    return errs


def build_oci_bundle(
    envelope: dict[str, Any],
    private_key_pem: str | bytes | Path,
    *,
    artifact_path: str | Path | None = None,
    tlog_proof: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Build a PII-free Sigstore Bundle v0.3 wrapping a signed DSSE in-toto v1 statement."""
    if not isinstance(envelope, dict):
        raise TypeError(f"expected dict envelope, got {type(envelope).__name__}")

    statement = in_toto_statement.build_intoto_statement(envelope, artifact_path=artifact_path)

    # Ensure basename-only subject name when caller supplied artifact.path without top-level path
    subjects = statement.get("subject")
    if isinstance(subjects, list) and subjects and subjects[0].get("name") == "unknown":
        art = envelope.get("artifact")
        raw_hint = art.get("path") if isinstance(art, Mapping) else None
        if raw_hint:
            subjects[0]["name"] = _safe_basename(raw_hint)

    dsse_env = in_toto_statement.sign_dsse_envelope(
        statement,
        private_key_pem,
        payload_type=in_toto_statement.DSSE_PAYLOAD_TYPE,
        key_id=key_id,
    )
    resolved_kid = str(dsse_env["signatures"][0]["keyid"])

    tlog_entries: list[dict[str, Any]] = []
    if tlog_proof is not None:
        if isinstance(tlog_proof, Mapping):
            tlog_entries.append(_encode_tlog_entry(tlog_proof))
        elif isinstance(tlog_proof, Sequence) and not isinstance(tlog_proof, (str, bytes, bytearray)):
            for item in tlog_proof:
                if not isinstance(item, Mapping):
                    raise TypeError("tlog_proof sequence items must be mappings")
                tlog_entries.append(_encode_tlog_entry(item))
        else:
            raise TypeError(f"unsupported tlog_proof type: {type(tlog_proof).__name__}")

    return {
        "mediaType": SIGSTORE_BUNDLE_MEDIA_TYPE,
        "verificationMaterial": {
            "publicKey": {"hint": resolved_kid},
            "tlogEntries": tlog_entries,
        },
        "dsseEnvelope": dsse_env,
    }


def verify_oci_bundle(
    bundle: dict[str, Any],
    public_key_pem: str | bytes | Path,
    *,
    target_path: str | Path | None = None,
) -> dict[str, Any]:
    """Offline fail-closed verification of a Sigstore Bundle v0.3."""
    errors: list[str] = []
    if not isinstance(bundle, Mapping):
        return {
            "valid": False,
            "media_type": "",
            "keyid": "",
            "payload_sha256": "",
            "subject": [],
            "statement": None,
            "tlog_verified": None,
            "tlog_entries_checked": 0,
            "target_sha256_match": None,
            "errors": ["bundle must be a dict"],
        }

    media_type = str(bundle.get("mediaType") or "")
    if media_type != SIGSTORE_BUNDLE_MEDIA_TYPE:
        errors.append(f"mediaType mismatch: expected {SIGSTORE_BUNDLE_MEDIA_TYPE!r}, got {media_type!r}")

    vm = bundle.get("verificationMaterial")
    if not isinstance(vm, Mapping):
        errors.append("missing or invalid verificationMaterial")
        vm = {}

    dsse_env = bundle.get("dsseEnvelope")
    if not isinstance(dsse_env, dict):
        errors.append("missing or invalid dsseEnvelope")
        dsse_res: dict[str, Any] = {
            "valid": False,
            "keyid": "",
            "payload_sha256": "",
            "statement": None,
            "errors": [],
        }
    else:
        dsse_res = in_toto_statement.verify_dsse_envelope(
            dsse_env,
            public_key_pem,
            expected_payload_type=in_toto_statement.DSSE_PAYLOAD_TYPE,
        )
        if not dsse_res.get("valid"):
            errors.extend(dsse_res.get("errors") or ["dsseEnvelope signature verification failed"])

    # Check verificationMaterial.publicKey.hint consistency against verified DSSE keyid
    pub_mat = vm.get("publicKey")
    if isinstance(pub_mat, Mapping):
        hint = pub_mat.get("hint")
        if isinstance(hint, str) and hint and dsse_res.get("keyid") and hint != dsse_res["keyid"]:
            errors.append(f"publicKey.hint mismatch: {hint!r} != {dsse_res['keyid']!r}")

    # Optional target_path SHA-256 verification against in-toto subject digests
    statement = dsse_res.get("statement")
    subjects = statement.get("subject") if isinstance(statement, Mapping) and isinstance(statement.get("subject"), list) else []
    target_match: bool | None = None
    if target_path is not None:
        tpath = Path(target_path)
        if not tpath.is_file():
            target_match = False
            errors.append("target_path does not exist or is not a file")
        else:
            actual_sha = _sha256_file(tpath).lower()
            subj_hashes = {
                str(s.get("digest", {}).get("sha256") or "").strip().lower()
                for s in subjects
                if isinstance(s, Mapping) and isinstance(s.get("digest"), Mapping)
            }
            if actual_sha in subj_hashes:
                target_match = True
            else:
                target_match = False
                errors.append("target_path SHA-256 does not match any statement subject digest")

    # Optional tlogEntries consistency verification
    raw_tlog = vm.get("tlogEntries")
    tlog_verified: bool | None = None
    tlog_checked = 0
    if raw_tlog is not None:
        if not isinstance(raw_tlog, list):
            tlog_verified = False
            errors.append("verificationMaterial.tlogEntries must be a list")
        elif len(raw_tlog) > 0:
            tlog_errs: list[str] = []
            for idx, entry in enumerate(raw_tlog):
                tlog_checked += 1
                tlog_errs.extend(_verify_tlog_entry(entry, idx))
            if tlog_errs:
                tlog_verified = False
                errors.extend(tlog_errs)
            else:
                tlog_verified = True

    return {
        "valid": len(errors) == 0,
        "media_type": media_type,
        "keyid": str(dsse_res.get("keyid") or ""),
        "payload_sha256": str(dsse_res.get("payload_sha256") or ""),
        "subject": list(subjects),
        "statement": statement if isinstance(statement, dict) else None,
        "tlog_verified": tlog_verified,
        "tlog_entries_checked": tlog_checked,
        "target_sha256_match": target_match,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build or verify a Sigstore Bundle v0.3 (OCI/Cosign DSSE Ed25519).",
    )
    parser.add_argument("envelope", nargs="?", default=None, help="Path to JSON scan envelope (sign mode).")
    parser.add_argument("--sign-key", default=None, help="Path to Ed25519 private key PEM (sign mode).")
    parser.add_argument("--artifact", default=None, help="Optional artifact file path for SHA-256 subject digest.")
    parser.add_argument("--key-id", default=None, help="Optional key identifier override.")
    parser.add_argument("--tlog-proof", default=None, help="Optional JSON file with transparency log inclusion proof.")
    parser.add_argument("--verify", default=None, help="Path to Sigstore Bundle v0.3 JSON to verify.")
    parser.add_argument("--verify-pub", default=None, help="Path to Ed25519 public key PEM (verify mode).")
    parser.add_argument("--target", default=None, help="Optional target artifact file to verify SHA-256 against.")
    parser.add_argument("--out", default=None, help="Write JSON output to file.")
    args = parser.parse_args(argv)

    def _emit(payload: dict[str, Any]) -> None:
        text = json.dumps(payload, indent=2, ensure_ascii=False)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(text + "\n", encoding="utf-8")
        else:
            print(text)

    if args.verify:
        if not args.verify_pub:
            print("error: --verify requires --verify-pub", file=sys.stderr)
            return 2
        bundle = json.loads(Path(args.verify).read_text(encoding="utf-8"))
        res = verify_oci_bundle(bundle, Path(args.verify_pub), target_path=args.target)
        _emit(res)
        return 0 if res["valid"] else 1

    if not args.envelope or not args.sign_key:
        print("error: provide <envelope.json> --sign-key PRIV.pem, or --verify BUNDLE.json --verify-pub PUB.pem", file=sys.stderr)
        return 2

    envelope = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    tlog_proof = json.loads(Path(args.tlog_proof).read_text(encoding="utf-8")) if args.tlog_proof else None
    bundle = build_oci_bundle(
        envelope,
        Path(args.sign_key),
        artifact_path=args.artifact,
        tlog_proof=tlog_proof,
        key_id=args.key_id,
    )
    _emit(bundle)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
