"""in_toto_statement.py -- SLSA in-toto v1 Statements and DSSE v1 PAE Ed25519 envelopes.

Builds PII-free in-toto v1 Statements (`https://in-toto.io/Statement/v1`) with
`https://tool-graph.dev/verdict/v1` predicates from scan envelopes, encodes
exact DSSE v1 Pre-Authentication Encoding (`DSSEv1 <len> <type> <len> <body>`),
and signs/verifies DSSE envelopes with Ed25519 via `ed25519_signer.py`.
"""
import base64
import binascii
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import ed25519_signer
import evidence_bundle

__all__ = [
    "DSSE_PAYLOAD_TYPE",
    "PREDICATE_TYPE",
    "STATEMENT_TYPE",
    "build_intoto_statement",
    "dsse_pae",
    "main",
    "sign_dsse_envelope",
    "verify_dsse_envelope",
]

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://tool-graph.dev/verdict/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"

_HASH_CHUNK = 1024 * 1024


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_HASH_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _safe_basename(raw: str | Path | None) -> str:
    if raw is None:
        return "unknown"
    text = str(raw).strip()
    if not text:
        return "unknown"
    norm = text.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1].strip()
    return name or "unknown"


def _extract_mitre_techniques(findings: list[dict[str, Any]]) -> list[str]:
    out: set[str] = set()
    for item in findings:
        ev = item.get("evidence")
        if not isinstance(ev, dict):
            continue
        for key in ("mitre", "mitre_techniques"):
            vals = ev.get(key)
            if isinstance(vals, list):
                for tok in vals:
                    if isinstance(tok, str) and tok.strip():
                        out.add(tok.strip().upper())
            elif isinstance(vals, str) and vals.strip():
                out.add(vals.strip().upper())
    return sorted(out)


def _extract_steps(execution: dict[str, Any]) -> list[str]:
    steps = execution.get("steps")
    if not isinstance(steps, list):
        return []
    out: list[str] = []
    for item in steps:
        if isinstance(item, str) and item:
            out.append(item)
        elif isinstance(item, dict) and item.get("tool"):
            out.append(str(item["tool"]))
    return out


def build_intoto_statement(
    envelope: dict[str, Any],
    *,
    artifact_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build a PII-free SLSA in-toto v1 Statement from a tool-graph scan envelope."""
    route = envelope.get("route") if isinstance(envelope.get("route"), dict) else {}
    verdict_obj = envelope.get("verdict") if isinstance(envelope.get("verdict"), dict) else {}
    execution = envelope.get("execution") if isinstance(envelope.get("execution"), dict) else {}
    raw_findings = envelope.get("findings")
    findings: list[dict[str, Any]] = [
        f for f in (raw_findings if isinstance(raw_findings, list) else []) if isinstance(f, dict)
    ]

    subject_name = "unknown"
    sha256_hex = ""
    if artifact_path is not None:
        src = Path(artifact_path)
        subject_name = _safe_basename(src.name)
        if src.is_file():
            sha256_hex = _sha256_file(src)
    else:
        subject_name = _safe_basename(
            envelope.get("path")
            or route.get("sample")
            or (envelope.get("artifact") or {}).get("basename")
            if isinstance(envelope.get("artifact"), dict)
            else envelope.get("path") or route.get("sample")
        )

    if not sha256_hex:
        art = envelope.get("artifact") if isinstance(envelope.get("artifact"), dict) else {}
        cand = str(art.get("sha256") or envelope.get("sha256") or "").strip().lower()
        if len(cand) == 64 and all(c in "0123456789abcdef" for c in cand):
            sha256_hex = cand
        else:
            sha256_hex = hashlib.sha256(evidence_bundle.canonical_json_bytes(envelope)).hexdigest()

    rules = sorted({str(f.get("rule")) for f in findings if f.get("rule")})
    high_rules = sorted({str(f.get("rule")) for f in findings if f.get("rule") and f.get("severity") == "high"})
    mitre = _extract_mitre_techniques(findings)
    sev_counts = verdict_obj.get("severity_counts")
    if not isinstance(sev_counts, dict):
        sev_counts = {
            sev: sum(1 for f in findings if f.get("severity") == sev)
            for sev in ("high", "medium", "low", "info")
        }

    predicate: dict[str, Any] = {
        "generator": {
            "name": "tool-graph",
            "predicate_schema": "rewb.intoto.verdict.v1",
        },
        "verdict": {
            "decision": str(verdict_obj.get("decision") or "unknown"),
            "reasons": list(verdict_obj.get("reasons") or []),
            "severity_counts": dict(sev_counts),
            "budget_ok": bool(verdict_obj.get("budget_ok", True)),
        },
        "route": {
            "domain": str(route.get("domain") or "unknown"),
            "targets": list(route.get("targets") or []),
        },
        "execution": {
            "plan_status": str(execution.get("plan_status") or "unknown"),
            "steps": _extract_steps(execution),
            "dag_depth": int(execution.get("dag_depth") or 0),
            "predicted_p90_s": execution.get("predicted_p90_s"),
        },
        "findings_summary": {
            "count": len(findings),
            "rules": rules,
            "high_rules": high_rules,
            "mitre_techniques": mitre,
        },
    }

    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": subject_name,
                "digest": {"sha256": sha256_hex},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Encode DSSE v1 Pre-Authentication Encoding: DSSEv1 <len(type)> <type> <len(body)> <body>."""
    if not isinstance(payload_type, str):
        raise TypeError("payload_type must be a str")
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    pt_bytes = payload_type.encode("utf-8")
    body = bytes(payload)
    header = f"DSSEv1 {len(pt_bytes)} ".encode("ascii")
    sep = f" {len(body)} ".encode("ascii")
    return header + pt_bytes + sep + body


def sign_dsse_envelope(
    statement: dict[str, Any] | bytes,
    private_key_pem: str | bytes | Path,
    *,
    payload_type: str = DSSE_PAYLOAD_TYPE,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Sign an in-toto v1 Statement (or raw payload bytes) into a DSSE v1 Ed25519 envelope."""
    payload_bytes = (
        bytes(statement)
        if isinstance(statement, (bytes, bytearray))
        else evidence_bundle.canonical_json_bytes(statement)
    )
    pae = dsse_pae(payload_type, payload_bytes)

    ed25519, serialization = ed25519_signer._load_crypto()
    priv = serialization.load_pem_private_key(
        ed25519_signer._read_pem_bytes(private_key_pem),
        password=None,
    )
    if not isinstance(priv, ed25519.Ed25519PrivateKey):
        raise ValueError(f"expected Ed25519 private key, got {type(priv).__name__}")

    sig_bytes = priv.sign(pae)
    resolved_kid = key_id or ed25519_signer._spki_fingerprint(priv.public_key(), serialization)

    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {
                "keyid": resolved_kid,
                "sig": base64.b64encode(sig_bytes).decode("ascii"),
            }
        ],
    }


def verify_dsse_envelope(
    dsse_envelope: dict[str, Any],
    public_key_pem: str | bytes | Path,
    *,
    expected_payload_type: str | None = None,
) -> dict[str, Any]:
    """Verify a DSSE v1 Ed25519 envelope, catching payload/payloadType tamper or wrong key."""
    errors: list[str] = []
    if not isinstance(dsse_envelope, dict):
        return {
            "valid": False,
            "payload_type": "",
            "keyid": "",
            "payload_sha256": "",
            "statement": None,
            "errors": ["dsse_envelope must be a dict"],
        }

    payload_type = dsse_envelope.get("payloadType")
    payload_b64 = dsse_envelope.get("payload")
    signatures = dsse_envelope.get("signatures")

    if not isinstance(payload_type, str) or not payload_type:
        errors.append("missing or invalid payloadType")
    if expected_payload_type is not None and payload_type != expected_payload_type:
        errors.append(f"payloadType mismatch: expected {expected_payload_type!r}, got {payload_type!r}")
    if not isinstance(payload_b64, str) or not payload_b64:
        errors.append("missing or invalid base64 payload")
    if not isinstance(signatures, list) or not signatures:
        errors.append("missing or empty signatures list")

    if errors:
        return {
            "valid": False,
            "payload_type": str(payload_type or ""),
            "keyid": "",
            "payload_sha256": "",
            "statement": None,
            "errors": errors,
        }

    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        return {
            "valid": False,
            "payload_type": payload_type,
            "keyid": "",
            "payload_sha256": "",
            "statement": None,
            "errors": [f"invalid base64 payload: {exc}"],
        }

    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    pae = dsse_pae(payload_type, payload_bytes)

    ed25519, serialization = ed25519_signer._load_crypto()
    try:
        pub = serialization.load_pem_public_key(ed25519_signer._read_pem_bytes(public_key_pem))
    except Exception as exc:  # noqa: BLE001
        return {
            "valid": False,
            "payload_type": payload_type,
            "keyid": "",
            "payload_sha256": payload_sha256,
            "statement": None,
            "errors": [f"failed to load public key: {exc}"],
        }
    if not isinstance(pub, ed25519.Ed25519PublicKey):
        return {
            "valid": False,
            "payload_type": payload_type,
            "keyid": "",
            "payload_sha256": payload_sha256,
            "statement": None,
            "errors": [f"expected Ed25519 public key, got {type(pub).__name__}"],
        }

    verified_kid = ""
    sig_ok = False
    for entry in signatures:
        if not isinstance(entry, dict):
            continue
        sig_b64 = entry.get("sig")
        if not isinstance(sig_b64, str) or not sig_b64:
            continue
        try:
            sig_raw = base64.b64decode(sig_b64, validate=True)
            pub.verify(sig_raw, pae)
            sig_ok = True
            verified_kid = str(entry.get("keyid") or "")
            break
        except Exception:  # noqa: BLE001 -- try next signature entry if present
            continue

    if not sig_ok:
        errors.append("Ed25519 DSSE signature verification failed")

    decoded_stmt: dict[str, Any] | None = None
    if payload_type == DSSE_PAYLOAD_TYPE:
        try:
            parsed = json.loads(payload_bytes.decode("utf-8"))
            if isinstance(parsed, dict):
                decoded_stmt = parsed
                if parsed.get("_type") != STATEMENT_TYPE:
                    errors.append(f"unexpected statement _type: {parsed.get('_type')!r}")
            else:
                errors.append("decoded in-toto statement is not a JSON object")
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"invalid JSON in-toto payload: {exc}")

    return {
        "valid": sig_ok and not errors,
        "payload_type": payload_type,
        "keyid": verified_kid,
        "payload_sha256": payload_sha256,
        "statement": decoded_stmt,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if not args or args[0] in ("-h", "--help"):
        sys.stderr.write(
            "usage: python in_toto_statement.py <envelope.json> [--artifact FILE] "
            "[--sign-key PRIV.pem] [--out FILE]\n"
        )
        return 2

    env_path = Path(args[0])
    artifact_path: str | None = None
    sign_key: str | None = None
    out_path: str | None = None
    i = 1
    while i < len(args):
        flag = args[i]
        if flag == "--artifact" and i + 1 < len(args):
            artifact_path = args[i + 1]
            i += 2
        elif flag == "--sign-key" and i + 1 < len(args):
            sign_key = args[i + 1]
            i += 2
        elif flag == "--out" and i + 1 < len(args):
            out_path = args[i + 1]
            i += 2
        else:
            sys.stderr.write(f"unknown argument: {flag}\n")
            return 2

    envelope = json.loads(env_path.read_text(encoding="utf-8"))
    stmt = build_intoto_statement(envelope, artifact_path=artifact_path)
    output_obj: dict[str, Any] = sign_dsse_envelope(stmt, sign_key) if sign_key else stmt
    rendered = json.dumps(output_obj, indent=2, ensure_ascii=False) + "\n"
    if out_path:
        Path(out_path).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
