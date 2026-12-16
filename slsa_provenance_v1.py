"""slsa_provenance_v1.py -- Official SLSA Provenance v1.0 Generator & DSSE Ed25519 Verifier.

Generates PII-free in-toto v1 Statements with official SLSA Provenance v1.0
predicates (`https://slsa.dev/provenance/v1`, `buildType = https://tool-graph.dev/analysis/v2`),
signs them as DSSE v1 Ed25519 envelopes via `in_toto_statement.py`, and provides
fail-closed offline verification.

Pure Python stdlib + local repo `in_toto_statement` / `ed25519_signer` (self-check only).
Zero local host paths / PII, zero hand-tuned weights.

    python slsa_provenance_v1.py <envelope.json> [--sign-key PRIV.pem] [--out FILE]
    python slsa_provenance_v1.py --verify dsse.json --verify-pub PUB.pem [--expected-sha256 HEX]
    python slsa_provenance_v1.py --self-check
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import in_toto_statement

__all__ = [
    "DEFAULT_BUILDER_ID",
    "SLSA_BUILD_TYPE",
    "SLSA_NAMESPACE",
    "SLSA_PREDICATE_TYPE",
    "STATEMENT_TYPE",
    "build_slsa_provenance",
    "main",
    "sign_slsa_provenance",
    "verify_slsa_provenance",
]

STATEMENT_TYPE = in_toto_statement.STATEMENT_TYPE
SLSA_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
SLSA_BUILD_TYPE = "https://tool-graph.dev/analysis/v2"
DEFAULT_BUILDER_ID = "https://github.com/tiennood/tool-graph"
SLSA_NAMESPACE = uuid.UUID("a94f2d18-7c3e-5b64-9a12-6e8d4f0c3b21")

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


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode("utf-8")


def _sha256_canonical(obj: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(obj)).hexdigest()


def _utc_iso(ts: str | None = None) -> str:
    if ts:
        text = str(ts).strip()
        if text:
            return text
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_steps(execution: Mapping[str, Any]) -> list[str]:
    raw_steps = execution.get("steps")
    if not isinstance(raw_steps, Sequence) or isinstance(raw_steps, (str, bytes)):
        return []
    out: list[str] = []
    for item in raw_steps:
        if isinstance(item, str) and item:
            out.append(item)
        elif isinstance(item, Mapping) and item.get("tool"):
            out.append(str(item["tool"]))
    return out


def _resolve_subject(
    envelope: Mapping[str, Any],
    artifact_path: str | Path | None,
) -> tuple[str, str]:
    route = envelope.get("route") if isinstance(envelope.get("route"), Mapping) else {}
    art = envelope.get("artifact") if isinstance(envelope.get("artifact"), Mapping) else {}

    subject_name = "unknown"
    sha256_hex = ""

    if artifact_path is not None:
        src = Path(artifact_path)
        subject_name = _safe_basename(src.name)
        if src.is_file():
            sha256_hex = _sha256_file(src)
    else:
        raw_hint = (
            envelope.get("path")
            or art.get("path")
            or art.get("basename")
            or route.get("sample")
        )
        subject_name = _safe_basename(raw_hint)

    if not sha256_hex:
        for cand in (art.get("sha256"), envelope.get("sha256"), envelope.get("artifact_sha256")):
            if isinstance(cand, str) and _is_hex64(cand.strip()):
                sha256_hex = cand.strip().lower()
                break
        if not sha256_hex:
            sha256_hex = _sha256_canonical(envelope)

    return subject_name, sha256_hex


def build_slsa_provenance(
    envelope: Mapping[str, Any],
    *,
    artifact_path: str | Path | None = None,
    builder_id: str = DEFAULT_BUILDER_ID,
    invocation_id: str | None = None,
    finished_on: str | None = None,
) -> dict[str, Any]:
    """Build a PII-free official SLSA Provenance v1.0 in-toto v1 Statement."""
    if not isinstance(envelope, Mapping):
        raise TypeError(f"expected mapping envelope, got {type(envelope).__name__}")
    if not isinstance(builder_id, str) or not builder_id.strip():
        raise ValueError("builder_id must be a non-empty string")

    route = envelope.get("route") if isinstance(envelope.get("route"), Mapping) else {}
    verdict = envelope.get("verdict") if isinstance(envelope.get("verdict"), Mapping) else {}
    execution = envelope.get("execution") if isinstance(envelope.get("execution"), Mapping) else {}
    raw_findings = envelope.get("findings")
    findings: list[Mapping[str, Any]] = [
        f
        for f in (
            raw_findings
            if isinstance(raw_findings, Sequence) and not isinstance(raw_findings, (str, bytes))
            else ()
        )
        if isinstance(f, Mapping)
    ]

    subject_name, sha256_hex = _resolve_subject(envelope, artifact_path)
    domain = str(route.get("domain") or "unknown").strip()
    targets = [str(t) for t in (route.get("targets") or ())]
    steps = _extract_steps(execution)

    verdict_summary = {
        "decision": str(verdict.get("decision") or "unknown").strip().lower(),
        "reasons": [str(r) for r in (verdict.get("reasons") or ())],
        "finding_count": len(findings),
        "rules": sorted({str(f.get("rule")) for f in findings if f.get("rule")}),
    }
    toolchain_summary = {
        "domain": domain,
        "plan_status": str(execution.get("plan_status") or "unknown"),
        "dag_depth": int(execution.get("dag_depth") or 0),
        "steps": steps,
    }
    verdict_digest = _sha256_canonical(verdict_summary)
    toolchain_digest = _sha256_canonical(toolchain_summary)

    resolved_invocation_id = (
        str(invocation_id).strip()
        if invocation_id is not None and str(invocation_id).strip()
        else f"urn:uuid:{uuid.uuid5(SLSA_NAMESPACE, f'{sha256_hex}:{domain}:{verdict_digest}:{toolchain_digest}')}"
    )
    resolved_finished_on = _utc_iso(finished_on)

    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": subject_name,
                "digest": {"sha256": sha256_hex},
            }
        ],
        "predicateType": SLSA_PREDICATE_TYPE,
        "predicate": {
            "buildDefinition": {
                "buildType": SLSA_BUILD_TYPE,
                "externalParameters": {
                    "artifact": subject_name,
                    "domain": domain,
                    "targets": targets,
                },
                "internalParameters": {
                    "plan_status": toolchain_summary["plan_status"],
                    "dag_depth": toolchain_summary["dag_depth"],
                    "steps": steps,
                    "predicted_p90_s": execution.get("predicted_p90_s"),
                },
                "resolvedDependencies": [
                    {
                        "uri": f"pkg:tool-graph/{domain}/{subject_name}",
                        "digest": {"sha256": sha256_hex},
                        "name": subject_name,
                    }
                ],
            },
            "runDetails": {
                "builder": {
                    "id": builder_id.strip(),
                    "version": {"tool-graph": "v2"},
                },
                "metadata": {
                    "invocationId": resolved_invocation_id,
                    "finishedOn": resolved_finished_on,
                },
                "byproducts": [
                    {
                        "name": "verdict",
                        "digest": {"sha256": verdict_digest},
                        "mediaType": "application/vnd.tool-graph.verdict+json",
                    },
                    {
                        "name": "tool-chain",
                        "digest": {"sha256": toolchain_digest},
                        "mediaType": "application/vnd.tool-graph.toolchain+json",
                    },
                ],
            },
        },
    }


def sign_slsa_provenance(
    statement: dict[str, Any],
    private_key_pem: str | bytes | Path,
    *,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Sign a SLSA Provenance v1.0 in-toto Statement into a DSSE v1 Ed25519 envelope."""
    if not isinstance(statement, dict):
        raise TypeError(f"expected dict statement, got {type(statement).__name__}")
    if statement.get("_type") != STATEMENT_TYPE:
        raise ValueError(f"statement _type must be {STATEMENT_TYPE!r}")
    if statement.get("predicateType") != SLSA_PREDICATE_TYPE:
        raise ValueError(f"statement predicateType must be {SLSA_PREDICATE_TYPE!r}")
    return in_toto_statement.sign_dsse_envelope(
        statement,
        private_key_pem,
        payload_type=in_toto_statement.DSSE_PAYLOAD_TYPE,
        key_id=key_id,
    )


def verify_slsa_provenance(
    dsse_envelope: dict[str, Any],
    public_key_pem: str | bytes | Path,
    *,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Fail-closed offline verification of a DSSE-signed SLSA Provenance v1.0 envelope."""
    dsse_res = in_toto_statement.verify_dsse_envelope(
        dsse_envelope,
        public_key_pem,
        expected_payload_type=in_toto_statement.DSSE_PAYLOAD_TYPE,
    )
    errors: list[str] = list(dsse_res.get("errors") or [])
    stmt = dsse_res.get("statement")

    predicate_type = ""
    build_type = ""
    builder_id = ""
    subjects: list[dict[str, Any]] = []
    sha256_match: bool | None = None

    if not isinstance(stmt, dict):
        errors.append("DSSE payload did not decode to a JSON object statement")
    else:
        if stmt.get("_type") != STATEMENT_TYPE:
            errors.append(f"unexpected statement _type: {stmt.get('_type')!r}")
        predicate_type = str(stmt.get("predicateType") or "")
        if predicate_type != SLSA_PREDICATE_TYPE:
            errors.append(f"predicateType mismatch: expected {SLSA_PREDICATE_TYPE!r}, got {predicate_type!r}")

        raw_subj = stmt.get("subject")
        if not isinstance(raw_subj, list) or not raw_subj:
            errors.append("missing or empty subject list")
        else:
            for idx, item in enumerate(raw_subj):
                if not isinstance(item, dict):
                    errors.append(f"subject[{idx}] must be a dict")
                    continue
                digest = item.get("digest")
                if not isinstance(digest, dict) or not _is_hex64(digest.get("sha256")):
                    errors.append(f"subject[{idx}] missing valid 64-char sha256 digest")
                    continue
                subjects.append(item)

        pred = stmt.get("predicate")
        if not isinstance(pred, dict):
            errors.append("missing or invalid predicate")
        else:
            bdef = pred.get("buildDefinition")
            if not isinstance(bdef, dict):
                errors.append("missing predicate.buildDefinition")
            else:
                build_type = str(bdef.get("buildType") or "")
                if not build_type:
                    errors.append("missing predicate.buildDefinition.buildType")
                if not isinstance(bdef.get("externalParameters"), dict):
                    errors.append("missing predicate.buildDefinition.externalParameters")

            rdet = pred.get("runDetails")
            if not isinstance(rdet, dict):
                errors.append("missing predicate.runDetails")
            else:
                builder = rdet.get("builder")
                if not isinstance(builder, dict) or not str(builder.get("id") or "").strip():
                    errors.append("missing predicate.runDetails.builder.id")
                else:
                    builder_id = str(builder["id"]).strip()
                meta = rdet.get("metadata")
                if not isinstance(meta, dict) or not str(meta.get("invocationId") or "").strip():
                    errors.append("missing predicate.runDetails.metadata.invocationId")
                if not isinstance(rdet.get("byproducts"), list):
                    errors.append("missing predicate.runDetails.byproducts")

        if expected_sha256 is not None:
            want = str(expected_sha256).strip().lower()
            if not _is_hex64(want):
                sha256_match = False
                errors.append("expected_sha256 is not a valid 64-char hex digest")
            else:
                subj_hashes = {
                    str(s["digest"]["sha256"]).strip().lower()
                    for s in subjects
                }
                sha256_match = want in subj_hashes
                if not sha256_match:
                    errors.append("expected_sha256 does not match any statement subject digest")

    return {
        "valid": bool(dsse_res.get("valid")) and len(errors) == 0,
        "predicate_type": predicate_type,
        "build_type": build_type,
        "builder_id": builder_id,
        "keyid": str(dsse_res.get("keyid") or ""),
        "payload_sha256": str(dsse_res.get("payload_sha256") or ""),
        "subject": subjects,
        "statement": stmt if isinstance(stmt, dict) else None,
        "sha256_match": sha256_match,
        "errors": errors,
    }


def _run_self_check() -> int:
    import copy

    import ed25519_signer

    kp = ed25519_signer.generate_keypair()
    priv_pem = kp["private_key_pem"] if isinstance(kp, dict) else kp[0]
    pub_pem = kp["public_key_pem"] if isinstance(kp, dict) else kp[1]

    sha = "a" * 64
    env = {
        "path": r"C:\secret_user\private_dir\sample.exe",
        "sha256": sha,
        "route": {"domain": "pe", "targets": ["verdict"]},
        "verdict": {"decision": "block", "reasons": ["r_inject"]},
        "execution": {"plan_status": "ok", "steps": ["pe_header_info", "evaluate_verdict"], "dag_depth": 2},
        "findings": [{"rule": "r_inject", "severity": "high"}],
    }
    ts = "2026-01-01T00:00:00Z"
    s1 = build_slsa_provenance(env, finished_on=ts)
    s2 = build_slsa_provenance(env, finished_on=ts)
    assert s1 == s2, "Provenance statement must be deterministic"
    dumped = json.dumps(s1)
    assert "secret_user" not in dumped and "private_dir" not in dumped, "PII leak detected"
    assert s1["subject"][0]["name"] == "sample.exe"

    dsse = sign_slsa_provenance(s1, priv_pem)
    v_ok = verify_slsa_provenance(dsse, pub_pem, expected_sha256=sha)
    assert v_ok["valid"] is True and v_ok["sha256_match"] is True

    # Fail-closed checks: wrong sha256, 1-byte tampered payload, wrong predicateType
    assert verify_slsa_provenance(dsse, pub_pem, expected_sha256="b" * 64)["valid"] is False
    bad_dsse = copy.deepcopy(dsse)
    p = bad_dsse["payload"]
    bad_dsse["payload"] = ("A" if p[0] != "A" else "B") + p[1:]
    assert verify_slsa_provenance(bad_dsse, pub_pem)["valid"] is False

    wrong_pred = in_toto_statement.sign_dsse_envelope(
        in_toto_statement.build_intoto_statement(env),
        priv_pem,
    )
    assert verify_slsa_provenance(wrong_pred, pub_pem)["valid"] is False

    print(json.dumps({"self_check": "PASS", "predicate_type": SLSA_PREDICATE_TYPE, "build_type": SLSA_BUILD_TYPE}))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate, sign, or verify official SLSA Provenance v1.0 DSSE envelopes.",
    )
    parser.add_argument("envelope", nargs="?", default=None, help="Path to JSON scan envelope.")
    parser.add_argument("--artifact", default=None, help="Optional artifact file path for SHA-256 subject digest.")
    parser.add_argument("--builder-id", default=DEFAULT_BUILDER_ID, help="SLSA builder.id URI.")
    parser.add_argument("--invocation-id", default=None, help="Optional SLSA metadata.invocationId.")
    parser.add_argument("--finished-on", default=None, help="Optional ISO-8601 UTC timestamp.")
    parser.add_argument("--sign-key", default=None, help="Path to Ed25519 private key PEM to output DSSE envelope.")
    parser.add_argument("--key-id", default=None, help="Optional DSSE key identifier override.")
    parser.add_argument("--verify", default=None, help="Path to DSSE-signed SLSA Provenance JSON to verify.")
    parser.add_argument("--verify-pub", default=None, help="Path to Ed25519 public key PEM.")
    parser.add_argument("--expected-sha256", default=None, help="Optional expected 64-char SHA-256 subject digest.")
    parser.add_argument("--out", default=None, help="Write JSON output to file.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in sign/verify/tamper self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()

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
        dsse = json.loads(Path(args.verify).read_text(encoding="utf-8"))
        res = verify_slsa_provenance(dsse, Path(args.verify_pub), expected_sha256=args.expected_sha256)
        _emit(res)
        return 0 if res["valid"] else 1

    if not args.envelope:
        print("error: provide <envelope.json>, --verify FILE --verify-pub PUB.pem, or --self-check", file=sys.stderr)
        return 2

    env = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    stmt = build_slsa_provenance(
        env,
        artifact_path=args.artifact,
        builder_id=args.builder_id,
        invocation_id=args.invocation_id,
        finished_on=args.finished_on,
    )
    out_obj = sign_slsa_provenance(stmt, Path(args.sign_key), key_id=args.key_id) if args.sign_key else stmt
    _emit(out_obj)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
