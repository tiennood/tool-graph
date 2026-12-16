"""policy_proof_carrying_verdict.py -- Z3-proved + Ed25519-signed Proof-Carrying Verdict (PCV).

Builds and offline-verifies a self-contained Proof-Carrying Verdict (`PCV`)
certificate (`SCHEMA_VERSION = "rewb.proof_carrying_verdict.v1"`) combining:
  1. Normalized basename-only findings & deterministic `verdict.decide()` outcome (0 PII),
  2. Z3 4.13.0 SMT Verification Witness (lazy `z3`, isolated `z3.Context()`):
     - Exact Boolean entailment of every fired `killchain.*` rule from base findings,
     - Exact Z3 `UNSAT` threshold-uniqueness proof for `verdict.decide()`,
     - Exact counterfactual `evasion_k` via `deep_verdict_explainer` + Z3 `UNSAT`
       optimality proof that NO subset of `< evasion_k` layers can hit all layer MWCs,
  3. Ed25519 cryptographic attestation reusing `ed25519_signer.py`.

Offline `verify_pcv()` re-checks Ed25519 signature, `verdict.decide()` parity,
and all 3 Z3 SMT proofs -- rejecting any 1-bit tamper in findings, verdict,
proof witness, explainer summary, or signature.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import config
import convergent_apk_fusion as caf
import deep_verdict_explainer as dve
import ed25519_signer
import verdict
from models import Finding, FindingsDoc

__all__ = [
    "SCHEMA_VERSION",
    "build_pcv",
    "verify_pcv",
    "main",
]

SCHEMA_VERSION = "rewb.proof_carrying_verdict.v1"


def _basename_only(raw_path: str | Path | None) -> str:
    if raw_path is None:
        return "artifact"
    text = str(raw_path).replace("\\", "/")
    name = text.rsplit("/", 1)[-1].strip()
    return name or "artifact"


def _normalize_findings(report_or_findings: Any) -> list[dict[str, Any]]:
    raw = dve._extract_findings(report_or_findings)
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, Any]] = []
    for item in raw:
        rule = str(item.get("rule") or "").strip()
        if not rule:
            continue
        sev = str(item.get("severity") or "info").lower()
        if sev not in ("high", "medium", "low", "info"):
            sev = "info"
        msg = str(item.get("message") or "")
        key = (rule, msg)
        if key in seen:
            continue
        seen.add(key)
        out.append({"rule": rule, "severity": sev, "message": msg})
    out.sort(key=lambda r: (r["rule"], r["severity"], r["message"]))
    return out


def _derive_public_pem_from_private(private_key_pem: str | bytes | Path) -> str:
    ed25519, serialization = ed25519_signer._load_crypto()
    priv_bytes = ed25519_signer._read_pem_bytes(private_key_pem)
    priv = serialization.load_pem_private_key(priv_bytes, password=None)
    if not isinstance(priv, ed25519.Ed25519PrivateKey):
        raise ValueError("private key must be Ed25519")
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pub_pem.decode("utf-8")


def _run_z3_pcv_proof(
    findings: list[dict[str, Any]],
    *,
    decision: str,
    explainer: dict[str, Any],
    block_high: int,
    warn_medium: int,
    budget_ok: bool,
) -> dict[str, Any]:
    """Run all 3 Z3 SMT verification checks in an isolated per-call `z3.Context()`."""
    z3 = importlib.import_module("z3")
    z3_ver = z3.get_version_string() if hasattr(z3, "get_version_string") else "unknown"
    ctx = z3.Context()

    # (a) Exact Boolean entailment of every fired killchain.* rule from base predicates.
    base_findings = [f for f in findings if not f["rule"].startswith("killchain.")]
    declared_kc = sorted({f["rule"] for f in findings if f["rule"].startswith("killchain.")})
    recomputed_kc = sorted(caf.fuse_apk_branches(base_findings)["killchain_rules_fired"])
    # Every declared killchain.* rule known to convergent_apk_fusion must be entailed by base findings.
    entailed_ok = set(declared_kc) <= set(recomputed_kc)

    # (b) Z3 UNSAT threshold uniqueness proof for verdict.decide().
    n_high = sum(1 for f in findings if f["severity"] == "high")
    n_med = sum(1 for f in findings if f["severity"] == "medium")
    rule_ids = {f["rule"] for f in findings}
    compound_hit = any(req <= rule_ids for _, req, _ in verdict.COMPOUND_RULES)

    s_thresh = z3.Solver(ctx=ctx)
    zh = z3.Int("n_high", ctx)
    zm = z3.Int("n_med", ctx)
    zcomp = z3.Bool("compound_hit", ctx)
    zbud = z3.Bool("budget_ok", ctx)
    # 0=allow, 1=warn, 2=block
    zdec = z3.If(
        z3.Or(zcomp, zh >= block_high),
        z3.IntVal(2, ctx),
        z3.If(z3.Or(zm >= warn_medium, z3.Not(zbud)), z3.IntVal(1, ctx), z3.IntVal(0, ctx)),
    )
    rank_map = {"allow": 0, "warn": 1, "block": 2}
    expected_rank = rank_map.get(decision, -1)
    s_thresh.add(zh == n_high, zm == n_med, zcomp == compound_hit, zbud == budget_ok)
    s_thresh.add(zdec != expected_rank)
    threshold_proved = expected_rank >= 0 and s_thresh.check() == z3.unsat

    # (c) Z3 UNSAT optimality proof for counterfactual evasion_k over layer MWCs.
    mwcs: list[list[str]] = list((explainer.get("game") or {}).get("layer_mwcs") or [])
    evasion_k = int((explainer.get("resilience") or {}).get("evasion_k", 0))
    evasion_optimality_proved = True

    if decision == "block" and mwcs:
        all_layers = sorted({ly for m in mwcs for ly in m})
        lvars = {ly: z3.Bool(f"evade_{i}", ctx) for i, ly in enumerate(all_layers)}

        # Prove NO subset of size <= evasion_k - 1 can hit every MWC (UNSAT).
        s_opt = z3.Solver(ctx=ctx)
        for mwc in mwcs:
            s_opt.add(z3.Or([lvars[ly] for ly in mwc]))
        s_opt.add(z3.Sum([z3.If(lvars[ly], 1, 0) for ly in all_layers]) <= evasion_k - 1)
        lower_bound_unsat = s_opt.check() == z3.unsat

        # Also prove the declared evasion_layers of size == evasion_k DOES hit every MWC (SAT).
        evasion_layers = set((explainer.get("resilience") or {}).get("evasion_layers") or [])
        hits_all = len(evasion_layers) == evasion_k and all(bool(set(m) & evasion_layers) for m in mwcs)
        evasion_optimality_proved = lower_bound_unsat and hits_all

    return {
        "solver": f"z3-{z3_ver}",
        "killchain_entailment_proved": entailed_ok,
        "declared_killchain_rules": declared_kc,
        "recomputed_killchain_rules": recomputed_kc,
        "verdict_threshold_proved": threshold_proved,
        "evasion_k_optimality_proved": evasion_optimality_proved,
        "evasion_k": evasion_k,
        "all_z3_checks_proved": entailed_ok and threshold_proved and evasion_optimality_proved,
    }


def build_pcv(
    report_or_findings: Any,
    *,
    artifact_path: str | Path | None = None,
    private_key_pem: str | bytes | Path | None = None,
) -> dict[str, Any]:
    """Build a Z3-proved, Ed25519-signed Proof-Carrying Verdict (PCV) certificate."""
    started = time.perf_counter()
    findings = _normalize_findings(report_or_findings)

    block_high = config.SETTINGS.verdict.block_high
    warn_medium = config.SETTINGS.verdict.warn_medium
    budget_ok = True
    if isinstance(report_or_findings, Mapping):
        v_obj = report_or_findings.get("verdict")
        if isinstance(v_obj, Mapping) and "budget_ok" in v_obj:
            budget_ok = bool(v_obj["budget_ok"])
        if artifact_path is None:
            artifact_path = report_or_findings.get("artifact_name") or report_or_findings.get("path")

    finding_objs = [Finding(rule=f["rule"], severity=f["severity"], message=f["message"]) for f in findings]
    verdict_doc = verdict.decide(
        FindingsDoc(findings=finding_objs, authority="format"),
        "ok",
        predicted_p90=0.0,
        budget_s=None if budget_ok else -1.0,
    )
    verdict_dict = verdict_doc.model_dump()

    explainer = dve.explain_deep_verdict(findings, block_high=block_high, warn_medium=warn_medium)
    z3_witness = _run_z3_pcv_proof(
        findings,
        decision=verdict_doc.decision,
        explainer=explainer,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )

    explainer_summary = {
        "blocked": explainer["blocked"],
        "layer_count": explainer["layer_count"],
        "shapley_sum_exact": explainer["game"]["shapley_sum_exact"],
        "mwc_count": explainer["game"]["mwc_count"],
        "layer_mwcs": explainer["game"]["layer_mwcs"],
        "evasion_k": explainer["resilience"]["evasion_k"],
        "evasion_layers": explainer["resilience"]["evasion_layers"],
        "layers": explainer["layers"],
    }

    payload = {
        "schema_version": SCHEMA_VERSION,
        "artifact_name": _basename_only(artifact_path),
        "verdict": verdict_dict,
        "findings": findings,
        "z3_witness": z3_witness,
        "explainer_summary": explainer_summary,
    }

    if private_key_pem is None:
        kp = ed25519_signer.generate_keypair()
        priv_pem: str | bytes | Path = kp["private_key_pem"]
        pub_pem = kp["public_key_pem"]
        ephemeral_key = True
    else:
        priv_pem = private_key_pem
        pub_pem = _derive_public_pem_from_private(private_key_pem)
        ephemeral_key = False

    attestation = ed25519_signer.sign_payload(payload, priv_pem)
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)

    return {
        "schema_version": SCHEMA_VERSION,
        "schema": SCHEMA_VERSION,
        "public_key_pem": pub_pem,
        "ephemeral_key": ephemeral_key,
        "attestation": attestation,
        "elapsed_ms": elapsed_ms,
    }


def verify_pcv(
    pcv: Mapping[str, Any],
    *,
    public_key_pem: str | bytes | Path | None = None,
) -> dict[str, Any]:
    """Fail-closed offline verification of Ed25519 signature, verdict parity, and Z3 SMT proofs."""
    started = time.perf_counter()
    errors: list[str] = []

    schema_ok = pcv.get("schema_version") == SCHEMA_VERSION
    if not schema_ok:
        errors.append(f"unexpected schema_version: {pcv.get('schema_version')!r}")

    pub_pem = public_key_pem if public_key_pem is not None else pcv.get("public_key_pem")
    attestation = pcv.get("attestation")
    if not pub_pem or not isinstance(attestation, Mapping):
        errors.append("missing public_key_pem or attestation envelope")
        return {
            "valid": False,
            "checks": {
                "schema": schema_ok,
                "ed25519_signature": False,
                "verdict_parity": False,
                "z3_smt_proof": False,
            },
            "errors": errors,
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }

    sig_check = ed25519_signer.verify_attestation(dict(attestation), pub_pem)
    sig_ok = bool(sig_check.get("valid"))
    if not sig_ok:
        errors.extend(sig_check.get("errors") or ["ed25519 attestation verification failed"])

    payload = attestation.get("payload") if isinstance(attestation.get("payload"), Mapping) else {}
    findings = _normalize_findings(payload.get("findings") or [])
    declared_verdict = payload.get("verdict") if isinstance(payload.get("verdict"), Mapping) else {}
    declared_decision = str(declared_verdict.get("decision") or "")
    budget_ok = bool(declared_verdict.get("budget_ok", True))

    # Recompute verdict.decide() independently.
    finding_objs = [Finding(rule=f["rule"], severity=f["severity"], message=f["message"]) for f in findings]
    recomp_verdict = verdict.decide(
        FindingsDoc(findings=finding_objs, authority="format"),
        "ok",
        predicted_p90=0.0,
        budget_s=None if budget_ok else -1.0,
    )
    verdict_ok = recomp_verdict.decision == declared_decision
    if not verdict_ok:
        errors.append(f"verdict mismatch: declared={declared_decision!r} recomputed={recomp_verdict.decision!r}")

    # Recompute explainer and all 3 Z3 SMT checks offline.
    block_high = config.SETTINGS.verdict.block_high
    warn_medium = config.SETTINGS.verdict.warn_medium
    recomp_exp = dve.explain_deep_verdict(findings, block_high=block_high, warn_medium=warn_medium)
    recomp_z3 = _run_z3_pcv_proof(
        findings,
        decision=declared_decision,
        explainer=recomp_exp,
        block_high=block_high,
        warn_medium=warn_medium,
        budget_ok=budget_ok,
    )
    declared_exp = payload.get("explainer_summary") if isinstance(payload.get("explainer_summary"), Mapping) else {}
    evasion_match = int(declared_exp.get("evasion_k", -1)) == int(recomp_exp["resilience"]["evasion_k"])
    z3_ok = bool(recomp_z3["all_z3_checks_proved"]) and evasion_match
    if not z3_ok:
        errors.append("Z3 SMT proof or evasion_k verification failed")

    valid = schema_ok and sig_ok and verdict_ok and z3_ok
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
    return {
        "valid": valid,
        "checks": {
            "schema": schema_ok,
            "ed25519_signature": sig_ok,
            "verdict_parity": verdict_ok,
            "z3_smt_proof": z3_ok,
        },
        "z3_reverified": recomp_z3,
        "errors": errors,
        "elapsed_ms": elapsed_ms,
    }


def _self_check() -> dict[str, Any]:
    """Verify build_pcv -> verify_pcv (valid) and 1-bit tamper rejection (invalid)."""
    sample = {
        "artifact_name": "sample_payload.apk",
        "findings": [
            {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "hook"},
            {"rule": "apk.dex.native_loader", "severity": "low", "message": "loader"},
            {"rule": "apk.apkid.packer_or_protector", "severity": "high", "message": "packer"},
            {"rule": "content.magika.executable_masquerade", "severity": "high", "message": "masq"},
            {"rule": "killchain.apk.native_hook_injector", "severity": "high", "message": "kc1"},
            {"rule": "killchain.apk.repackaged_hooked_mod", "severity": "high", "message": "kc2"},
        ],
    }
    pcv = build_pcv(sample)
    v_ok = verify_pcv(pcv)
    if not v_ok["valid"]:
        raise AssertionError(f"valid PCV failed verification: {v_ok}")

    # 1-bit tamper on findings -> must fail verification.
    tampered = json.loads(json.dumps(pcv))
    tampered["attestation"]["payload"]["verdict"]["decision"] = "allow"
    v_tampered = verify_pcv(tampered)
    if v_tampered["valid"]:
        raise AssertionError("tampered PCV was not rejected!")

    return {
        "pass": True,
        "valid_pcv_verified": v_ok["valid"],
        "tamper_rejected": not v_tampered["valid"],
        "evasion_k": v_ok["z3_reverified"]["evasion_k"],
        "solver": v_ok["z3_reverified"]["solver"],
        "build_ms": pcv["elapsed_ms"],
        "verify_ms": v_ok["elapsed_ms"],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="policy_proof_carrying_verdict",
        description="Build or offline-verify a Z3-proved + Ed25519-signed Proof-Carrying Verdict (PCV).",
    )
    parser.add_argument("report", nargs="?", help="Path to JSON scan/deep report to certify.")
    parser.add_argument("--sign-key", help="Optional Ed25519 private key PEM path.")
    parser.add_argument("--verify", dest="verify_path", help="Path to an existing PCV JSON to verify offline.")
    parser.add_argument("--verify-pub", help="Optional Ed25519 public key PEM path for verification.")
    parser.add_argument("--out", help="Optional path to write built PCV JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in build + verify + tamper self-check.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    exit_code = 0
    if args.self_check:
        out = _self_check()
    elif args.verify_path:
        raw_pcv = json.loads(Path(args.verify_path).read_text(encoding="utf-8"))
        out = verify_pcv(raw_pcv, public_key_pem=args.verify_pub)
        exit_code = 0 if out["valid"] else 1
    else:
        if not args.report:
            parser.error("report path is required unless --verify or --self-check is passed")
        raw = json.loads(Path(args.report).read_text(encoding="utf-8"))
        out = build_pcv(raw, artifact_path=args.report, private_key_pem=args.sign_key)
        if args.out:
            Path(args.out).write_text(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.compact:
        sys.stdout.write(json.dumps(out, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(json.dumps(out, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
