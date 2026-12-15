"""policy_engine.py -- zero-weight declarative Policy-as-Code evaluation engine.

Evaluates scan result envelopes against declarative TOML/JSON security policies
using pure Boolean/set-algebra predicates (zero magic weights or scoring):
  - `allowlist_signers`: honored ONLY when `pe.x509.verified` is present and
    zero cryptographic tamper/corrupt-cert findings exist.
  - `block_mitre_techniques`: exact or parent-technique MITRE ATT&CK matching.
  - `block_rules` / `warn_rules`: exact rule IDs or trailing `*` prefix globs.
  - `require_x509_verified_for_pe`: enforces cryptographic signing on PE files.
  - `max_predicted_p90_s`: empirical latency SLA gate.
  - `override_action`: explicit operator override recorded in provenance.
"""
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "rewb.policy_eval.v1"

_VALID_ACTIONS = frozenset({"allow", "warn", "block", "inconclusive"})
_TAMPER_RULES = frozenset({
    "pe.x509.tampered_digest",
    "supply_chain.signature_tampered",
    "pe.authenticode.corrupt_cert",
    "pe.authenticode.self_signed",
})
_HARD_TAMPER_RULES = frozenset({
    "pe.x509.tampered_digest",
    "supply_chain.signature_tampered",
})


def _as_str_list(val: Any, field: str) -> list[str]:
    if val is None:
        return []
    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
        raise ValueError(f"policy field {field!r} must be a list of strings")
    return [x.strip() for x in val if x.strip()]


def _as_optional_positive_number(val: Any, field: str) -> float | None:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"policy field {field!r} must be a positive number or null")
    if val <= 0:
        raise ValueError(f"policy field {field!r} must be > 0")
    return float(val)


def load_policy(path_or_dict: str | Path | dict[str, Any]) -> dict[str, Any]:
    """Load and validate a declarative policy from a TOML/JSON file path or dict."""
    if isinstance(path_or_dict, dict):
        raw = dict(path_or_dict)
    else:
        p = Path(path_or_dict)
        if not p.is_file():
            raise FileNotFoundError(f"policy file not found: {p}")
        text = p.read_text(encoding="utf-8")
        loaded = json.loads(text) if p.suffix.lower() == ".json" else tomllib.loads(text)
        if not isinstance(loaded, dict):
            raise ValueError("policy root must be a table/object")
        raw = loaded

    body = raw.get("policy") if isinstance(raw.get("policy"), dict) else raw

    override = body.get("override_action")
    if override is not None and (not isinstance(override, str) or override not in _VALID_ACTIONS):
        raise ValueError(f"override_action must be one of {sorted(_VALID_ACTIONS)}, got {override!r}")

    req_x509 = body.get("require_x509_verified_for_pe", False)
    if not isinstance(req_x509, bool):
        raise ValueError("require_x509_verified_for_pe must be a boolean")

    sla_action = body.get("sla_exceeded_action", "warn")
    if not isinstance(sla_action, str) or sla_action not in ("warn", "block"):
        raise ValueError("sla_exceeded_action must be 'warn' or 'block'")

    return {
        "name": str(body.get("name") or "default"),
        "allowlist_signers": _as_str_list(body.get("allowlist_signers"), "allowlist_signers"),
        "block_mitre_techniques": [t.upper() for t in _as_str_list(body.get("block_mitre_techniques"), "block_mitre_techniques")],
        "block_rules": _as_str_list(body.get("block_rules"), "block_rules"),
        "warn_rules": _as_str_list(body.get("warn_rules"), "warn_rules"),
        "require_x509_verified_for_pe": req_x509,
        "max_predicted_p90_s": _as_optional_positive_number(body.get("max_predicted_p90_s"), "max_predicted_p90_s"),
        "sla_exceeded_action": sla_action,
        "override_action": override,
    }


def _rule_matches_pattern(rule: str, pattern: str) -> bool:
    if pattern.endswith("*"):
        return rule.startswith(pattern[:-1])
    return rule == pattern


def _mitre_matches(observed: str, blocked: str) -> bool:
    obs_u = observed.upper()
    blk_u = blocked.upper()
    return obs_u == blk_u or obs_u.startswith(f"{blk_u}.")


def _extract_mitre_set(findings: list[dict[str, Any]]) -> set[str]:
    out: set[str] = set()
    for f in findings:
        ev = f.get("evidence")
        if not isinstance(ev, dict):
            continue
        for key in ("mitre", "mitre_techniques"):
            vals = ev.get(key)
            if isinstance(vals, list):
                for item in vals:
                    if isinstance(item, str) and item.strip():
                        out.add(item.strip().upper())
            elif isinstance(vals, str) and vals.strip():
                out.add(vals.strip().upper())
    return out


def _extract_verified_signers(findings: list[dict[str, Any]]) -> tuple[bool, bool, list[str]]:
    x509_verified = False
    x509_tampered = False
    signers: list[str] = []
    for f in findings:
        rule = str(f.get("rule") or "")
        ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
        if rule in _TAMPER_RULES:
            x509_tampered = True
        if rule == "pe.x509.verified":
            x509_verified = True
            for k in ("signer", "program_name"):
                v = str(ev.get(k) or "").strip()
                if v and v not in signers:
                    signers.append(v)
    return x509_verified, x509_tampered, signers


def evaluate_policy(
    scan_result: dict[str, Any],
    policy: str | Path | dict[str, Any],
) -> dict[str, Any]:
    """Evaluate a scan envelope against a declarative policy using exact Boolean rules."""
    pol = load_policy(policy)

    raw_findings = scan_result.get("findings")
    findings: list[dict[str, Any]] = [
        f for f in (raw_findings if isinstance(raw_findings, list) else []) if isinstance(f, dict)
    ]
    rule_ids = sorted({str(f.get("rule") or "") for f in findings if f.get("rule")})
    observed_mitre = sorted(_extract_mitre_set(findings))

    route_obj = scan_result.get("route") if isinstance(scan_result.get("route"), dict) else {}
    domain = str(route_obj.get("domain") or "unknown")

    verdict_obj = scan_result.get("verdict") if isinstance(scan_result.get("verdict"), dict) else {}
    base_decision = str(verdict_obj.get("decision") or "allow")

    exec_obj = scan_result.get("execution") if isinstance(scan_result.get("execution"), dict) else {}
    pred_p90 = exec_obj.get("predicted_p90_s")
    if isinstance(pred_p90, bool) or not isinstance(pred_p90, (int, float)):
        pred_p90 = None

    x509_verified, x509_tampered, verified_signers = _extract_verified_signers(findings)

    matched_rules: list[str] = []
    reasons: list[str] = []
    policy_block = False
    policy_warn = False
    allowlist_applied = False
    matched_allow_signer = ""

    # 0. Hard block on cryptographically tampered signature (cannot be bypassed by allowlist)
    hard_tamper_hits = sorted(set(rule_ids) & _HARD_TAMPER_RULES)
    if hard_tamper_hits:
        policy_block = True
        matched_rules.append("policy.tampered_signature")
        reasons.append(f"blocked by tampered cryptographic signature ({', '.join(hard_tamper_hits)})")

    # 1. Explicit block_rules
    for pat in pol["block_rules"]:
        hits = [r for r in rule_ids if _rule_matches_pattern(r, pat)]
        if hits:
            policy_block = True
            matched_rules.append(f"block_rule:{pat}")
            reasons.append(f"blocked by policy rule pattern {pat!r} (matched: {', '.join(hits[:5])})")

    # 2. Explicit block_mitre_techniques
    for tech in pol["block_mitre_techniques"]:
        hits = [m for m in observed_mitre if _mitre_matches(m, tech)]
        if hits:
            policy_block = True
            matched_rules.append(f"block_mitre:{tech}")
            reasons.append(f"blocked by MITRE technique policy {tech} (matched: {', '.join(hits[:5])})")

    # 3. Require verified X.509 signature on PE artifacts
    if pol["require_x509_verified_for_pe"] and domain == "pe" and (not x509_verified or x509_tampered):
        policy_block = True
        matched_rules.append("policy.pe_x509_required")
        reasons.append("PE artifact lacks cryptographically verified untampered X.509 Authenticode chain")

    # 4. Explicit warn_rules
    for pat in pol["warn_rules"]:
        hits = [r for r in rule_ids if _rule_matches_pattern(r, pat)]
        if hits:
            policy_warn = True
            matched_rules.append(f"warn_rule:{pat}")
            reasons.append(f"warned by policy rule pattern {pat!r} (matched: {', '.join(hits[:5])})")

    # 5. Empirical predicted p90 SLA gate
    max_p90 = pol["max_predicted_p90_s"]
    if max_p90 is not None and pred_p90 is not None and float(pred_p90) > max_p90:
        if pol["sla_exceeded_action"] == "block":
            policy_block = True
        else:
            policy_warn = True
        matched_rules.append("max_predicted_p90_s")
        reasons.append(f"predicted_p90_s ({pred_p90}) exceeded policy SLA ({max_p90}s)")

    # 6. Cryptographically gated allowlist_signers (NEVER honored if tampered or explicitly blocked)
    if pol["allowlist_signers"] and x509_verified and not x509_tampered and not policy_block:
        for allowed in pol["allowlist_signers"]:
            low_allow = allowed.lower()
            for signer in verified_signers:
                if low_allow in signer.lower():
                    allowlist_applied = True
                    matched_allow_signer = signer
                    matched_rules.append(f"allowlist_signer:{allowed}")
                    reasons.append(f"cryptographically verified signer {signer!r} matched allowlist {allowed!r}")
                    break
            if allowlist_applied:
                break

    # 7. Resolve final deterministic decision (preserve inconclusive unless explicitly blocked)
    decision = base_decision
    if allowlist_applied and not policy_block and base_decision != "inconclusive":
        decision = "allow"
    if policy_warn and decision == "allow":
        decision = "warn"
    if policy_block:
        decision = "block"

    overridden = False
    if pol["override_action"] is not None:
        decision = pol["override_action"]
        overridden = True
        matched_rules.append(f"override_action:{decision}")
        reasons.append(f"explicit policy override_action forced decision to {decision!r}")
    elif decision != base_decision:
        overridden = True

    return {
        "schema_version": SCHEMA_VERSION,
        "policy_name": pol["name"],
        "base_decision": base_decision,
        "policy_decision": decision,
        "overridden": overridden,
        "matched_rules": matched_rules,
        "provenance": {
            "domain": domain,
            "x509_verified": x509_verified,
            "x509_tampered": x509_tampered,
            "verified_signer": matched_allow_signer or (verified_signers[0] if verified_signers else ""),
            "allowlisted_signer": matched_allow_signer if allowlist_applied else None,
            "allowlist_applied": allowlist_applied,
            "observed_mitre": observed_mitre,
            "predicted_p90_s": pred_p90,
            "reasons": reasons,
        },
    }


def _main(argv: list[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write("usage: python policy_engine.py <scan_result.json> <policy.toml|policy.json>\n")
        return 2
    scan_data = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    report = evaluate_policy(scan_data, argv[2])
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
