"""policy_optimizer.py -- formal static Policy-as-Code auditor and minimizer.

Audits declarative TOML/JSON policies (compatible with `policy_engine.py`) via
exact set/prefix-glob subsumption and MITRE hierarchy analysis (zero magic
weights) to detect:
  - `policy.audit.overbroad_wildcard` (`high`): bare `*`/`**` wildcards.
  - `policy.audit.shadowed_warn_rule` (`medium`): `warn_rules` subsumed by `block_rules`.
  - `policy.audit.unreachable_sla` (`medium`): `max_predicted_p90_s <= 0`.
  - `policy.audit.override_shadows_policy` (`medium`): `override_action` shadowing rules.
  - `policy.audit.redundant_rule` (`low`): duplicate or prefix-subsumed rules/MITRE IDs.
  - `policy.audit.allowlist_without_x509_gate` (`info`): `allowlist_signers` without PE X.509 gate.
"""
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

import policy_engine

SCHEMA_VERSION = "rewb.policy_audit.v1"


def _load_raw_body(policy_path_or_dict: str | Path | dict[str, Any]) -> dict[str, Any]:
    if isinstance(policy_path_or_dict, dict):
        raw = dict(policy_path_or_dict)
    else:
        p = Path(policy_path_or_dict)
        if not p.is_file():
            raise FileNotFoundError(f"policy file not found: {p}")
        text = p.read_text(encoding="utf-8")
        loaded = json.loads(text) if p.suffix.lower() == ".json" else tomllib.loads(text)
        if not isinstance(loaded, dict):
            raise ValueError("policy root must be a table/object")
        raw = loaded
    return dict(raw["policy"]) if isinstance(raw.get("policy"), dict) else raw


def _is_overbroad_wildcard(pattern: str) -> bool:
    stripped = pattern.strip()
    return bool(stripped) and all(ch == "*" for ch in stripped)


def _rule_subsumes(broader: str, narrower: str) -> bool:
    """True iff every rule matched by `narrower` is also matched by `broader`."""
    if broader == narrower:
        return True
    if broader.endswith("*"):
        prefix = broader[:-1]
        narrow_base = narrower[:-1] if narrower.endswith("*") else narrower
        return narrow_base.startswith(prefix)
    return False


def _mitre_subsumes(broader: str, narrower: str) -> bool:
    b = broader.upper()
    n = narrower.upper()
    return b == n or n.startswith(f"{b}.")


def _find_redundancies(
    items: list[str],
    field: str,
    subsumes_fn: Any,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Return `(redundant_issues, minimal_non_redundant_list)`."""
    issues: list[dict[str, Any]] = []
    seen: set[str] = set()
    unique: list[str] = []
    for item in items:
        if item in seen:
            issues.append({
                "rule": "policy.audit.redundant_rule",
                "severity": "low",
                "message": f"Duplicate entry {item!r} in {field}",
                "evidence": {"field": field, "entry": item, "reason": "duplicate"},
            })
        else:
            seen.add(item)
            unique.append(item)

    minimal: list[str] = []
    for item in unique:
        subsumed_by = next(
            (other for other in unique if other != item and subsumes_fn(other, item)),
            None,
        )
        if subsumed_by is not None:
            issues.append({
                "rule": "policy.audit.redundant_rule",
                "severity": "low",
                "message": f"Entry {item!r} in {field} is subsumed by broader entry {subsumed_by!r}",
                "evidence": {
                    "field": field,
                    "entry": item,
                    "subsumed_by": subsumed_by,
                    "reason": "prefix_subsumed",
                },
            })
        else:
            minimal.append(item)
    return issues, minimal


def audit_policy(policy_path_or_dict: str | Path | dict[str, Any]) -> dict[str, Any]:
    """Statically audit a declarative policy for shadowed, overbroad, redundant, or invalid rules."""
    raw_body = _load_raw_body(policy_path_or_dict)
    issues: list[dict[str, Any]] = []

    # Check unreachable SLA before load_policy (which rejects <= 0 with ValueError)
    raw_sla = raw_body.get("max_predicted_p90_s")
    sanitized = dict(raw_body)
    if raw_sla is not None and not isinstance(raw_sla, bool) and isinstance(raw_sla, (int, float)) and raw_sla <= 0:
        issues.append({
            "rule": "policy.audit.unreachable_sla",
            "severity": "medium",
            "message": f"max_predicted_p90_s ({raw_sla}) is <= 0 and can never be satisfied by positive empirical latencies",
            "evidence": {"max_predicted_p90_s": raw_sla},
        })
        sanitized["max_predicted_p90_s"] = None

    pol = policy_engine.load_policy(sanitized)

    # 1. Overbroad bare wildcards (* / **) in block_rules, warn_rules, allowlist_signers
    for field in ("block_rules", "warn_rules", "allowlist_signers"):
        for entry in pol[field]:
            if _is_overbroad_wildcard(entry):
                issues.append({
                    "rule": "policy.audit.overbroad_wildcard",
                    "severity": "high",
                    "message": f"Overbroad bare wildcard {entry!r} in {field} matches everything",
                    "evidence": {"field": field, "entry": entry},
                })

    # 2. Shadowed warn_rules subsumed by block_rules
    effective_warn: list[str] = []
    for w_rule in pol["warn_rules"]:
        blocker = next((b for b in pol["block_rules"] if _rule_subsumes(b, w_rule)), None)
        if blocker is not None:
            issues.append({
                "rule": "policy.audit.shadowed_warn_rule",
                "severity": "medium",
                "message": f"warn_rules entry {w_rule!r} is shadowed by block_rules entry {blocker!r}",
                "evidence": {"warn_rule": w_rule, "shadowed_by": blocker},
            })
        else:
            effective_warn.append(w_rule)

    # 3. Redundant rules (duplicates or prefix-subsumed entries)
    red_b, min_block = _find_redundancies(pol["block_rules"], "block_rules", _rule_subsumes)
    red_w, min_warn = _find_redundancies(effective_warn, "warn_rules", _rule_subsumes)
    red_m, min_mitre = _find_redundancies(
        pol["block_mitre_techniques"], "block_mitre_techniques", _mitre_subsumes
    )
    red_s, min_signers = _find_redundancies(
        pol["allowlist_signers"],
        "allowlist_signers",
        lambda a, b: a.lower() == b.lower(),
    )
    issues.extend(red_b)
    issues.extend(red_w)
    issues.extend(red_m)
    issues.extend(red_s)

    # 4. Allowlist without require_x509_verified_for_pe
    if pol["allowlist_signers"] and not pol["require_x509_verified_for_pe"]:
        issues.append({
            "rule": "policy.audit.allowlist_without_x509_gate",
            "severity": "info",
            "message": "allowlist_signers is configured while require_x509_verified_for_pe is false",
            "evidence": {"allowlist_count": len(pol["allowlist_signers"])},
        })

    # 5. Explicit override_action shadowing declarative rules
    has_declarative = bool(
        pol["block_rules"] or pol["warn_rules"] or pol["block_mitre_techniques"] or pol["allowlist_signers"]
    )
    if pol["override_action"] is not None and has_declarative:
        issues.append({
            "rule": "policy.audit.override_shadows_policy",
            "severity": "medium",
            "message": f"override_action={pol['override_action']!r} unconditionally shadows declarative policy rules",
            "evidence": {"override_action": pol["override_action"]},
        })

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for item in issues:
        sev = item["severity"]
        if sev in counts:
            counts[sev] += 1

    healthy = counts["high"] == 0 and counts["medium"] == 0
    minimized = dict(pol)
    minimized["block_rules"] = min_block
    minimized["warn_rules"] = min_warn
    minimized["block_mitre_techniques"] = min_mitre
    minimized["allowlist_signers"] = min_signers

    return {
        "schema_version": SCHEMA_VERSION,
        "policy_name": pol["name"],
        "clean": healthy,
        "healthy": healthy,
        "issue_count": len(issues),
        "issue_counts": counts,
        "severity_counts": counts,
        "issues": issues,
        "optimized_summary": {
            "block_rules_before": len(pol["block_rules"]),
            "block_rules_after": len(min_block),
            "warn_rules_before": len(pol["warn_rules"]),
            "warn_rules_after": len(min_warn),
            "mitre_before": len(pol["block_mitre_techniques"]),
            "mitre_after": len(min_mitre),
            "allowlist_before": len(pol["allowlist_signers"]),
            "allowlist_after": len(min_signers),
        },
        "minimized_policy": minimized,
    }


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 1:
        sys.stderr.write("usage: python policy_optimizer.py <policy.toml|policy.json>\n")
        return 2
    report = audit_policy(args[0])
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return 0 if report["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
