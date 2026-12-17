"""rego_policy_compiler.py -- Zero-dependency OPA Rego v1 policy compiler.

Translates declarative `tool-graph` TOML/JSON policies (`policy_engine.load_policy`)
into deterministic, fail-closed Open Policy Agent Rego v1 (`import rego.v1`):
  * `default allow := false`
  * `allow if { count(deny) == 0 }`
  * Unconditional cryptographic tamper denial (`input.tampered == true`)
  * Exact & prefix-glob `block_rules` / `warn_rules` (`startswith`)
  * Exact & parent-technique `block_mitre_techniques` (`startswith(t, "<parent>.")`)
  * Empirical `max_predicted_p90_s` SLA enforcement
  * `allowlist_signers` strictly gated on `input.signer_verified == true` AND `not input.tampered`

CLI:
    python rego_policy_compiler.py policy.toml [--package tool_graph.authz] [--out policy.rego]
    python rego_policy_compiler.py --self-check
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import policy_engine

SCHEMA_VERSION = "rewb.rego_policy.v1"

_VALID_PKG_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)*$")
_DEFAULT_BLOCK_DECISIONS = ("block",)


def _rego_str(val: str) -> str:
    return json.dumps(str(val), ensure_ascii=False)


def _rego_set(items: list[str]) -> str:
    if not items:
        return "set()"
    return "{" + ", ".join(_rego_str(x) for x in items) + "}"


def normalize_policy_input(policy_or_path: str | Path | dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Normalize policy via `policy_engine.load_policy` while honoring optional aliases."""
    if isinstance(policy_or_path, dict):
        raw = dict(policy_or_path)
        body = raw.get("policy") if isinstance(raw.get("policy"), dict) else raw
        aliased = dict(body)
        if "block_mitre" in aliased and "block_mitre_techniques" not in aliased:
            aliased["block_mitre_techniques"] = aliased["block_mitre"]
        if "allow_signers" in aliased and "allowlist_signers" not in aliased:
            aliased["allowlist_signers"] = aliased["allow_signers"]
        if "max_p90_s" in aliased and "max_predicted_p90_s" not in aliased:
            aliased["max_predicted_p90_s"] = aliased["max_p90_s"]
        raw_decs = aliased.get("block_decisions")
        pol = policy_engine.load_policy(aliased)
    else:
        pol = policy_engine.load_policy(policy_or_path)
        raw_decs = None

    if isinstance(raw_decs, list) and all(isinstance(d, str) and d.strip() for d in raw_decs):
        block_decisions = sorted({d.strip().lower() for d in raw_decs})
    else:
        block_decisions = list(_DEFAULT_BLOCK_DECISIONS)
    return pol, block_decisions


_normalize_input = normalize_policy_input


def compile_policy_to_rego(
    policy_or_path: str | Path | dict[str, Any],
    *,
    package_name: str = "tool_graph.authz",
) -> dict[str, Any]:
    """Compile a tool-graph policy TOML/JSON/dict into deterministic fail-closed Rego v1."""
    if not isinstance(package_name, str) or not _VALID_PKG_RE.fullmatch(package_name):
        raise ValueError(f"invalid Rego package_name {package_name!r}")

    pol, block_decisions = normalize_policy_input(policy_or_path)
    canonical_payload = {"package": package_name, "policy": pol, "block_decisions": block_decisions}
    policy_sha256 = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    allow_signers = sorted(set(pol["allowlist_signers"]))
    block_rules = sorted(set(pol["block_rules"]))
    warn_rules = sorted(set(pol["warn_rules"]))
    block_mitre = sorted(set(pol["block_mitre_techniques"]))
    req_x509 = bool(pol["require_x509_verified_for_pe"])
    max_p90 = pol["max_predicted_p90_s"]

    exact_block = [r for r in block_rules if not r.endswith("*")]
    prefix_block = [r[:-1] for r in block_rules if r.endswith("*")]
    exact_warn = [r for r in warn_rules if not r.endswith("*")]
    prefix_warn = [r[:-1] for r in warn_rules if r.endswith("*")]

    lines: list[str] = [
        f"# Auto-generated OPA Rego v1 policy (schema={SCHEMA_VERSION}, sha256={policy_sha256[:16]})",
        f"package {package_name}",
        "",
        "import rego.v1",
        "",
        "default allow := false",
        "default signer_allowlisted := false",
        "",
    ]

    if allow_signers:
        lines.extend([
            f"allowlisted_signers := {_rego_set(allow_signers)}",
            "",
            "signer_allowlisted if {",
            "    input.signer_verified == true",
            "    not input.tampered",
            "    some s in input.signers",
            "    s in allowlisted_signers",
            "}",
            "",
        ])

    lines.extend([
        "allow if {",
        "    count(deny) == 0",
        "}",
        "",
    ])

    deny_rule_count = 0
    warn_rule_count = 0

    # 1. Unconditional cryptographic tamper denial (cannot be bypassed by allowlist_signers)
    lines.extend([
        'deny contains "policy.tampered_digest: cryptographic signature tamper detected" if {',
        "    input.tampered == true",
        "}",
        "",
        'deny contains msg if {',
        "    some r in input.rules",
        '    r in {"pe.x509.tampered_digest", "supply_chain.signature_tampered"}',
        '    msg := sprintf("policy.tampered_digest: %s", [r])',
        "}",
        "",
    ])
    deny_rule_count += 2

    # 2. Verdict decision denial
    if block_decisions:
        lines.extend([
            "deny contains msg if {",
            "    not signer_allowlisted",
            f"    input.decision in {_rego_set(block_decisions)}",
            '    msg := sprintf("policy.block_decision: %s", [input.decision])',
            "}",
            "",
        ])
        deny_rule_count += 1

    # 3. Require verified X.509 signature on PE artifacts
    if req_x509:
        lines.extend([
            'deny contains "policy.require_x509_pe: PE artifact lacks verified X.509 signature" if {',
            '    input.domain == "pe"',
            "    input.signer_verified != true",
            "}",
            "",
        ])
        deny_rule_count += 1

    # 4. Exact and prefix-glob block_rules
    if exact_block:
        lines.extend([
            "deny contains msg if {",
            "    not signer_allowlisted",
            "    some r in input.rules",
            f"    r in {_rego_set(exact_block)}",
            '    msg := sprintf("policy.block_rule: %s", [r])',
            "}",
            "",
        ])
        deny_rule_count += 1

    if prefix_block:
        lines.extend([
            "deny contains msg if {",
            "    not signer_allowlisted",
            "    some r in input.rules",
            f"    some p in {_rego_set(prefix_block)}",
            "    startswith(r, p)",
            '    msg := sprintf("policy.block_rule_prefix: %s", [r])',
            "}",
            "",
        ])
        deny_rule_count += 1

    # 5. Exact and parent-prefix MITRE ATT&CK technique denial
    if block_mitre:
        mitre_set = _rego_set(block_mitre)
        parent_prefixes = sorted({f"{t}." for t in block_mitre if "." not in t})
        lines.extend([
            "deny contains msg if {",
            "    not signer_allowlisted",
            "    some t in input.mitre_techniques",
            f"    t in {mitre_set}",
            '    msg := sprintf("policy.block_mitre: %s", [t])',
            "}",
            "",
        ])
        deny_rule_count += 1
        if parent_prefixes:
            lines.extend([
                "deny contains msg if {",
                "    not signer_allowlisted",
                "    some t in input.mitre_techniques",
                f"    some p in {_rego_set(parent_prefixes)}",
                "    startswith(t, p)",
                '    msg := sprintf("policy.block_mitre_subtechnique: %s", [t])',
                "}",
                "",
            ])
            deny_rule_count += 1

    # 6. Empirical max_predicted_p90_s SLA enforcement
    if max_p90 is not None:
        lines.extend([
            "deny contains msg if {",
            f"    input.predicted_p90_s > {max_p90}",
            f'    msg := sprintf("policy.max_p90_exceeded: %v > {max_p90}", [input.predicted_p90_s])',
            "}",
            "",
        ])
        deny_rule_count += 1

    # 7. Exact and prefix-glob warn_rules
    if exact_warn:
        lines.extend([
            "warn contains msg if {",
            "    some r in input.rules",
            f"    r in {_rego_set(exact_warn)}",
            '    msg := sprintf("policy.warn_rule: %s", [r])',
            "}",
            "",
        ])
        warn_rule_count += 1

    if prefix_warn:
        lines.extend([
            "warn contains msg if {",
            "    some r in input.rules",
            f"    some p in {_rego_set(prefix_warn)}",
            "    startswith(r, p)",
            '    msg := sprintf("policy.warn_rule_prefix: %s", [r])',
            "}",
            "",
        ])
        warn_rule_count += 1

    rego_text = "\n".join(lines).rstrip() + "\n"
    return {
        "schema": SCHEMA_VERSION,
        "package": package_name,
        "rego": rego_text,
        "policy_sha256": policy_sha256,
        "rule_counts": {
            "deny_rules": deny_rule_count,
            "warn_rules": warn_rule_count,
            "block_rules_exact": len(exact_block),
            "block_rules_prefix": len(prefix_block),
            "block_mitre": len(block_mitre),
            "allowlist_signers": len(allow_signers),
        },
    }


def _self_check() -> dict[str, Any]:
    sample_policy = {
        "name": "ci-gate",
        "allowlist_signers": ["CN=Trusted Vendor Corp"],
        "block_decisions": ["block"],
        "block_rules": ["pe.injection.triplet", "killchain.pe.*"],
        "warn_rules": ["pe.overlay.*"],
        "block_mitre_techniques": ["T1055", "T1553.002"],
        "require_x509_verified_for_pe": True,
        "max_predicted_p90_s": 5,
    }
    r1 = compile_policy_to_rego(sample_policy)
    r2 = compile_policy_to_rego(sample_policy)
    rego = r1["rego"]
    ok = (
        r1 == r2
        and r1["schema"] == SCHEMA_VERSION
        and "package tool_graph.authz" in rego
        and "import rego.v1" in rego
        and "default allow := false" in rego
        and "allow if {\n    count(deny) == 0\n}" in rego
        and "input.signer_verified == true" in rego
        and "not input.tampered" in rego
        and 'startswith(t, p)' in rego
        and "input.predicted_p90_s > 5" in rego
        and r1["rule_counts"]["deny_rules"] >= 7
    )
    return {"pass": ok, "policy_sha256": r1["policy_sha256"], "rule_counts": r1["rule_counts"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile tool-graph TOML/JSON policy into OPA Rego v1.")
    parser.add_argument("policy", nargs="?", default=None, help="Path to policy TOML/JSON file")
    parser.add_argument("--package", default="tool_graph.authz", help="Rego package name")
    parser.add_argument("--out", type=Path, default=None, help="Write compiled Rego v1 to file")
    parser.add_argument("--self-check", action="store_true", help="Run built-in compiler self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=2))
        return 0 if res["pass"] else 1

    if not args.policy:
        parser.error("policy file path is required unless --self-check is passed")

    compiled = compile_policy_to_rego(args.policy, package_name=args.package)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(compiled["rego"], encoding="utf-8")
    else:
        print(compiled["rego"], end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
