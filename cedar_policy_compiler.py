"""cedar_policy_compiler.py -- Zero-dependency AWS Cedar v4 authorization policy compiler.

Translates declarative `tool-graph` TOML/JSON policies (`policy_engine.load_policy`)
into deterministic, fail-closed AWS Cedar v4 `forbid` / `permit` statements:
  * Default-deny + `forbid` always overrides `permit`
  * Unconditional `forbid` on `context.tampered == true` (never bypassable)
  * `forbid` rules for `block_decisions`, `require_x509_verified_for_pe`, exact &
    prefix `block_rules` (`like "prefix*"`), exact & parent `block_mitre_techniques`,
    and `max_predicted_p90_s` (integer ms `Long` comparison)
  * `permit` rules for clean artifacts and optional `allowlist_signers` strictly
    gated on `context.signer_verified == true && !context.tampered`

CLI:
    python cedar_policy_compiler.py policy.toml [--namespace ToolGraph] [--out policy.cedar]
    python cedar_policy_compiler.py --self-check
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import policy_engine

SCHEMA_VERSION = "rewb.cedar_policy.v1"

_VALID_NS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*$")
_DEFAULT_BLOCK_DECISIONS = ("block",)


def _cedar_str(val: str) -> str:
    return json.dumps(str(val), ensure_ascii=False)


def _cedar_list(items: list[str]) -> str:
    return "[" + ", ".join(_cedar_str(x) for x in items) + "]"


def _cedar_like_pattern(prefix: str) -> str:
    escaped = prefix.replace("\\", "\\\\").replace("*", "\\*").replace('"', '\\"')
    return f'"{escaped}*"'


def _normalize_input(policy_or_path: str | Path | dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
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


def compile_policy_to_cedar(
    policy_or_path: str | Path | dict[str, Any],
    *,
    namespace: str = "ToolGraph",
) -> dict[str, Any]:
    """Compile a tool-graph policy TOML/JSON/dict into deterministic fail-closed Cedar v4."""
    if not isinstance(namespace, str) or not _VALID_NS_RE.fullmatch(namespace):
        raise ValueError(f"invalid Cedar namespace {namespace!r}")

    pol, block_decisions = _normalize_input(policy_or_path)
    canonical_payload = {"namespace": namespace, "policy": pol, "block_decisions": block_decisions}
    policy_sha256 = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    allow_signers = sorted(set(pol["allowlist_signers"]))
    block_rules = sorted(set(pol["block_rules"]))
    block_mitre = sorted(set(pol["block_mitre_techniques"]))
    req_x509 = bool(pol["require_x509_verified_for_pe"])
    max_p90 = pol["max_predicted_p90_s"]

    exact_block = [r for r in block_rules if not r.endswith("*")]
    prefix_block = [r[:-1] for r in block_rules if r.endswith("*")]

    scope_hdr = f'(\n    principal,\n    action == {namespace}::Action::"admit",\n    resource is {namespace}::Artifact\n)'
    unless_signer = (
        f"\nunless {{\n    context.signer_verified == true &&\n    !context.tampered &&\n    context.signer in {_cedar_list(allow_signers)}\n}}"
        if allow_signers
        else ""
    )

    stmts: list[str] = [
        f"// Auto-generated AWS Cedar v4 policy (schema={SCHEMA_VERSION}, sha256={policy_sha256[:16]})",
    ]
    forbid_count = 0
    permit_count = 0

    # 1. Unconditional tamper forbid (NO unless clause — never bypassable!)
    stmts.append(
        f'@id("forbid-tampered-digest")\nforbid {scope_hdr}\nwhen {{\n'
        '    context.tampered == true ||\n'
        '    context.rules.contains("pe.x509.tampered_digest") ||\n'
        '    context.rules.contains("supply_chain.signature_tampered")\n'
        "};"
    )
    forbid_count += 1

    # 2. Block decisions forbid
    if block_decisions:
        stmts.append(
            f'@id("forbid-block-decisions")\nforbid {scope_hdr}\nwhen {{\n'
            f"    context.decision in {_cedar_list(block_decisions)}\n"
            f"}}{unless_signer};"
        )
        forbid_count += 1

    # 3. Require verified X.509 on PE artifacts
    if req_x509:
        stmts.append(
            f'@id("forbid-unsigned-pe")\nforbid {scope_hdr}\nwhen {{\n'
            '    context.domain == "pe" &&\n'
            "    context.signer_verified != true\n"
            "};"
        )
        forbid_count += 1

    # 4. Exact & prefix block_rules
    if exact_block:
        cond = " ||\n    ".join(f"context.rules.contains({_cedar_str(r)})" for r in exact_block)
        stmts.append(
            f'@id("forbid-block-rules-exact")\nforbid {scope_hdr}\nwhen {{\n'
            f"    {cond}\n"
            f"}}{unless_signer};"
        )
        forbid_count += 1

    for idx, pref in enumerate(prefix_block):
        stmts.append(
            f'@id("forbid-block-rule-prefix-{idx}")\nforbid {scope_hdr}\nwhen {{\n'
            f"    context.primary_rule like {_cedar_like_pattern(pref)}\n"
            f"}}{unless_signer};"
        )
        forbid_count += 1

    # 5. Exact & parent-technique block_mitre_techniques
    if block_mitre:
        conds = [f"context.mitre_techniques.contains({_cedar_str(t)})" for t in block_mitre]
        for t in block_mitre:
            if "." not in t:
                conds.append(f"context.primary_mitre like {_cedar_like_pattern(f'{t}.')}")
        joined = " ||\n    ".join(conds)
        stmts.append(
            f'@id("forbid-block-mitre")\nforbid {scope_hdr}\nwhen {{\n'
            f"    {joined}\n"
            f"}}{unless_signer};"
        )
        forbid_count += 1

    # 6. Empirical max_predicted_p90_s SLA forbid (integer ms Long comparison)
    if max_p90 is not None:
        max_ms = round(max_p90 * 1000)
        stmts.append(
            f'@id("forbid-max-p90-sla")\nforbid {scope_hdr}\nwhen {{\n'
            f"    context.predicted_p90_ms > {max_ms}\n"
            "};"
        )
        forbid_count += 1

    # 7. Clean artifact permit
    stmts.append(
        f'@id("permit-clean-artifact")\npermit {scope_hdr}\nwhen {{\n'
        "    !context.tampered &&\n"
        '    context.decision == "allow"\n'
        "};"
    )
    permit_count += 1

    # 8. Optional allowlisted signer permit (strictly gated on verified && !tampered)
    if allow_signers:
        stmts.append(
            f'@id("permit-allowlisted-signer")\npermit {scope_hdr}\nwhen {{\n'
            "    context.signer_verified == true &&\n"
            "    !context.tampered &&\n"
            f"    context.signer in {_cedar_list(allow_signers)}\n"
            "};"
        )
        permit_count += 1

    cedar_text = "\n\n".join(stmts) + "\n"
    return {
        "schema": SCHEMA_VERSION,
        "namespace": namespace,
        "cedar": cedar_text,
        "policy_sha256": policy_sha256,
        "rule_counts": {
            "forbid": forbid_count,
            "permit": permit_count,
        },
    }


def _self_check() -> dict[str, Any]:
    sample_policy = {
        "name": "ci-cedar",
        "allowlist_signers": ["CN=Trusted Vendor Corp"],
        "block_decisions": ["block"],
        "block_rules": ["pe.injection.triplet", "killchain.pe.*"],
        "block_mitre_techniques": ["T1055", "T1553.002"],
        "require_x509_verified_for_pe": True,
        "max_predicted_p90_s": 5,
    }
    r1 = compile_policy_to_cedar(sample_policy)
    r2 = compile_policy_to_cedar(sample_policy)
    cedar = r1["cedar"]
    ok = (
        r1 == r2
        and r1["schema"] == SCHEMA_VERSION
        and r1["namespace"] == "ToolGraph"
        and '@id("forbid-tampered-digest")' in cedar
        and "context.tampered == true" in cedar
        and 'context.primary_rule like "killchain.pe.*"' in cedar
        and 'context.primary_mitre like "T1055.*"' in cedar
        and "context.predicted_p90_ms > 5000" in cedar
        and '@id("permit-clean-artifact")' in cedar
        and '@id("permit-allowlisted-signer")' in cedar
        and "context.signer_verified == true &&\n    !context.tampered" in cedar
        and r1["rule_counts"] == {"forbid": 7, "permit": 2}
    )
    return {"pass": ok, "policy_sha256": r1["policy_sha256"], "rule_counts": r1["rule_counts"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile tool-graph TOML/JSON policy into AWS Cedar v4.")
    parser.add_argument("policy", nargs="?", default=None, help="Path to policy TOML/JSON file")
    parser.add_argument("--namespace", default="ToolGraph", help="Cedar entity namespace (e.g. ToolGraph or Org::Sec)")
    parser.add_argument("--out", type=Path, default=None, help="Write compiled Cedar v4 policy to file")
    parser.add_argument("--self-check", action="store_true", help="Run built-in compiler self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=2))
        return 0 if res["pass"] else 1

    if not args.policy:
        parser.error("policy file path is required unless --self-check is passed")

    compiled = compile_policy_to_cedar(args.policy, namespace=args.namespace)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(compiled["cedar"], encoding="utf-8")
    else:
        print(compiled["cedar"], end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
