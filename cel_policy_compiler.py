"""cel_policy_compiler.py -- Zero-dependency Kubernetes ValidatingAdmissionPolicy CEL compiler.

Translates declarative `tool-graph` TOML/JSON policies (`policy_engine.load_policy`)
into deterministic, fail-closed Kubernetes `admissionregistration.k8s.io/v1`
`ValidatingAdmissionPolicy` YAML with native Common Expression Language (CEL)
`validations` (no external webhook pod required inside the API server!):

  * Unconditional cryptographic tamper denial (`tool-graph.dev/tampered`)
  * `block_decisions` (`tool-graph.dev/verdict`)
  * Exact & prefix `block_rules` (`startsWith`)
  * Exact & parent-technique `block_mitre_techniques` (`startsWith`)
  * Empirical `max_predicted_p90_s` SLA enforcement
  * `require_x509_verified_for_pe` cryptographic signature gate
  * Optional `allowlist_signers` gated strictly on `signer-verified == 'true'` AND not tampered

CLI:
    python cel_policy_compiler.py policy.toml [--name tool-graph-policy] [--out policy.yaml]
    python cel_policy_compiler.py --self-check
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import policy_engine

SCHEMA_VERSION = "rewb.cel_policy.v1"

_DNS1123_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DEFAULT_BLOCK_DECISIONS = ("block",)
_ANN = "object.metadata.annotations"


def _cel_str(val: str) -> str:
    escaped = str(val).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _cel_list(items: list[str]) -> str:
    return "[" + ", ".join(_cel_str(x) for x in items) + "]"


def _yaml_scalar(val: str) -> str:
    return json.dumps(str(val), ensure_ascii=False)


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


def _render_vap_yaml(policy_name: str, policy_sha256: str, expressions: list[dict[str, str]]) -> str:
    lines: list[str] = [
        f"# Auto-generated Kubernetes ValidatingAdmissionPolicy CEL (schema={SCHEMA_VERSION}, sha256={policy_sha256[:16]})",
        "apiVersion: admissionregistration.k8s.io/v1",
        "kind: ValidatingAdmissionPolicy",
        "metadata:",
        f"  name: {_yaml_scalar(policy_name)}",
        "  labels:",
        '    app.kubernetes.io/managed-by: "tool-graph"',
        f"    tool-graph.dev/policy-sha256: {_yaml_scalar(policy_sha256[:16])}",
        "spec:",
        "  failurePolicy: Fail",
        "  matchConstraints:",
        "    resourceRules:",
        '      - apiGroups: [""]',
        '        apiVersions: ["v1"]',
        '        operations: ["CREATE", "UPDATE"]',
        '        resources: ["pods"]',
        "  validations:",
    ]
    for item in expressions:
        lines.append(f"    - expression: {_yaml_scalar(item['expression'])}")
        lines.append(f"      message: {_yaml_scalar(item['message'])}")
        lines.append(f"      reason: {item['reason']}")
    return "\n".join(lines) + "\n"


def compile_policy_to_cel(
    policy_or_path: str | Path | dict[str, Any],
    *,
    policy_name: str = "tool-graph-policy",
) -> dict[str, Any]:
    """Compile a tool-graph policy TOML/JSON/dict into Kubernetes ValidatingAdmissionPolicy CEL YAML."""
    if not isinstance(policy_name, str) or not _DNS1123_RE.fullmatch(policy_name):
        raise ValueError(f"invalid DNS-1123 policy_name {policy_name!r}")

    pol, block_decisions = _normalize_input(policy_or_path)
    canonical_payload = {"policy_name": policy_name, "policy": pol, "block_decisions": block_decisions}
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

    signer_bypass = ""
    if allow_signers:
        signer_bypass = (
            f"(has({_ANN}) && 'tool-graph.dev/signer-verified' in {_ANN} && "
            f"{_ANN}['tool-graph.dev/signer-verified'] == 'true' && "
            f"!('tool-graph.dev/tampered' in {_ANN} && {_ANN}['tool-graph.dev/tampered'] == 'true') && "
            f"'tool-graph.dev/signer' in {_ANN} && "
            f"{_ANN}['tool-graph.dev/signer'] in {_cel_list(allow_signers)}) || "
        )

    expressions: list[dict[str, str]] = []

    # 1. Unconditional cryptographic tamper denial
    expressions.append({
        "id": "deny-tampered-digest",
        "expression": (
            f"!(has({_ANN}) && 'tool-graph.dev/tampered' in {_ANN} && "
            f"{_ANN}['tool-graph.dev/tampered'] == 'true')"
        ),
        "message": "Artifact rejected: cryptographic signature tamper detected",
        "reason": "Forbidden",
    })

    # 2. Block decisions
    if block_decisions:
        expressions.append({
            "id": "deny-block-decisions",
            "expression": (
                f"{signer_bypass}"
                f"!(has({_ANN}) && 'tool-graph.dev/verdict' in {_ANN} && "
                f"{_ANN}['tool-graph.dev/verdict'] in {_cel_list(block_decisions)})"
            ),
            "message": f"Artifact rejected: tool-graph verdict in blocked set {block_decisions}",
            "reason": "Forbidden",
        })

    # 3. Require verified X.509 on PE artifacts
    if req_x509:
        expressions.append({
            "id": "require-x509-verified-pe",
            "expression": (
                f"!(has({_ANN}) && 'tool-graph.dev/domain' in {_ANN} && "
                f"{_ANN}['tool-graph.dev/domain'] == 'pe' && "
                f"!('tool-graph.dev/signer-verified' in {_ANN} && "
                f"{_ANN}['tool-graph.dev/signer-verified'] == 'true'))"
            ),
            "message": "PE artifact rejected: verified X.509 Authenticode signature required",
            "reason": "Forbidden",
        })

    # 4. Exact & prefix block_rules
    if exact_block:
        expressions.append({
            "id": "deny-block-rules-exact",
            "expression": (
                f"{signer_bypass}"
                f"!(has({_ANN}) && 'tool-graph.dev/rules' in {_ANN} && "
                f"{_ANN}['tool-graph.dev/rules'].split(',').exists(r, r in {_cel_list(exact_block)}))"
            ),
            "message": "Artifact rejected: matched blocked detection rule",
            "reason": "Forbidden",
        })

    if prefix_block:
        pref_cond = " || ".join(f"r.startsWith({_cel_str(p)})" for p in prefix_block)
        expressions.append({
            "id": "deny-block-rules-prefix",
            "expression": (
                f"{signer_bypass}"
                f"!(has({_ANN}) && 'tool-graph.dev/rules' in {_ANN} && "
                f"{_ANN}['tool-graph.dev/rules'].split(',').exists(r, {pref_cond}))"
            ),
            "message": "Artifact rejected: matched blocked detection rule prefix",
            "reason": "Forbidden",
        })

    # 5. Exact & parent-prefix block_mitre_techniques
    if block_mitre:
        mitre_conds = [f"t in {_cel_list(block_mitre)}"]
        for t in block_mitre:
            if "." not in t:
                mitre_conds.append(f"t.startsWith({_cel_str(f'{t}.')})")
        joined_m = " || ".join(mitre_conds)
        expressions.append({
            "id": "deny-block-mitre",
            "expression": (
                f"{signer_bypass}"
                f"!(has({_ANN}) && 'tool-graph.dev/mitre' in {_ANN} && "
                f"{_ANN}['tool-graph.dev/mitre'].split(',').exists(t, {joined_m}))"
            ),
            "message": "Artifact rejected: matched blocked MITRE ATT&CK technique",
            "reason": "Forbidden",
        })

    # 6. Empirical max_predicted_p90_s SLA enforcement
    if max_p90 is not None:
        expressions.append({
            "id": "enforce-max-p90-sla",
            "expression": (
                f"!(has({_ANN}) && 'tool-graph.dev/predicted-p90-s' in {_ANN} && "
                f"double({_ANN}['tool-graph.dev/predicted-p90-s']) > {max_p90})"
            ),
            "message": f"Artifact rejected: predicted p90 latency exceeds SLA ({max_p90}s)",
            "reason": "Invalid",
        })

    yaml_text = _render_vap_yaml(policy_name, policy_sha256, expressions)
    return {
        "schema": SCHEMA_VERSION,
        "policy_name": policy_name,
        "yaml": yaml_text,
        "expressions": expressions,
        "policy_sha256": policy_sha256,
    }


def _self_check() -> dict[str, Any]:
    sample_policy = {
        "name": "k8s-cel",
        "allowlist_signers": ["CN=Trusted Vendor Corp"],
        "block_decisions": ["block"],
        "block_rules": ["pe.injection.triplet", "killchain.pe.*"],
        "block_mitre_techniques": ["T1055", "T1553.002"],
        "require_x509_verified_for_pe": True,
        "max_predicted_p90_s": 5,
    }
    r1 = compile_policy_to_cel(sample_policy)
    r2 = compile_policy_to_cel(sample_policy)
    yml = r1["yaml"]
    ok = (
        r1 == r2
        and r1["schema"] == SCHEMA_VERSION
        and "apiVersion: admissionregistration.k8s.io/v1" in yml
        and "kind: ValidatingAdmissionPolicy" in yml
        and "failurePolicy: Fail" in yml
        and "tool-graph.dev/tampered" in yml
        and "r.startsWith('killchain.pe.')" in yml
        and "t.startsWith('T1055.')" in yml
        and len(r1["expressions"]) == 7
    )
    return {"pass": ok, "policy_sha256": r1["policy_sha256"], "expression_count": len(r1["expressions"])}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compile tool-graph TOML/JSON policy into Kubernetes ValidatingAdmissionPolicy CEL YAML."
    )
    parser.add_argument("policy", nargs="?", default=None, help="Path to policy TOML/JSON file")
    parser.add_argument("--name", default="tool-graph-policy", help="DNS-1123 ValidatingAdmissionPolicy name")
    parser.add_argument("--out", type=Path, default=None, help="Write compiled YAML to file")
    parser.add_argument("--self-check", action="store_true", help="Run built-in compiler self-check")
    args = parser.parse_args(argv)

    if args.self_check:
        res = _self_check()
        print(json.dumps(res, indent=2))
        return 0 if res["pass"] else 1

    if not args.policy:
        parser.error("policy file path is required unless --self-check is passed")

    compiled = compile_policy_to_cel(args.policy, policy_name=args.name)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(compiled["yaml"], encoding="utf-8")
    else:
        print(compiled["yaml"], end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
