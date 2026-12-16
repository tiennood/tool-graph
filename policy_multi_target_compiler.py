"""policy_multi_target_compiler.py -- Unified multi-target policy bundle compiler.

Orchestrates the three zero-dependency `tool-graph` policy compilers from a
single declarative TOML/JSON/dict policy input:

  * OPA Rego v1 (`rego_policy_compiler`)      -> `policy.rego`
  * AWS Cedar v4 (`cedar_policy_compiler`)    -> `policy.cedar`
  * K8s ValidatingAdmissionPolicy CEL v1 (`cel_policy_compiler`) -> `policy.cel.yaml`

Verifies semantic parity across all three targets (identical canonical
`policy_sha256` and unconditional fail-closed cryptographic tamper guard in
every emitted artifact) and writes a deterministic bundle manifest.

CLI:
    python policy_multi_target_compiler.py <policy.toml> [--out-dir DIR]
    python policy_multi_target_compiler.py --self-check
"""
import argparse
import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any

import cedar_policy_compiler
import cel_policy_compiler
import rego_policy_compiler

SCHEMA_VERSION = "rewb.policy_bundle.v1"

_MANIFEST_FILENAME = "policy_bundle_manifest.json"
_ARTIFACT_FILENAMES = {
    "rego": "policy.rego",
    "cedar": "policy.cedar",
    "cel": "policy.cel.yaml",
}


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_policy_sha256(pol: dict[str, Any], block_decisions: list[str]) -> str:
    payload = {"policy": pol, "block_decisions": block_decisions}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_text(raw)


def _is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def compile_all_targets(
    policy_or_path: str | Path | dict[str, Any],
    *,
    rego_package: str = "tool_graph.authz",
    cedar_namespace: str = "ToolGraph",
    cel_policy_name: str = "tool-graph-policy",
) -> dict[str, Any]:
    """Compile a single tool-graph policy to Rego, Cedar, and K8s CEL with parity verification."""
    rego_norm = rego_policy_compiler._normalize_input(policy_or_path)
    cedar_norm = cedar_policy_compiler._normalize_input(policy_or_path)
    cel_norm = cel_policy_compiler._normalize_input(policy_or_path)

    rego_canon_sha = _canonical_policy_sha256(*rego_norm)
    cedar_canon_sha = _canonical_policy_sha256(*cedar_norm)
    cel_canon_sha = _canonical_policy_sha256(*cel_norm)

    rego_res = rego_policy_compiler.compile_policy_to_rego(policy_or_path, package_name=rego_package)
    cedar_res = cedar_policy_compiler.compile_policy_to_cedar(policy_or_path, namespace=cedar_namespace)
    cel_res = cel_policy_compiler.compile_policy_to_cel(policy_or_path, policy_name=cel_policy_name)

    rego_text = rego_res["rego"]
    cedar_text = cedar_res["cedar"]
    cel_yaml = cel_res["yaml"]

    rego_sha = _sha256_text(rego_text)
    cedar_sha = _sha256_text(cedar_text)
    cel_sha = _sha256_text(cel_yaml)

    parity_checks = {
        "canonical_policy_sha256_equal": (rego_canon_sha == cedar_canon_sha == cel_canon_sha),
        "target_policy_sha256_valid": all(
            _is_sha256_hex(r.get("policy_sha256")) for r in (rego_res, cedar_res, cel_res)
        ),
        "rego_tamper_guard": "input.tampered" in rego_text,
        "cedar_tamper_guard": "forbid-tampered-digest" in cedar_text,
        "cel_tamper_guard": "tool-graph.dev/tampered" in cel_yaml,
    }
    parity_verified = all(parity_checks.values())

    artifacts_sha256 = {
        _ARTIFACT_FILENAMES["rego"]: rego_sha,
        _ARTIFACT_FILENAMES["cedar"]: cedar_sha,
        _ARTIFACT_FILENAMES["cel"]: cel_sha,
    }

    bundle_digest_payload = {
        "schema": SCHEMA_VERSION,
        "policy_sha256": rego_canon_sha,
        "parity_verified": parity_verified,
        "artifacts_sha256": artifacts_sha256,
        "target_policy_sha256": {
            "rego": rego_res["policy_sha256"],
            "cedar": cedar_res["policy_sha256"],
            "cel": cel_res["policy_sha256"],
        },
    }
    bundle_sha256 = _sha256_text(
        json.dumps(bundle_digest_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    )

    return {
        "schema": SCHEMA_VERSION,
        "policy_sha256": rego_canon_sha,
        "bundle_sha256": bundle_sha256,
        "parity_verified": parity_verified,
        "parity_checks": parity_checks,
        "artifacts_sha256": artifacts_sha256,
        "targets": {
            "rego": {
                "filename": _ARTIFACT_FILENAMES["rego"],
                "schema": rego_res["schema"],
                "package": rego_res["package"],
                "policy_sha256": rego_canon_sha,
                "target_policy_sha256": rego_res["policy_sha256"],
                "artifact_sha256": rego_sha,
                "rule_counts": rego_res["rule_counts"],
                "content": rego_text,
            },
            "cedar": {
                "filename": _ARTIFACT_FILENAMES["cedar"],
                "schema": cedar_res["schema"],
                "namespace": cedar_res["namespace"],
                "policy_sha256": cedar_canon_sha,
                "target_policy_sha256": cedar_res["policy_sha256"],
                "artifact_sha256": cedar_sha,
                "rule_counts": cedar_res["rule_counts"],
                "content": cedar_text,
            },
            "cel": {
                "filename": _ARTIFACT_FILENAMES["cel"],
                "schema": cel_res["schema"],
                "policy_name": cel_res["policy_name"],
                "policy_sha256": cel_canon_sha,
                "target_policy_sha256": cel_res["policy_sha256"],
                "artifact_sha256": cel_sha,
                "expression_count": len(cel_res["expressions"]),
                "content": cel_yaml,
            },
        },
    }


def write_compiled_bundle(bundle: dict[str, Any], out_dir: str | Path) -> dict[str, Any]:
    """Write policy.rego, policy.cedar, policy.cel.yaml, and policy_bundle_manifest.json."""
    if bundle.get("schema") != SCHEMA_VERSION or "targets" not in bundle:
        raise ValueError("invalid policy bundle payload")

    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)

    written: dict[str, str] = {}
    manifest_artifacts: dict[str, dict[str, Any]] = {}

    for key in ("rego", "cedar", "cel"):
        target = bundle["targets"][key]
        filename = _ARTIFACT_FILENAMES[key]
        content = target["content"]
        target_path = dest / filename
        target_path.write_text(content, encoding="utf-8", newline="\n")
        written[filename] = str(target_path)
        manifest_artifacts[key] = {
            "filename": filename,
            "schema": target["schema"],
            "policy_sha256": target["policy_sha256"],
            "target_policy_sha256": target["target_policy_sha256"],
            "artifact_sha256": target["artifact_sha256"],
        }

    manifest = {
        "schema": SCHEMA_VERSION,
        "policy_sha256": bundle["policy_sha256"],
        "bundle_sha256": bundle["bundle_sha256"],
        "parity_verified": bundle["parity_verified"],
        "parity_checks": bundle["parity_checks"],
        "artifacts": manifest_artifacts,
    }
    manifest_text = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    manifest_path = dest / _MANIFEST_FILENAME
    manifest_path.write_text(manifest_text, encoding="utf-8", newline="\n")
    written[_MANIFEST_FILENAME] = str(manifest_path)

    return {
        "out_dir": str(dest),
        "bundle_sha256": bundle["bundle_sha256"],
        "manifest_sha256": _sha256_text(manifest_text),
        "files": written,
    }


def _self_check() -> dict[str, Any]:
    sample_policy = {
        "name": "multi-target-ci-gate",
        "allowlist_signers": ["CN=Trusted Vendor Corp"],
        "block_decisions": ["block"],
        "block_rules": ["yara.ransomware", "pe.packed_*"],
        "block_mitre_techniques": ["T1055", "T1059.001"],
        "require_x509_verified_for_pe": True,
        "max_predicted_p90_s": 5,
    }
    b1 = compile_all_targets(sample_policy)
    b2 = compile_all_targets(sample_policy)
    deterministic = b1 == b2
    parity_ok = bool(b1["parity_verified"])
    same_canon = (
        b1["targets"]["rego"]["policy_sha256"]
        == b1["targets"]["cedar"]["policy_sha256"]
        == b1["targets"]["cel"]["policy_sha256"]
        == b1["policy_sha256"]
    )

    bundle_write_ok = False
    with tempfile.TemporaryDirectory() as tmp:
        res = write_compiled_bundle(b1, tmp)
        tmp_path = Path(tmp)
        expected_files = [
            "policy.rego",
            "policy.cedar",
            "policy.cel.yaml",
            _MANIFEST_FILENAME,
        ]
        all_exist = all((tmp_path / fn).is_file() for fn in expected_files)
        digests_match = all(
            _sha256_text((tmp_path / fn).read_text(encoding="utf-8")) == sha
            for fn, sha in b1["artifacts_sha256"].items()
        )
        manifest = json.loads((tmp_path / _MANIFEST_FILENAME).read_text(encoding="utf-8"))
        manifest_ok = (
            manifest.get("schema") == SCHEMA_VERSION
            and manifest.get("bundle_sha256") == b1["bundle_sha256"]
            and manifest.get("parity_verified") is True
            and len(res["files"]) == 4
        )
        bundle_write_ok = all_exist and digests_match and manifest_ok

    passed = deterministic and parity_ok and same_canon and bundle_write_ok
    return {
        "pass": passed,
        "schema": SCHEMA_VERSION,
        "policy_sha256": b1["policy_sha256"],
        "bundle_sha256": b1["bundle_sha256"],
        "parity_verified": parity_ok,
        "deterministic": deterministic,
        "bundle_write_ok": bundle_write_ok,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compile a tool-graph policy to OPA Rego v1, AWS Cedar v4, and K8s CEL v1."
    )
    parser.add_argument("policy", nargs="?", help="Path to policy TOML/JSON file")
    parser.add_argument("--out-dir", help="Output directory for compiled bundle files")
    parser.add_argument("--rego-package", default="tool_graph.authz", help="OPA Rego package name")
    parser.add_argument("--cedar-namespace", default="ToolGraph", help="AWS Cedar namespace")
    parser.add_argument("--cel-policy-name", default="tool-graph-policy", help="K8s DNS-1123 policy name")
    parser.add_argument("--self-check", action="store_true", help="Run built-in parity and bundle check")
    args = parser.parse_args(argv)

    if args.self_check:
        report = _self_check()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["pass"] else 1

    if not args.policy:
        parser.error("policy path is required unless --self-check is given")

    bundle = compile_all_targets(
        args.policy,
        rego_package=args.rego_package,
        cedar_namespace=args.cedar_namespace,
        cel_policy_name=args.cel_policy_name,
    )
    summary: dict[str, Any] = {
        "schema": bundle["schema"],
        "policy_sha256": bundle["policy_sha256"],
        "bundle_sha256": bundle["bundle_sha256"],
        "parity_verified": bundle["parity_verified"],
        "parity_checks": bundle["parity_checks"],
        "artifacts_sha256": bundle["artifacts_sha256"],
    }
    if args.out_dir:
        written = write_compiled_bundle(bundle, args.out_dir)
        summary["written"] = written
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if bundle["parity_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
