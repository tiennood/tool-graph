"""verify_v74_ecosystem.py -- End-to-end verification gate for v74 ecosystem upgrades.

Verifies:
  1. `action.yml`: composite GitHub Action YAML schema, inputs, outputs, and steps.
  2. `mcp_installer.py`: config generation for all clients, safe JSON merge
     preserving existing servers, and live stdio JSON-RPC 2.0 `initialize` +
     `tools/list` check against `mcp_server_stdio.py`.
  3. `granian_server.py`: in-process ASGI checks across fast-path and extended
     routes (`/health`, `/v1/k8s/validate`, `/iac-scan`, `/evm-scan`,
     `/email-scan`, `/openapi.json`), 401 auth enforcement, and 404 unknown.
  4. `convergent_apk_fusion.py`: bitmask fast-path 100% parity (clean, single,
     multi-branch kill-chain, and Rule 6 `magika_masquerade` edge case).
  5. `iac_cicd_supplychain_analyzer.py`: Terraform S3 public-read + missing-SSE
     detection and 0 FP on clean Terraform variables.
  6. Policy profiles (`balanced` vs `malware-only` vs `strict`) in `models.py`
     and `universal_artifact_router.py`.
"""
from __future__ import annotations

import sys as _tg_sys
from pathlib import Path as _tg_Path

_tg_root = _tg_Path(__file__).resolve().parents[1]
for _tg_p in (_tg_root / "src", _tg_root):
    if _tg_p.is_dir() and str(_tg_p) not in _tg_sys.path:
        _tg_sys.path.insert(0, str(_tg_p))
__import__("toolgraph_sec")

import asyncio
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

import bitmask_fusion_engine as bfe
import convergent_apk_fusion as caf
import granian_server as gs
import iac_cicd_supplychain_analyzer as iac
import mcp_installer as mcpi
import models
import universal_artifact_router as uar

HERE = Path(__file__).resolve().parents[1]


def _assert_no_pii(obj: Any, label: str) -> None:
    txt = json.dumps(obj, ensure_ascii=False)
    for bad in ("C:\\Users\\", "C:/Users/", "/home/", "/Users/"):
        assert bad not in txt, f"PII leak {bad!r} in {label}: {txt[:300]}"


def _verify_action_yml() -> dict[str, Any]:
    action_path = HERE / "action.yml"
    assert action_path.is_file(), f"missing {action_path}"
    doc = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert isinstance(doc, dict), "action.yml root must be a mapping"
    assert doc.get("name"), "action.yml missing name"
    assert doc.get("description"), "action.yml missing description"

    inputs = doc.get("inputs")
    assert isinstance(inputs, dict), "action.yml missing inputs mapping"
    expected_inputs = {
        "target": ".",
        "profile": "balanced",
        "budget": "15",
        "sarif-file": "tool-graph.sarif",
        "fail-on-block": "true",
        "upload-sarif": "true",
    }
    for key, default_val in expected_inputs.items():
        assert key in inputs, f"action.yml missing input {key!r}"
        assert str(inputs[key].get("default")) == default_val, (
            f"action.yml input {key!r} default={inputs[key].get('default')!r}, expected {default_val!r}"
        )

    outputs = doc.get("outputs")
    assert isinstance(outputs, dict), "action.yml missing outputs mapping"
    for key in ("verdict", "sarif-file"):
        assert key in outputs and outputs[key].get("value"), f"action.yml missing output {key!r}"

    runs = doc.get("runs")
    assert isinstance(runs, dict) and runs.get("using") == "composite", "action.yml must use composite runs"
    steps = runs.get("steps")
    assert isinstance(steps, list) and len(steps) >= 5, f"expected >=5 steps, got {len(steps) if isinstance(steps, list) else None}"

    joined = json.dumps(steps)
    for needle in ("actions/setup-python", "toolgraph-sec", "auto-deep", "sarif_stix_exporter", "github/codeql-action/upload-sarif@v3"):
        assert needle in joined, f"action.yml steps missing {needle!r}"

    return {
        "inputs": sorted(inputs.keys()),
        "outputs": sorted(outputs.keys()),
        "step_count": len(steps),
    }


def _verify_mcp_installer() -> dict[str, Any]:
    for client in mcpi.SUPPORTED_CLIENTS:
        cfg = mcpi.build_mcp_config(client, python_exe="python3")
        srv = (cfg.get("mcpServers") or {}).get(mcpi.SERVER_KEY)
        assert isinstance(srv, dict), f"missing {mcpi.SERVER_KEY} for client {client}"
        assert srv.get("command") == "python3"
        assert srv.get("args") == ["-m", "toolgraph_sec.servers.mcp_server_stdio"]

    with tempfile.TemporaryDirectory(prefix="v74_mcp_") as td:
        cfg_path = Path(td) / "mcp_config.json"
        seed = {
            "theme": "dark",
            "mcpServers": {
                "existing-server": {"command": "node", "args": ["server.js"]},
            },
        }
        cfg_path.write_text(json.dumps(seed), encoding="utf-8")
        res = mcpi.install_mcp_config(cfg_path, client="cursor", python_exe="python3")
        assert isinstance(res, dict)
        merged = json.loads(cfg_path.read_text(encoding="utf-8"))
        assert merged.get("theme") == "dark", "top-level key lost on merge"
        assert "existing-server" in merged["mcpServers"], "existing MCP server lost on merge"
        assert mcpi.SERVER_KEY in merged["mcpServers"], f"{mcpi.SERVER_KEY} missing after merge"

    live = mcpi.verify_mcp_server(timeout_s=45.0)
    assert live.get("ok") is True, f"live MCP verify failed: {live}"
    assert live.get("protocol_version") == mcpi.EXPECTED_PROTOCOL_VERSION, f"unexpected protocol: {live}"
    assert int(live.get("tool_count") or 0) > 0, f"expected >0 MCP tools: {live}"

    return {
        "clients_checked": list(mcpi.SUPPORTED_CLIENTS),
        "safe_merge_preserved_existing": True,
        "protocol_version": live["protocol_version"],
        "tool_count": live["tool_count"],
    }


def _verify_granian_extended() -> dict[str, Any]:
    prev_tok = os.environ.get(gs.TOKEN_ENV)
    tok = secrets.token_hex(32)
    os.environ[gs.TOKEN_ENV] = tok

    benign_pod = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "v74-benign",
            "object": {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web-ok"},
                "spec": {
                    "containers": [
                        {
                            "name": "nginx",
                            "image": "nginx:1.27.1",
                            "securityContext": {"runAsNonRoot": True, "readOnlyRootFilesystem": True},
                        }
                    ]
                },
            },
        },
    }
    priv_pod = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "v74-priv",
            "object": {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "priv-escape"},
                "spec": {
                    "hostNetwork": True,
                    "hostPID": True,
                    "containers": [
                        {
                            "name": "pwn",
                            "image": "alpine:latest",
                            "securityContext": {"privileged": True, "runAsUser": 0},
                        }
                    ],
                },
            },
        },
    }

    try:
        with tempfile.TemporaryDirectory(prefix="v74_granian_") as td:
            tdir = Path(td)
            iac_file = tdir / "Dockerfile"
            iac_file.write_text(
                "FROM alpine:latest\nUSER root\nRUN curl -fsSL https://example.com/x.sh | sh\n",
                encoding="utf-8",
            )
            evm_file = tdir / "Vault.sol"
            evm_file.write_text(
                "pragma solidity ^0.8.0;\ncontract Vault { function f() public { require(tx.origin == msg.sender); } }\n",
                encoding="utf-8",
            )
            eml_file = tdir / "sample.eml"
            eml_file.write_text(
                "From: alerts@example.com\r\nTo: user@example.com\r\nSubject: Verify account\r\n\r\nVisit https://example.com/login\r\n",
                encoding="utf-8",
            )

            async def _run() -> dict[str, Any]:
                s401_missing, b401_missing = await gs._call_asgi("GET", "/health")
                s401_wrong, b401_wrong = await gs._call_asgi("GET", "/health", token="wrong-token")
                s401_iac, _ = await gs._call_asgi("POST", "/iac-scan", body={"path": str(iac_file)})
                s404, _ = await gs._call_asgi("GET", "/nope-v74", token=tok)
                s_health, b_health = await gs._call_asgi("GET", "/health", token=tok)
                s_oa, b_oa = await gs._call_asgi("GET", "/openapi.json", token=tok)
                sk_ok, r_ok = await gs._call_asgi("POST", "/v1/k8s/validate", body=benign_pod, token=tok)
                sk_bad, r_bad = await gs._call_asgi("POST", "/v1/k8s/validate", body=priv_pod, token=tok)
                s_iac, r_iac = await gs._call_asgi("POST", "/iac-scan", body={"path": str(iac_file)}, token=tok)
                s_evm, r_evm = await gs._call_asgi("POST", "/evm-scan", body={"path": str(evm_file)}, token=tok)
                s_eml, r_eml = await gs._call_asgi("POST", "/email-scan", body={"path": str(eml_file)}, token=tok)

                assert (s401_missing, s401_wrong, s401_iac) == (401, 401, 401), "expected 401 on unauthorized"
                assert s404 == 404, f"expected 404, got {s404}"
                assert s_health == 200 and b_health.get("ok") is True
                assert s_oa == 200 and isinstance(b_oa, dict) and "openapi" in b_oa
                oa_paths = len(b_oa.get("paths") or {})
                assert oa_paths >= 28, f"expected >=28 openapi paths, got {oa_paths}"
                assert len(gs.SUPPORTED_ROUTES) >= 28, f"expected >=28 supported routes, got {len(gs.SUPPORTED_ROUTES)}"

                assert sk_ok == 200 and (r_ok.get("response") or {}).get("allowed") is True
                bad_resp = r_bad.get("response") or {}
                bad_code = (bad_resp.get("status") or {}).get("code")
                assert sk_bad == 200 and bad_resp.get("allowed") is False and bad_code == 403

                assert s_iac == 200 and isinstance(r_iac, dict)
                assert s_evm == 200 and isinstance(r_evm, dict)
                assert s_eml == 200 and isinstance(r_eml, dict)

                for label, payload in (
                    ("auth_missing", b401_missing),
                    ("auth_wrong", b401_wrong),
                    ("health", b_health),
                    ("openapi", b_oa),
                    ("k8s_benign", r_ok),
                    ("k8s_priv", r_bad),
                ):
                    _assert_no_pii(payload, label)

                return {
                    "supported_routes": len(gs.SUPPORTED_ROUTES),
                    "openapi_paths": oa_paths,
                    "auth_401": [s401_missing, s401_wrong, s401_iac],
                    "not_found_404": s404,
                    "k8s_priv_code": bad_code,
                    "extended_200": [s_iac, s_evm, s_eml],
                }

            return asyncio.run(_run())
    finally:
        if prev_tok is None:
            os.environ.pop(gs.TOKEN_ENV, None)
        else:
            os.environ[gs.TOKEN_ENV] = prev_tok


def _verify_bitmask_wire_parity() -> dict[str, Any]:
    rep = bfe.verify_self_check()
    assert rep["pass"] is True, f"bitmask self-check failed: {rep}"
    assert rep["rule_count"] == 72 and rep["mismatches"] == 0

    clean = caf.fuse_apk_branches([])
    assert clean["killchain_rules_fired"] == [] and clean["branches_active"] == [] and clean["branch_count"] == 0

    single = caf.fuse_apk_branches([{"rule": "apk.debuggable", "severity": "medium", "message": "debuggable"}])
    assert single["killchain_rules_fired"] == [] and single["branches_active"] == ["manifest"] and single["branch_count"] == 1

    hook_inputs = [
        {"rule": "apk.dex.hooking_framework", "severity": "high", "message": "frida/xposed"},
        {"rule": "apk.native.trampoline_or_hook", "severity": "high", "message": "inline hook"},
    ]
    hooked = caf.fuse_apk_branches(hook_inputs)
    hooked_rules = set(hooked["killchain_rules_fired"])
    bm_rules = set(bfe.evaluate_bitmask([f["rule"] for f in hook_inputs]))
    assert "killchain.apk.native_hook_injector" in hooked_rules
    assert hooked_rules == bm_rules, f"parity mismatch: fusion={hooked_rules} vs bitmask={bm_rules}"

    magika_inputs = [
        {"rule": "content.magika.executable_masquerade", "severity": "high", "message": "masquerade"},
        {"rule": "custom.static.high_dropper", "severity": "high", "message": "high non-magika"},
    ]
    magika_res = caf.fuse_apk_branches(magika_inputs)
    magika_rules = set(magika_res["killchain_rules_fired"])
    assert "killchain.content.masqueraded_dropper" in magika_rules, (
        f"Rule 6 magika_masquerade missed by fast-path: {magika_res}"
    )

    return {
        "bitmask_rules": rep["rule_count"],
        "bitmask_mismatches": rep["mismatches"],
        "hook_parity": True,
        "magika_rule6_guard": True,
    }


def _verify_terraform_iac() -> dict[str, Any]:
    vuln_acl_tf = (
        'resource "aws_s3_bucket" "public_data" {\n'
        '  bucket = "acme-public-bucket"\n'
        '  acl    = "public-read"\n'
        "}\n"
    )
    res_acl = iac.analyze_iac_text(vuln_acl_tf, kind="terraform", artifact_name="public_s3.tf")
    acl_rules = {f["rule"] for f in res_acl.get("findings") or []}
    assert "iac.tf.unencrypted_storage_or_public_acl" in acl_rules, f"public-read S3 missed: {res_acl}"
    assert res_acl.get("decision") != "allow", f"expected non-allow decision for public S3: {res_acl}"

    vuln_no_sse_tf = (
        'resource "aws_s3_bucket" "unencrypted_data" {\n'
        '  bucket = "acme-unencrypted-bucket"\n'
        "}\n"
    )
    res_sse = iac.analyze_iac_text(vuln_no_sse_tf, kind="terraform", artifact_name="unencrypted_s3.tf")
    sse_rules = {f["rule"] for f in res_sse.get("findings") or []}
    assert "iac.tf.unencrypted_storage_or_public_acl" in sse_rules, f"missing-SSE S3 missed: {res_sse}"

    clean_vars_tf = (
        'variable "bucket_name" {\n'
        "  type        = string\n"
        '  description = "Name of the S3 bucket"\n'
        '  default     = "my-app-logs"\n'
        "}\n"
    )
    res_clean = iac.analyze_iac_text(clean_vars_tf, kind="terraform", artifact_name="variables.tf")
    assert (res_clean.get("findings") or []) == [], f"FP on clean TF variables: {res_clean}"
    assert res_clean.get("decision") == "allow", f"expected allow on clean TF variables: {res_clean}"

    corpus_checked = False
    vuln_corpus = HERE / ".corpus_cache" / "p2_decl" / "vuln_terragoat_s3.tf"
    clean_corpus = HERE / ".corpus_cache" / "p2_decl" / "benign_tf_s3_variables.tf"
    if vuln_corpus.is_file() and clean_corpus.is_file():
        cv = iac.analyze_iac_artifact(vuln_corpus, use_trivy=False)
        cc = iac.analyze_iac_artifact(clean_corpus, use_trivy=False)
        assert "iac.tf.unencrypted_storage_or_public_acl" in {f["rule"] for f in cv.get("findings") or []}
        assert (cc.get("findings") or []) == [] and cc.get("decision") == "allow"
        corpus_checked = True

    return {
        "public_read_detected": True,
        "missing_sse_detected": True,
        "clean_variables_fp": 0,
        "corpus_checked": corpus_checked,
    }


def _verify_policy_profiles() -> dict[str, Any]:
    assert {"balanced", "strict", "malware-only"}.issubset(models.POLICY_PROFILES)
    assert models.finding_category("iac.container.root_user_or_latest_tag") == "hardening_advisory"
    assert models.finding_category("cicd.gha.unpinned_third_party_action") == "hardening_advisory"
    assert models.finding_category("cicd.gha.remote_script_pipe_exec") == "malware_or_exploit"

    one_med = [{"rule": "iac.tf.unencrypted_storage_or_public_acl", "severity": "medium", "message": "s3", "tool": "iac"}]
    assert uar._compute_verdict(one_med, 15.0, profile="balanced")["decision"] == "allow"
    assert uar._compute_verdict(one_med, 15.0, profile="strict")["decision"] == "warn"
    assert uar._compute_verdict(one_med, 15.0, profile="malware-only")["decision"] == "allow"

    two_advisories = [
        {"rule": "iac.container.root_user_or_latest_tag", "severity": "medium", "message": "root", "tool": "iac"},
        {"rule": "cicd.gha.unpinned_third_party_action", "severity": "medium", "message": "unpinned", "tool": "iac"},
    ]
    assert uar._compute_verdict(two_advisories, 15.0, profile="balanced")["decision"] == "warn"
    assert uar._compute_verdict(two_advisories, 15.0, profile="strict")["decision"] == "warn"
    assert uar._compute_verdict(two_advisories, 15.0, profile="malware-only")["decision"] == "allow"

    one_high = [{"rule": "cicd.gha.remote_script_pipe_exec", "severity": "high", "message": "pipe exec", "tool": "iac"}]
    for prof in ("balanced", "strict", "malware-only"):
        assert uar._compute_verdict(one_high, 15.0, profile=prof)["decision"] == "block"

    with tempfile.TemporaryDirectory(prefix="v74_prof_") as td:
        wf = Path(td) / ".github" / "workflows" / "ci.yml"
        wf.parent.mkdir(parents=True, exist_ok=True)
        wf.write_text(
            "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: someorg/unpinned-action@v1\n",
            encoding="utf-8",
        )
        r_strict = uar.auto_deep_scan(wf, budget_s=10.0, profile="strict")
        r_mal = uar.auto_deep_scan(wf, budget_s=10.0, profile="malware-only")
        assert r_strict["verdict"]["decision"] == "warn", f"strict expected warn: {r_strict['verdict']}"
        assert r_mal["verdict"]["decision"] == "allow", f"malware-only expected allow: {r_mal['verdict']}"
        mal_items = (r_mal.get("findings") or {}).get("items") or []
        advisories = [f for f in mal_items if f.get("rule") == "cicd.gha.unpinned_third_party_action"]
        assert advisories and advisories[0].get("category") == "hardening_advisory", (
            f"malware-only must preserve hardening_advisory findings: {mal_items}"
        )

    return {
        "profiles": sorted(models.POLICY_PROFILES),
        "balanced_strict_malware_only_verified": True,
        "advisory_preserved_in_malware_only": True,
    }


def main() -> int:
    report = {
        "action_yml": _verify_action_yml(),
        "mcp_installer": _verify_mcp_installer(),
        "granian_extended": _verify_granian_extended(),
        "bitmask_wire_parity": _verify_bitmask_wire_parity(),
        "terraform_iac": _verify_terraform_iac(),
        "policy_profiles": _verify_policy_profiles(),
    }
    _assert_no_pii(report, "final_report")
    print(json.dumps(report, indent=2, sort_keys=True))
    print("PASS=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
