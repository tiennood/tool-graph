"""mcp_server_stdio.py -- Zero-dependency MCP (2024-11-05) JSON-RPC 2.0 stdio server.

Implements the Model Context Protocol over newline-delimited JSON-RPC 2.0 on
`stdin`/`stdout`, exposing 32 native `tool-graph` analysis, attribution,
policy-SMT, formal-verification, topology, deep-core, PCV, Layers 10-15,
Web/URL/Network reconnaissance, IaC/CI-CD, AI/ML model, Smart Contract/EVM,
Email/Phishing Forensics, and Omni Auto-Deep tools:
  1. `scan_artifact`          -- `entrypoint.analyze`
  2. `shapley_verdict`        -- `shapley_rule_attribution.attribute_verdict_shapley`
  3. `banzhaf_verdict`        -- `banzhaf_power_index.compute_verdict_banzhaf`
  4. `explain_verdict`        -- `counterfactual_explainer.explain_verdict_counterfactual`
  5. `rule_coverage`          -- `rule_coverage_analyzer.analyze_rule_coverage`
  6. `export_dag`             -- `dag_dot_exporter.build_dag_snapshot`
  7. `verify_formal`          -- `convergence_formal_verifier.verify_all_theorems`
  8. `coalition_core`         -- `verdict_coalition_core.analyze_verdict_core`
  9. `policy_equiv`           -- `policy_z3_equivalence.prove_policy_equivalence`
 10. `synth_policy`           -- `policy_z3_synthesizer.synthesize_minimal_policy`
 11. `dag_mincut`             -- `dag_min_cut_analyzer.analyze_domain_resilience`
 12. `dag_dominators`         -- `dag_dominator_tree.analyze_domain_dominators`
 13. `scan_deep`              -- `deep_budget_orchestrator.run_deep_scan`
 14. `apk_core_inspect`       -- `apk_native_so_analyzer.analyze_apk_deep_core`
 15. `apkid_detect`           -- `apkid_layer_adapter.run_apkid_layer`
 16. `magika_verify`          -- `magika_content_verifier.verify_content_magika`
 17. `scan_container_oci`     -- `oci_container_layer_scanner.scan_oci_container`
 18. `scan_package_ecosystem` -- `package_ecosystem_deep_scanner.scan_package`
 19. `auto_deep_scan`         -- `universal_artifact_router.auto_deep_scan`
 20. `prove_verdict_pcv`      -- `policy_proof_carrying_verdict.build_pcv`
 21. `unpack_ram_blobs`       -- `runtime_memory_unpacker.carve_unpacked_blobs`
 22. `deobf_unicorn_z3`       -- `native_unicorn_z3_deobf.analyze_deobf_stub`
 23. `analyze_kernel_pcap`    -- `kernel_pcap_trace_analyzer.analyze_kernel_or_pcap`
 24. `devirt_vm_handlers`     -- `vm_handler_devirt_analyzer.analyze_file_vm_devirt`
 25. `rewb_web_scan`          -- `web_url_surface_analyzer.inspect_url`
 26. `rewb_net_recon`         -- `ip_domain_recon_analyzer.analyze_network_target`
 27. `rewb_iac_scan`          -- `iac_cicd_supplychain_analyzer.analyze_iac_artifact`
 28. `rewb_ml_scan`           -- `ml_model_supplychain_analyzer.analyze_ml_model_artifact`
 29. `rewb_evm_scan`          -- `smart_contract_evm_analyzer.analyze_evm_artifact`
 30. `rewb_auto_deep`         -- `universal_artifact_router.auto_deep_scan`
 31. `rewb_email_scan`        -- `email_phishing_forensics.analyze_email_artifact`

Pure Python standard library + lazy repo module imports only. Zero PII,
zero hardcoded TOOL_P90 floats, zero hand-tuned weights.

    python mcp_server_stdio.py [--self-check]
"""
from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path
from typing import Any, TextIO

from .. import __version__
from ..core._paths import TOOLGRAPH_ROOT

__all__ = [
    "MCP_PROTOCOL_VERSION",
    "SERVER_NAME",
    "SERVER_VERSION",
    "TOOL_DEFINITIONS",
    "handle_jsonrpc_message",
    "main",
    "serve_stdio",
]

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "tool-graph"
SERVER_VERSION = __version__

ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "scan_artifact",
        "description": "Analyze a local file with tool-graph and return its typed verdict envelope.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the artifact file to analyze."},
                "ask": {"type": "string", "description": "Optional natural-language analysis goal."},
                "budget_s": {"type": "number", "description": "Optional empirical p90 latency budget in seconds."},
                "approve": {"type": "boolean", "description": "Approve heavy_static tools if required."},
                "autonomous": {"type": "boolean", "description": "Enable autonomous bandit/macro mode."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "shapley_verdict",
        "description": "Compute exact cooperative-game-theory Shapley value attribution for a verdict envelope.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "envelope": {"type": "object", "description": "Scan verdict envelope produced by scan_artifact."},
                "path": {"type": "string", "description": "Optional artifact path to scan when envelope is omitted."},
                "block_high": {"type": "integer", "minimum": 1},
                "warn_medium": {"type": "integer", "minimum": 1},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "banzhaf_verdict",
        "description": "Compute exact rational Penrose-Banzhaf power index attribution for a verdict envelope.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "envelope": {"type": "object", "description": "Scan verdict envelope produced by scan_artifact."},
                "path": {"type": "string", "description": "Optional artifact path to scan when envelope is omitted."},
                "block_high": {"type": "integer", "minimum": 1},
                "warn_medium": {"type": "integer", "minimum": 1},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "explain_verdict",
        "description": "Generate a proof-carrying counterfactual explanation for a scan verdict.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "result": {"type": "object", "description": "Scan verdict envelope."},
                "envelope": {"type": "object", "description": "Alias for result."},
                "path": {"type": "string", "description": "Optional artifact path to scan when result is omitted."},
                "include_runner_ups": {"type": "boolean", "default": True},
                "max_runner_ups": {"type": "integer", "minimum": 0, "default": 3},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "rule_coverage",
        "description": "Analyze static MITRE ATT&CK and kill-chain rule coverage across the repository.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_z3": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "export_dag",
        "description": "Build a deterministic JSON snapshot of the live 126-tool DAG topology and empirical costs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain_filter": {"type": "string", "description": "Optional semantic domain filter (e.g. pe, elf)."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_formal",
        "description": "Run Z3 SMT formal verification over Stage 1-3 convergent kill-chain theorems.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_live_lattice": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "coalition_core",
        "description": "Compute cooperative-game-theory coalition core and minimal winning coalitions for a verdict.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "envelope": {"type": "object", "description": "Scan verdict envelope."},
                "path": {"type": "string", "description": "Optional artifact path to scan when envelope is omitted."},
                "block_high": {"type": "integer", "minimum": 1},
                "warn_medium": {"type": "integer", "minimum": 1},
                "max_enumerate": {"type": "integer", "minimum": 1, "default": 64},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "policy_equiv",
        "description": "Prove Z3 SMT equivalence or subsumption between two Policy-as-Code definitions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_a": {"description": "First policy dict or TOML/JSON path."},
                "policy_b": {"description": "Second policy dict or TOML/JSON path."},
            },
            "required": ["policy_a", "policy_b"],
            "additionalProperties": False,
        },
    },
    {
        "name": "synth_policy",
        "description": "Synthesize a minimal Z3-verified Policy-as-Code from must_block and must_allow envelopes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "must_block": {"type": "array", "items": {"type": "object"}},
                "must_allow": {"type": "array", "items": {"type": "object"}},
                "policy_name": {"type": "string", "default": "synthesized"},
            },
            "required": ["must_block", "must_allow"],
            "additionalProperties": False,
        },
    },
    {
        "name": "dag_mincut",
        "description": "Compute exact vertex min-cut resilience for a semantic domain in the live tool-graph DAG.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "default": "pe"},
                "sink": {"type": "string", "default": "evaluate_verdict"},
                "include_slow": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "dag_dominators",
        "description": "Compute the exact Lengauer-Tarjan dominator tree for a semantic domain in the live DAG.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "default": "pe"},
                "sink": {"type": "string", "default": "evaluate_verdict"},
                "include_slow": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_deep",
        "description": "Run budget-bounded multi-layer deep recursive analysis on a local artifact.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the artifact file to deep-scan."},
                "budget_s": {"type": "number", "default": 10.0, "description": "Wall-clock budget in seconds."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "apk_core_inspect",
        "description": "Inspect Android APK native .so libraries, DEX bytecode, and optional YARA-X rules.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the .apk file."},
                "use_yarax": {"type": "boolean", "default": True},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "apkid_detect",
        "description": "Detect Android APK packers, compilers, obfuscators, and anti-VM/anti-debug via APKiD.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the .apk file."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "magika_verify",
        "description": "Verify true content type vs file extension using Google Magika deep-learning classification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the file to verify."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_container_oci",
        "description": "Audit Docker save / OCI Image Layout .tar archives for root config, SUID, and layer threats.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the OCI/Docker .tar image archive."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_package_ecosystem",
        "description": "Audit .whl, .nupkg, .vsix, .crx (CRX2/CRX3), or .jar supply-chain packages safely.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the package archive."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "auto_deep_scan",
        "description": "Auto-classify any artifact (file, archive, container, or directory) and run deep triage.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the artifact or directory to deep-scan."},
                "budget_s": {"type": "number", "default": 15.0, "description": "Wall-clock budget in seconds."},
                "sign_pack": {"type": "boolean", "default": False, "description": "Emit signed evidence pack."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "prove_verdict_pcv",
        "description": "Build a Proof-Carrying Verdict (PCV) combining Z3 proof, Shapley/Banzhaf, and Merkle root.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "report": {"type": "object", "description": "Deep or standard scan report/envelope object."},
                "artifact_path": {"type": "string", "description": "Optional artifact path for basename/hash."},
            },
            "required": ["report"],
            "additionalProperties": False,
        },
    },
    {
        "name": "unpack_ram_blobs",
        "description": "Carve decrypted in-memory DEX/ELF payloads from a memory dump file or hex buffer and re-analyze carved ELFs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Optional path to a local memory dump file."},
                "data_hex": {"type": "string", "description": "Optional hex-encoded memory dump bytes."},
                "artifact_name": {"type": "string", "default": "memdump.bin"},
                "max_blobs": {"type": "integer", "minimum": 1, "default": 32},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "deobf_unicorn_z3",
        "description": "Micro-emulate ARM64/x86_64 decryptor stubs via Unicorn and prove opaque predicates via Z3 BitVec.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code_hex": {"type": "string", "default": "", "description": "Hex-encoded native stub instructions."},
                "data_hex": {"type": "string", "default": "", "description": "Hex-encoded encrypted data buffer."},
                "arch": {"type": "string", "enum": ["arm64", "x86_64"], "default": "arm64"},
                "predicate_kinds": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional opaque predicate kinds to verify with Z3 BitVec.",
                },
                "max_insns": {"type": "integer", "minimum": 1, "default": 512},
                "timeout_us": {"type": "integer", "minimum": 1000, "default": 50000},
                "artifact_name": {"type": "string", "default": "stub.bin"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "analyze_kernel_pcap",
        "description": "Analyze a classic PCAP capture or Linux/Android strace syscall log for C2 beacons and raw exec/ptrace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a .pcap capture or strace log file."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "devirt_vm_handlers",
        "description": "Detect VM handler dispatch loops and lift stack-VM bytecode into Z3 BitVec from an ELF/PE/.so file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to native ELF/PE/.so binary."},
                "arch": {"type": "string", "enum": ["auto", "arm64", "x86_64"], "default": "auto"},
                "max_insns": {"type": "integer", "minimum": 1, "default": 4096},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rewb_web_scan",
        "description": "Inspect a web URL lexically (homographs, punycode, redirects, data/js URIs) with optional bounded read-only HTTP/TLS inspection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target HTTP/HTTPS or URI string to inspect."},
                "live_fetch": {"type": "boolean", "default": False, "description": "Opt-in bounded read-only HTTP/TLS fetch (offline by default)."},
                "timeout_s": {"type": "number", "minimum": 1, "default": 5},
                "max_bytes": {"type": "integer", "minimum": 1, "default": 262144},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rewb_net_recon",
        "description": "Classify and audit an IPv4, IPv6, domain, or URL target for DNS tunneling/DGA, fast-flux, missing SPF/DMARC, and C2 scope.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IPv4, IPv6, domain name, or URL target."},
                "records": {"type": "object", "description": "Optional offline DNS record fixture ({A, AAAA, MX, TXT, ttl})."},
                "live_probe": {"type": "boolean", "default": False, "description": "Opt-in bounded live DNS/TLS probe (offline by default)."},
                "timeout_s": {"type": "number", "minimum": 1, "default": 3},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rewb_iac_scan",
        "description": "Audit a Dockerfile, Kubernetes manifest, Terraform HCL, or GitHub Actions workflow for IaC/CI-CD supply-chain risks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to IaC/CI-CD file on disk."},
                "use_trivy": {"type": "boolean", "default": False, "description": "Opt-in Trivy config misconfiguration probe (offline by default)."},
                "timeout_s": {"type": "number", "minimum": 1, "default": 15},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rewb_ml_scan",
        "description": "Zero-execution static supply-chain audit of AI/ML model artifacts (PyTorch, Pickle, GGUF, ONNX, Safetensors).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to AI/ML model artifact on disk."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rewb_evm_scan",
        "description": "Static security audit of Solidity (.sol), Vyper (.vy), and EVM bytecode (.evm) smart contracts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to Solidity, Vyper, or EVM bytecode file on disk."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rewb_auto_deep",
        "description": "Omni-artifact zero-config auto-deep scanner routing any URL, domain, IP, file, or directory across all layers.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target file path, directory, URL, domain, or IP."},
                "budget_s": {"type": "number", "minimum": 1, "default": 15},
                "sign_pack": {"type": "boolean", "default": False},
                "live_network": {"type": "boolean", "default": False, "description": "Opt-in live network probing (offline by default)."},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rewb_email_scan",
        "description": "Offline RFC 5322 email (.eml) and MIME web archive (.mht/.mhtml) phishing forensics audit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to .eml, .mht, or .mhtml file on disk."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rewb_datalog_poc",
        "description": "Multi-hop Z3 Datalog proof-chain reasoner, root-cause dominator cut solver, and non-destructive Python PoC regression verifier generator.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target artifact path on disk to reason over and generate PoC verifiers."},
                "path": {"type": "string", "description": "Optional alias for target artifact path on disk."},
                "report": {"type": "object", "description": "Optional pre-computed scan or relational fact report dict (alternative to target)."},
                "budget_s": {"type": "number", "minimum": 0.1, "default": 15, "description": "Analysis budget in seconds."},
                "profile": {
                    "type": "string",
                    "enum": ["balanced", "strict", "malware-only"],
                    "default": "balanced",
                    "description": "Verdict policy profile.",
                },
                "write_dir": {
                    "type": "string",
                    "description": "Optional directory to write proof_trace.json, reproducer_<idx>.py, and domain_companion files.",
                },
            },
            "additionalProperties": False,
        },
    },
]

_TOOL_NAMES: frozenset[str] = frozenset(t["name"] for t in TOOL_DEFINITIONS)


def _ok_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err_response(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _resolve_envelope(args: dict[str, Any], *, primary_key: str = "envelope") -> dict[str, Any]:
    env = args.get(primary_key)
    if env is None and primary_key != "envelope":
        env = args.get("envelope")
    if isinstance(env, dict):
        return env
    path = args.get("path")
    if isinstance(path, str) and path.strip():
        import scan_driver  # noqa: PLC0415

        return scan_driver.analyze(path)
    raise ValueError(f"missing required object '{primary_key}' or string 'path'")


def _dispatch_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "scan_artifact":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("scan_artifact requires non-empty string 'path'")
        import scan_driver  # noqa: PLC0415

        budget = args.get("budget_s")
        return scan_driver.analyze(
            path,
            ask=args.get("ask") if isinstance(args.get("ask"), str) else None,
            budget_s=float(budget) if budget is not None else None,
            approve=bool(args.get("approve", False)),
            autonomous=bool(args.get("autonomous", False)),
        )

    if name == "shapley_verdict":
        import shapley_rule_attribution  # noqa: PLC0415

        env = _resolve_envelope(args, primary_key="envelope")
        bh = args.get("block_high")
        wm = args.get("warn_medium")
        return shapley_rule_attribution.attribute_verdict_shapley(
            env,
            block_high=int(bh) if bh is not None else None,
            warn_medium=int(wm) if wm is not None else None,
        )

    if name == "banzhaf_verdict":
        import banzhaf_power_index  # noqa: PLC0415

        env = _resolve_envelope(args, primary_key="envelope")
        bh = args.get("block_high")
        wm = args.get("warn_medium")
        return banzhaf_power_index.compute_verdict_banzhaf(
            env,
            block_high=int(bh) if bh is not None else None,
            warn_medium=int(wm) if wm is not None else None,
        )

    if name == "explain_verdict":
        import counterfactual_explainer  # noqa: PLC0415

        env = _resolve_envelope(args, primary_key="result")
        return counterfactual_explainer.explain_verdict_counterfactual(
            env,
            include_runner_ups=bool(args.get("include_runner_ups", True)),
            max_runner_ups=int(args.get("max_runner_ups", 3)),
        )

    if name == "rule_coverage":
        import rule_coverage_analyzer  # noqa: PLC0415

        return rule_coverage_analyzer.analyze_rule_coverage(
            include_z3=bool(args.get("include_z3", False)),
        )

    if name == "export_dag":
        import dag_dot_exporter  # noqa: PLC0415

        dom = args.get("domain_filter")
        if dom is not None and not isinstance(dom, str):
            raise ValueError("domain_filter must be a string or null")
        return dag_dot_exporter.build_dag_snapshot(domain_filter=dom.strip() if dom and dom.strip() else None)

    if name == "verify_formal":
        import convergence_formal_verifier  # noqa: PLC0415

        return convergence_formal_verifier.verify_all_theorems(
            include_live_lattice=bool(args.get("include_live_lattice", True)),
        )

    if name == "coalition_core":
        import verdict_coalition_core  # noqa: PLC0415

        env = _resolve_envelope(args, primary_key="envelope")
        bh = args.get("block_high")
        wm = args.get("warn_medium")
        return verdict_coalition_core.analyze_verdict_core(
            env,
            block_high=int(bh) if bh is not None else None,
            warn_medium=int(wm) if wm is not None else None,
            max_enumerate=int(args.get("max_enumerate", 64)),
        )

    if name == "policy_equiv":
        import policy_z3_equivalence  # noqa: PLC0415

        policy_a = args.get("policy_a")
        policy_b = args.get("policy_b")
        if not isinstance(policy_a, (dict, str)) or not isinstance(policy_b, (dict, str)):
            raise ValueError("policy_equiv requires 'policy_a' and 'policy_b' as dict or path string")
        return policy_z3_equivalence.prove_policy_equivalence(policy_a, policy_b)

    if name == "synth_policy":
        import policy_z3_synthesizer  # noqa: PLC0415

        must_block = args.get("must_block")
        must_allow = args.get("must_allow")
        if not isinstance(must_block, list) or not isinstance(must_allow, list):
            raise ValueError("synth_policy requires list 'must_block' and list 'must_allow'")
        return policy_z3_synthesizer.synthesize_minimal_policy(
            must_block,
            must_allow,
            policy_name=str(args.get("policy_name", "synthesized")),
        )

    if name == "dag_mincut":
        import dag_min_cut_analyzer  # noqa: PLC0415

        return dag_min_cut_analyzer.analyze_domain_resilience(
            domain=str(args.get("domain", "pe")),
            sink=str(args.get("sink", "evaluate_verdict")),
            include_slow=bool(args.get("include_slow", True)),
        )

    if name == "dag_dominators":
        import dag_dominator_tree  # noqa: PLC0415

        return dag_dominator_tree.analyze_domain_dominators(
            domain=str(args.get("domain", "pe")),
            sink=str(args.get("sink", "evaluate_verdict")),
            include_slow=bool(args.get("include_slow", True)),
        )

    if name == "scan_deep":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("scan_deep requires non-empty string 'path'")
        import deep_budget_orchestrator  # noqa: PLC0415

        budget = args.get("budget_s")
        return deep_budget_orchestrator.run_deep_scan(
            path,
            budget_s=float(budget) if budget is not None else 10.0,
        )

    if name == "apk_core_inspect":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("apk_core_inspect requires non-empty string 'path'")
        import apk_native_so_analyzer  # noqa: PLC0415

        use_yx = args.get("use_yarax", args.get("run_yarax", True))
        return apk_native_so_analyzer.analyze_apk_deep_core(path, run_yarax=bool(use_yx))

    if name == "apkid_detect":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("apkid_detect requires non-empty string 'path'")
        import apkid_layer_adapter  # noqa: PLC0415

        return apkid_layer_adapter.run_apkid_layer(path)

    if name == "magika_verify":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("magika_verify requires non-empty string 'path'")
        import magika_content_verifier  # noqa: PLC0415

        return magika_content_verifier.verify_content_magika(path)

    if name == "scan_container_oci":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("scan_container_oci requires non-empty string 'path'")
        import oci_container_layer_scanner  # noqa: PLC0415

        return oci_container_layer_scanner.scan_oci_container(path)

    if name == "scan_package_ecosystem":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("scan_package_ecosystem requires non-empty string 'path'")
        import package_ecosystem_deep_scanner  # noqa: PLC0415

        return package_ecosystem_deep_scanner.scan_package(path)

    if name == "auto_deep_scan":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("auto_deep_scan requires non-empty string 'path'")
        import universal_artifact_router  # noqa: PLC0415

        budget = args.get("budget_s")
        return universal_artifact_router.auto_deep_scan(
            path,
            budget_s=float(budget) if budget is not None else 15.0,
            sign_pack=bool(args.get("sign_pack", False)),
        )

    if name == "prove_verdict_pcv":
        report = args.get("report")
        if not isinstance(report, dict):
            raise ValueError("prove_verdict_pcv requires object 'report'")
        import policy_proof_carrying_verdict  # noqa: PLC0415

        ap = args.get("artifact_path")
        return policy_proof_carrying_verdict.build_pcv(
            report,
            artifact_path=str(ap) if isinstance(ap, str) and ap.strip() else None,
        )

    if name == "unpack_ram_blobs":
        import runtime_memory_unpacker  # noqa: PLC0415

        path = args.get("path")
        data_hex = args.get("data_hex")
        if isinstance(path, str) and path.strip():
            p = Path(path)
            if not p.is_file():
                raise ValueError(f"unpack_ram_blobs file not found: {p.name}")
            raw = p.read_bytes()
            aname = str(args.get("artifact_name") or p.name)
        elif isinstance(data_hex, str):
            raw = bytes.fromhex(data_hex.strip())
            aname = str(args.get("artifact_name") or "memdump.bin")
        else:
            raise ValueError("unpack_ram_blobs requires string 'path' or 'data_hex'")
        return runtime_memory_unpacker.carve_unpacked_blobs(
            raw,
            artifact_name=aname,
            max_blobs=int(args.get("max_blobs", 32)),
        )

    if name == "deobf_unicorn_z3":
        import native_unicorn_z3_deobf  # noqa: PLC0415

        code_hex = str(args.get("code_hex") or "").strip()
        data_hex = str(args.get("data_hex") or "").strip()
        predicates = args.get("predicate_kinds") or []
        if not isinstance(predicates, list):
            raise ValueError("deobf_unicorn_z3 'predicate_kinds' must be a list of strings")
        if not code_hex and not predicates:
            raise ValueError("deobf_unicorn_z3 requires non-empty 'code_hex' or 'predicate_kinds'")
        return native_unicorn_z3_deobf.analyze_deobf_stub(
            bytes.fromhex(code_hex) if code_hex else b"",
            bytes.fromhex(data_hex) if data_hex else b"",
            arch=str(args.get("arch", "arm64")),
            predicate_kinds=[str(k) for k in predicates],
            max_insns=int(args.get("max_insns", 512)),
            timeout_us=int(args.get("timeout_us", 50000)),
            artifact_name=str(args.get("artifact_name", "stub.bin")),
        )

    if name == "analyze_kernel_pcap":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("analyze_kernel_pcap requires non-empty string 'path'")
        import kernel_pcap_trace_analyzer  # noqa: PLC0415

        return kernel_pcap_trace_analyzer.analyze_kernel_or_pcap(path)

    if name == "devirt_vm_handlers":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("devirt_vm_handlers requires non-empty string 'path'")
        import vm_handler_devirt_analyzer  # noqa: PLC0415

        return vm_handler_devirt_analyzer.analyze_file_vm_devirt(
            path,
            arch=str(args.get("arch", "auto")),
            max_insns=int(args.get("max_insns", 4096)),
        )

    if name == "rewb_web_scan":
        url = args.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("rewb_web_scan requires non-empty string 'url'")
        import web_url_surface_analyzer  # noqa: PLC0415

        return web_url_surface_analyzer.inspect_url(
            url,
            live_fetch=bool(args.get("live_fetch", False)),
            timeout_s=float(args.get("timeout_s", 5)),
            max_bytes=int(args.get("max_bytes", 262144)),
        )

    if name == "rewb_net_recon":
        target = args.get("target")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("rewb_net_recon requires non-empty string 'target'")
        records = args.get("records")
        if records is not None and not isinstance(records, dict):
            raise ValueError("rewb_net_recon 'records' must be an object when provided")
        import ip_domain_recon_analyzer  # noqa: PLC0415

        return ip_domain_recon_analyzer.analyze_network_target(
            target,
            records=records,
            live_probe=bool(args.get("live_probe", False)),
            timeout_s=float(args.get("timeout_s", 3)),
        )

    if name == "rewb_iac_scan":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("rewb_iac_scan requires non-empty string 'path'")
        import iac_cicd_supplychain_analyzer  # noqa: PLC0415

        return iac_cicd_supplychain_analyzer.analyze_iac_artifact(
            path,
            use_trivy=bool(args.get("use_trivy", False)),
            timeout_s=float(args.get("timeout_s", 15)),
        )

    if name == "rewb_ml_scan":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("rewb_ml_scan requires non-empty string 'path'")
        import ml_model_supplychain_analyzer  # noqa: PLC0415

        return ml_model_supplychain_analyzer.analyze_ml_model_artifact(path)

    if name == "rewb_evm_scan":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("rewb_evm_scan requires non-empty string 'path'")
        import smart_contract_evm_analyzer  # noqa: PLC0415

        return smart_contract_evm_analyzer.analyze_evm_artifact(path)

    if name == "rewb_auto_deep":
        target = args.get("target")
        if not isinstance(target, str) or not target.strip():
            raise ValueError("rewb_auto_deep requires non-empty string 'target'")
        import universal_artifact_router  # noqa: PLC0415

        return universal_artifact_router.auto_deep_scan(
            target,
            budget_s=float(args.get("budget_s", 15)),
            sign_pack=bool(args.get("sign_pack", False)),
            live_network=bool(args.get("live_network", False)),
        )

    if name == "rewb_email_scan":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ValueError("rewb_email_scan requires non-empty string 'path'")
        import email_phishing_forensics  # noqa: PLC0415

        return email_phishing_forensics.analyze_email_artifact(path)

    if name == "rewb_datalog_poc":
        report_arg = args.get("report")
        target_arg = args.get("target") or args.get("path")
        if report_arg is not None:
            if not isinstance(report_arg, dict):
                raise ValueError("rewb_datalog_poc 'report' must be an object when provided")
            subject: str | dict[str, Any] = report_arg
        elif isinstance(target_arg, str) and target_arg.strip():
            subject = target_arg.strip()
        else:
            raise ValueError("rewb_datalog_poc requires non-empty string 'target' (or 'path') or object 'report'")
        budget_s = float(args.get("budget_s", 15.0))
        if budget_s <= 0:
            raise ValueError("rewb_datalog_poc 'budget_s' must be > 0")
        profile = str(args.get("profile", "balanced"))
        write_dir = args.get("write_dir")
        if write_dir is not None and (not isinstance(write_dir, str) or not write_dir.strip()):
            raise ValueError("rewb_datalog_poc 'write_dir' must be a non-empty string when provided")
        import datalog_poc_reasoner  # noqa: PLC0415

        poc_out = datalog_poc_reasoner.reason_and_generate_poc(
            subject,
            budget_s=budget_s,
            profile=profile,
        )
        if isinstance(write_dir, str) and write_dir.strip():
            poc_out["written_bundle"] = datalog_poc_reasoner.write_poc_bundle(poc_out, write_dir.strip())
        return poc_out

    raise KeyError(name)


def handle_jsonrpc_message(msg: Any) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 message and return a response dict or None."""
    if not isinstance(msg, dict):
        return _err_response(None, ERR_INVALID_REQUEST, "Invalid Request: expected JSON object")

    req_id = msg.get("id")
    has_id = "id" in msg
    method = msg.get("method")
    if msg.get("jsonrpc") != "2.0" or not isinstance(method, str) or not method:
        return _err_response(req_id, ERR_INVALID_REQUEST, "Invalid Request: missing jsonrpc='2.0' or method")

    if method in ("notifications/initialized", "notifications/cancelled") or (
        not has_id and method.startswith("notifications/")
    ):
        return None

    if method == "initialize":
        return _ok_response(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    if method == "ping":
        return _ok_response(req_id, {})

    if method == "tools/list":
        return _ok_response(req_id, {"tools": list(TOOL_DEFINITIONS)})

    if method == "tools/call":
        params = msg.get("params")
        if not isinstance(params, dict):
            return _err_response(req_id, ERR_INVALID_PARAMS, "Invalid params: expected object")
        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool_name, str) or tool_name not in _TOOL_NAMES:
            return _err_response(req_id, ERR_INVALID_PARAMS, f"Unknown tool: {tool_name!r}")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _err_response(req_id, ERR_INVALID_PARAMS, "Invalid params: 'arguments' must be an object")
        try:
            payload = _dispatch_tool(tool_name, arguments)
        except (ValueError, TypeError) as exc:
            return _err_response(req_id, ERR_INVALID_PARAMS, str(exc))
        except Exception as exc:  # noqa: BLE001
            return _err_response(req_id, ERR_INTERNAL, f"{type(exc).__name__}: {exc}")

        return _ok_response(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, default=str)}],
                "structuredContent": payload,
                "isError": False,
            },
        )

    if not has_id:
        return None
    return _err_response(req_id, ERR_METHOD_NOT_FOUND, f"Method not found: {method!r}")


def serve_stdio(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    """Serve newline-delimited JSON-RPC 2.0 MCP frames from stdin to stdout until EOF."""
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = _err_response(None, ERR_PARSE, f"Parse error: {exc}")
        else:
            resp = handle_jsonrpc_message(msg)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False, default=str) + "\n")
            out_stream.flush()
    return 0


def _run_self_check() -> int:
    init_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    if not init_resp or init_resp["result"]["protocolVersion"] != MCP_PROTOCOL_VERSION:
        raise AssertionError(f"bad initialize response: {init_resp}")
    if handle_jsonrpc_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is not None:
        raise AssertionError("notifications/initialized must return None")
    ping_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    if not ping_resp or ping_resp.get("result") != {}:
        raise AssertionError(f"bad ping response: {ping_resp}")
    list_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    if not list_resp or len(list_resp["result"]["tools"]) != 32:
        raise AssertionError(f"expected 32 tools, got: {list_resp}")

    sample_env = {
        "verdict": {"decision": "block", "reasons": ["pe.injection"]},
        "findings": [
            {"rule": "pe.injection", "severity": "high", "message": "injection"},
            {"rule": "pe.info", "severity": "info", "message": "info"},
        ],
        "execution": {"plan_status": "ok", "steps": ["mmap_pe_imports"], "predicted_p90_s": 0.001, "budget_s": 10.0},
        "route": {"domain": "pe", "goals": ["(VerdictDoc, artifact)"]},
    }
    sh_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "shapley_verdict", "arguments": {"envelope": sample_env}}}
    )
    if not sh_resp or sh_resp["result"]["isError"] is not False:
        raise AssertionError(f"shapley_verdict failed: {sh_resp}")
    bz_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "banzhaf_verdict", "arguments": {"envelope": sample_env}}}
    )
    if not bz_resp or bz_resp["result"]["isError"] is not False:
        raise AssertionError(f"banzhaf_verdict failed: {bz_resp}")
    ram_resp = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 50, "method": "tools/call", "params": {"name": "unpack_ram_blobs", "arguments": {"data_hex": "00010203"}}}
    )
    if not ram_resp or ram_resp["result"]["isError"] is not False:
        raise AssertionError(f"unpack_ram_blobs failed: {ram_resp}")
    deobf_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {"name": "deobf_unicorn_z3", "arguments": {"predicate_kinds": ["consecutive_product_even"]}},
        }
    )
    if not deobf_resp or deobf_resp["result"]["isError"] is not False:
        raise AssertionError(f"deobf_unicorn_z3 failed: {deobf_resp}")
    web_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 52,
            "method": "tools/call",
            "params": {
                "name": "rewb_web_scan",
                "arguments": {"url": "https://xn--pple-43d.com/login", "live_fetch": False},
            },
        }
    )
    if not web_resp or web_resp["result"]["isError"] is not False:
        raise AssertionError(f"rewb_web_scan failed: {web_resp}")
    net_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 53,
            "method": "tools/call",
            "params": {
                "name": "rewb_net_recon",
                "arguments": {"target": "example.org", "live_probe": False},
            },
        }
    )
    if not net_resp or net_resp["result"]["isError"] is not False:
        raise AssertionError(f"rewb_net_recon failed: {net_resp}")
    iac_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 54,
            "method": "tools/call",
            "params": {
                "name": "rewb_iac_scan",
                "arguments": {"path": str(TOOLGRAPH_ROOT / "Dockerfile"), "use_trivy": False},
            },
        }
    )
    if not iac_resp or iac_resp["result"]["isError"] is not False:
        raise AssertionError(f"rewb_iac_scan failed: {iac_resp}")
    ml_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 55,
            "method": "tools/call",
            "params": {
                "name": "rewb_ml_scan",
                "arguments": {"path": str(TOOLGRAPH_ROOT / "pyproject.toml")},
            },
        }
    )
    if not ml_resp or ml_resp["result"]["isError"] is not False:
        raise AssertionError(f"rewb_ml_scan failed: {ml_resp}")
    evm_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 56,
            "method": "tools/call",
            "params": {
                "name": "rewb_evm_scan",
                "arguments": {"path": str(TOOLGRAPH_ROOT / "pyproject.toml")},
            },
        }
    )
    if not evm_resp or evm_resp["result"]["isError"] is not False:
        raise AssertionError(f"rewb_evm_scan failed: {evm_resp}")
    auto_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 57,
            "method": "tools/call",
            "params": {
                "name": "rewb_auto_deep",
                "arguments": {"target": "https://xn--pple-43d.com/login", "live_network": False},
            },
        }
    )
    if not auto_resp or auto_resp["result"]["isError"] is not False:
        raise AssertionError(f"rewb_auto_deep failed: {auto_resp}")
    email_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 58,
            "method": "tools/call",
            "params": {
                "name": "rewb_email_scan",
                "arguments": {"path": str(TOOLGRAPH_ROOT / "pyproject.toml")},
            },
        }
    )
    if not email_resp or email_resp["result"]["isError"] is not False:
        raise AssertionError(f"rewb_email_scan failed: {email_resp}")
    poc_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 59,
            "method": "tools/call",
            "params": {
                "name": "rewb_datalog_poc",
                "arguments": {
                    "report": {
                        "root_entity": "outer.zip",
                        "contains": [["outer.zip", "app.apk"], ["app.apk", "evil.so"]],
                        "finding_on": [["evil.so", "elf.rwx_segment", "high", "native_elf"]],
                    },
                    "profile": "balanced",
                },
            },
        }
    )
    if (
        not poc_resp
        or poc_resp["result"]["isError"] is not False
        or poc_resp["result"]["structuredContent"].get("engine") != "z3-datalog"
        or poc_resp["result"]["structuredContent"].get("parity_verified") is not True
    ):
        raise AssertionError(f"rewb_datalog_poc failed: {poc_resp}")

    bad_method = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 6, "method": "unknown/method"})
    if not bad_method or bad_method["error"]["code"] != ERR_METHOD_NOT_FOUND:
        raise AssertionError(f"expected -32601: {bad_method}")
    bad_tool = handle_jsonrpc_message(
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "no_such_tool"}}
    )
    if not bad_tool or bad_tool["error"]["code"] != ERR_INVALID_PARAMS:
        raise AssertionError(f"expected -32602: {bad_tool}")

    in_buf = io.StringIO(
        '{"jsonrpc":"2.0","id":10,"method":"ping"}\n'
        '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        '{bad json\n'
    )
    out_buf = io.StringIO()
    serve_stdio(in_buf, out_buf)
    frames = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
    if len(frames) != 2 or frames[0]["id"] != 10 or frames[1]["error"]["code"] != ERR_PARSE:
        raise AssertionError(f"bad stdio frames: {frames}")

    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "protocol": MCP_PROTOCOL_VERSION,
                "tools": len(TOOL_DEFINITIONS),
                "stdio_frames": len(frames),
            },
            ensure_ascii=False,
        )
        + "\n"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MCP (2024-11-05) JSON-RPC 2.0 stdio server for tool-graph.")
    parser.add_argument("--self-check", action="store_true", help="Run offline JSON-RPC & stdio self-check and exit.")
    opts = parser.parse_args(argv)
    if opts.self_check:
        return _run_self_check()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
