"""openapi_spec.py -- Zero-dependency OpenAPI 3.1.0 specification generator for `warm_daemon`.

Pure Python stdlib (`argparse`, `json`, `typing`) emitting a complete, valid
OpenAPI 3.1.0 JSON document covering every `warm_daemon` HTTP/1.1 Keep-Alive
endpoint, `bearerAuth` HTTP security scheme, request/response schemas, and
loopback server metadata in <0.5ms.

CLI:
    python openapi_spec.py
    python openapi_spec.py --version 1.2.0 --server-url http://127.0.0.1:8765
"""
import argparse
import json
from typing import Any

if not __package__:  # Running this file directly, without the root shim.
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from toolgraph_sec import __version__

OPENAPI_VERSION = "3.1.0"
DEFAULT_API_VERSION = __version__
DEFAULT_SERVER_URL = "http://127.0.0.1:8765"

_AUTH_REQUIRED: list[dict[str, list[str]]] = [{"bearerAuth": []}]
_PUBLIC: list[dict[str, list[str]]] = []


def _json_content(schema_ref_or_obj: dict[str, Any]) -> dict[str, Any]:
    return {"application/json": {"schema": schema_ref_or_obj}}


def _ref(name: str) -> dict[str, str]:
    return {"$ref": f"#/components/schemas/{name}"}


def _auth_responses(ok_desc: str, ok_content: dict[str, Any]) -> dict[str, Any]:
    return {
        "200": {"description": ok_desc, "content": ok_content},
        "400": {"description": "Invalid request payload", "content": _json_content(_ref("ErrorResponse"))},
        "401": {"description": "Missing or invalid Bearer token", "content": _json_content(_ref("ErrorResponse"))},
    }


def _build_schemas() -> dict[str, Any]:
    return {
        "ErrorResponse": {
            "type": "object",
            "required": ["error"],
            "properties": {"error": {"type": "string"}},
        },
        "HealthResponse": {
            "type": "object",
            "required": ["ok", "pid", "tools", "uptime_s"],
            "properties": {
                "ok": {"type": "boolean"},
                "pid": {"type": "integer"},
                "tools": {"type": "integer"},
                "prewarmed": {"type": "object", "additionalProperties": {"type": "boolean"}},
                "uptime_s": {"type": "number"},
            },
        },
        "ScanRequest": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "Local file path to analyze"},
                "ask": {"type": ["string", "null"], "description": "Optional natural-language analysis goal"},
                "budget_s": {"type": ["number", "null"], "description": "Optional wall-clock budget in seconds"},
                "approve": {"type": "boolean", "default": False},
                "autonomous": {"type": "boolean", "default": False},
                "defer_persist": {"type": "boolean", "default": True},
                "parallel_waves": {"type": "boolean", "default": True},
                "solver": {"type": ["string", "null"], "enum": ["hypergraph", "astar", "best_first", None]},
            },
        },
        "Finding": {
            "type": "object",
            "required": ["rule", "severity", "message"],
            "properties": {
                "rule": {"type": "string"},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high"]},
                "message": {"type": "string"},
                "evidence": {"type": "object", "additionalProperties": True},
            },
        },
        "ScanEnvelope": {
            "type": "object",
            "required": ["execution", "findings", "route", "verdict"],
            "properties": {
                "execution": {"type": "object", "additionalProperties": True},
                "findings": {"type": "array", "items": _ref("Finding")},
                "route": {"type": "object", "additionalProperties": True},
                "verdict": {
                    "type": "object",
                    "required": ["decision", "reasons", "severity_counts", "budget_ok", "total_p90_s"],
                    "properties": {
                        "decision": {"type": "string", "enum": ["allow", "warn", "block", "inconclusive"]},
                        "reasons": {"type": "array", "items": {"type": "string"}},
                        "severity_counts": {"type": "object", "additionalProperties": {"type": "integer"}},
                        "budget_ok": {"type": "boolean"},
                        "total_p90_s": {"type": "number"},
                    },
                },
            },
        },
        "ScanBatchRequest": {
            "type": "object",
            "required": ["paths"],
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "ask": {"type": ["string", "null"]},
                "budget_s": {"type": ["number", "null"]},
                "approve": {"type": "boolean", "default": False},
                "autonomous": {"type": "boolean", "default": False},
                "correlate": {"type": "boolean", "default": False},
                "parallel_waves": {"type": "boolean", "default": True},
                "max_workers": {"type": ["integer", "null"]},
            },
        },
        "ScanBatchResponse": {
            "type": "object",
            "required": ["count", "elapsed_s", "results"],
            "properties": {
                "count": {"type": "integer"},
                "elapsed_s": {"type": "number"},
                "per_file_ms": {"type": "number"},
                "workers": {"type": "integer"},
                "results": {"type": "array", "items": _ref("ScanEnvelope")},
                "correlation": {"type": "object", "additionalProperties": True},
            },
        },
        "ScanStreamRequest": {
            "type": "object",
            "required": ["paths"],
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                "workers": {"type": ["integer", "null"]},
                "autonomous": {"type": "boolean", "default": True},
                "correlate_window": {"type": "integer", "default": 64},
                "include_counterfactual": {"type": "boolean", "default": False},
            },
        },
        "ExplainRequest": {
            "type": "object",
            "properties": {
                "result": _ref("ScanEnvelope"),
                "path": {"type": "string", "description": "Optional file path if result is omitted"},
                "ask": {"type": ["string", "null"]},
                "autonomous": {"type": "boolean", "default": False},
            },
        },
        "DiffRequest": {
            "type": "object",
            "required": ["v1", "v2"],
            "properties": {
                "v1": {"type": "string", "description": "Baseline artifact path"},
                "v2": {"type": "string", "description": "Candidate artifact path"},
                "autonomous": {"type": "boolean", "default": True},
                "verify_x509": {"type": "boolean", "default": True},
            },
        },
        "BundleRequest": {
            "type": "object",
            "properties": {
                "result": _ref("ScanEnvelope"),
                "path": {"type": "string"},
                "target_path": {"type": "string"},
            },
        },
        "IndexQueryRequest": {
            "type": "object",
            "properties": {
                "result": _ref("ScanEnvelope"),
                "path": {"type": "string"},
                "top_k": {"type": "integer", "default": 10},
                "min_jaccard": {"type": "number", "default": 0},
            },
        },
        "ParetoRequest": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "Local file path for Pareto frontier analysis"},
                "domain": {"type": ["string", "null"], "description": "Optional explicit artifact domain override"},
            },
        },
        "K8sAdmissionRequest": {
            "type": "object",
            "properties": {
                "apiVersion": {"type": "string", "default": "admission.k8s.io/v1"},
                "kind": {"type": "string", "default": "AdmissionReview"},
                "request": {"type": "object", "additionalProperties": True},
                "review": {"type": "object", "additionalProperties": True},
                "policy": {"type": ["object", "string", "null"], "additionalProperties": True},
                "public_key_pem": {"type": ["string", "null"]},
            },
        },
        "ShapleyRequest": {
            "type": "object",
            "properties": {
                "envelope": _ref("ScanEnvelope"),
                "result": _ref("ScanEnvelope"),
                "path": {"type": "string", "description": "Optional file path if envelope is omitted"},
                "block_high": {"type": ["integer", "null"]},
                "warn_medium": {"type": ["integer", "null"]},
            },
        },
        "ExplainDeepRequest": {
            "type": "object",
            "properties": {
                "report": _ref("GenericObject"),
                "envelope": _ref("ScanEnvelope"),
                "findings": {"type": "array", "items": _ref("Finding")},
                "path": {"type": "string", "description": "Optional file path if report is omitted"},
                "block_high": {"type": ["integer", "null"]},
                "warn_medium": {"type": ["integer", "null"]},
            },
        },
        "DeepPackRequest": {
            "type": "object",
            "properties": {
                "report": _ref("GenericObject"),
                "envelope": _ref("ScanEnvelope"),
                "findings": {"type": "array", "items": _ref("Finding")},
                "path": {"type": "string", "description": "Optional file path if report is omitted"},
                "private_key_pem": {"type": ["string", "null"]},
                "created_at": {"type": ["string", "null"]},
            },
        },
        "DeepPackVerifyRequest": {
            "type": "object",
            "properties": {
                "pack": _ref("GenericObject"),
                "public_key_pem": {"type": ["string", "null"]},
            },
        },
        "PcvProveRequest": {
            "type": "object",
            "properties": {
                "report": _ref("GenericObject"),
                "envelope": _ref("ScanEnvelope"),
                "findings": {"type": "array", "items": _ref("Finding")},
                "path": {"type": "string", "description": "Optional file path if report is omitted"},
                "artifact_path": {"type": ["string", "null"]},
                "private_key_pem": {"type": ["string", "null"]},
            },
        },
        "PcvVerifyRequest": {
            "type": "object",
            "properties": {
                "pcv": _ref("GenericObject"),
                "public_key_pem": {"type": ["string", "null"]},
            },
        },
        "EvasionAuditRequest": {
            "type": "object",
            "properties": {
                "report": _ref("GenericObject"),
                "envelope": _ref("ScanEnvelope"),
                "findings": {"type": "array", "items": _ref("Finding")},
                "path": {"type": "string", "description": "Optional file path if report is omitted"},
                "block_high": {"type": ["integer", "null"]},
                "warn_medium": {"type": ["integer", "null"]},
            },
        },
        "WebScanRequest": {
            "type": "object",
            "required": ["url"],
            "properties": {
                "url": {"type": "string", "description": "Target URL to inspect lexically and optionally over HTTP/TLS"},
                "live_fetch": {"type": "boolean", "default": False},
                "timeout_s": {"type": "number", "default": 5.0},
                "max_bytes": {"type": "integer", "default": 262144},
            },
        },
        "NetReconRequest": {
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "Domain, IPv4, IPv6, or URL target"},
                "records": _ref("GenericObject"),
                "live_probe": {"type": "boolean", "default": False},
                "timeout_s": {"type": "number", "default": 3.0},
            },
        },
        "IacScanRequest": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "Path to Dockerfile, Terraform, Kubernetes YAML, or GitHub Actions workflow"},
                "use_trivy": {"type": "boolean", "default": False},
                "timeout_s": {"type": "number", "default": 15.0},
            },
        },
        "MlScanRequest": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "Path to PyTorch/Pickle, SafeTensors, GGUF, or ONNX model artifact"},
            },
        },
        "EvmScanRequest": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "Path to Solidity (.sol), Vyper (.vy), or EVM bytecode (.evm) artifact"},
            },
        },
        "AutoDeepRequest": {
            "type": "object",
            "required": ["target"],
            "properties": {
                "target": {"type": "string", "description": "Universal artifact path, URL, domain, IPv4, or IPv6 target"},
                "budget_s": {"type": "number", "default": 15.0},
                "sign_pack": {"type": "boolean", "default": False},
                "live_network": {"type": "boolean", "default": False},
            },
        },
        "EmailScanRequest": {
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {"type": "string", "description": "Path to RFC 5322 email (.eml) or MIME web archive (.mht/.mhtml) artifact"},
            },
        },
        "GenericObject": {
            "type": "object",
            "additionalProperties": True,
        },
    }


def _build_paths() -> dict[str, Any]:
    return {
        "/health": {
            "get": {
                "operationId": "getHealth",
                "summary": "Daemon liveness, registered tool count, and prewarmed native engine status",
                "tags": ["system"],
                "security": _AUTH_REQUIRED,
                "responses": _auth_responses("Daemon health status", _json_content(_ref("HealthResponse"))),
            }
        },
        "/ui": {
            "get": {
                "operationId": "getExplorerUi",
                "summary": "Zero-CDN dark-mode interactive local explorer SPA (static zero-data shell)",
                "tags": ["ui"],
                "security": _PUBLIC,
                "responses": {
                    "200": {
                        "description": "Self-contained HTML5 explorer UI",
                        "content": {"text/html; charset=utf-8": {"schema": {"type": "string"}}},
                    }
                },
            }
        },
        "/openapi.json": {
            "get": {
                "operationId": "getOpenApiSpec",
                "summary": "OpenAPI 3.1.0 machine-readable schema for all warm_daemon endpoints",
                "tags": ["system"],
                "security": _PUBLIC,
                "responses": {
                    "200": {
                        "description": "OpenAPI 3.1.0 JSON specification",
                        "content": _json_content(_ref("GenericObject")),
                    }
                },
            }
        },
        "/topology": {
            "get": {
                "operationId": "getTopology",
                "summary": "Live tool-graph DAG topology, Mermaid diagram, and empirical p90 latency table",
                "tags": ["analytics"],
                "security": _AUTH_REQUIRED,
                "responses": _auth_responses("Live topology stats", _json_content(_ref("GenericObject"))),
            }
        },
        "/scan": {
            "post": {
                "operationId": "postScan",
                "summary": "Analyze a single artifact and return the 4-key execution/findings/route/verdict envelope",
                "tags": ["triage"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("ScanRequest"))},
                "responses": _auth_responses("Single-artifact scan envelope", _json_content(_ref("ScanEnvelope"))),
            }
        },
        "/scan_batch": {
            "post": {
                "operationId": "postScanBatch",
                "summary": "Multi-core parallel batch triage with optional cross-file campaign correlation",
                "tags": ["triage"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("ScanBatchRequest"))},
                "responses": _auth_responses("Batch triage results", _json_content(_ref("ScanBatchResponse"))),
            }
        },
        "/scan_stream": {
            "post": {
                "operationId": "postScanStream",
                "summary": "Zero-buffering NDJSON streaming triage over bounded in-flight worker pool",
                "tags": ["triage"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("ScanStreamRequest"))},
                "responses": _auth_responses(
                    "NDJSON stream of rewb.stream_event.v1 records",
                    {"application/x-ndjson": {"schema": {"type": "string"}}},
                ),
            }
        },
        "/explain": {
            "post": {
                "operationId": "postExplain",
                "summary": "Compute proof-carrying counterfactual verdict explanation and runner-up plan deltas",
                "tags": ["explainability"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("ExplainRequest"))},
                "responses": _auth_responses("Counterfactual proof certificate", _json_content(_ref("GenericObject"))),
            }
        },
        "/diff": {
            "post": {
                "operationId": "postDiff",
                "summary": "Supply-chain differential behavioral graph comparing artifact v1 vs v2",
                "tags": ["supply-chain"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("DiffRequest"))},
                "responses": _auth_responses("Behavioral supply-chain delta", _json_content(_ref("GenericObject"))),
            }
        },
        "/bundle": {
            "post": {
                "operationId": "postBundle",
                "summary": "Export canonical PII-free RFC 6962 Merkle evidence bundle (rewb.bundle.v1)",
                "tags": ["attestation"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("BundleRequest"))},
                "responses": _auth_responses("Signed/Merkle evidence bundle", _json_content(_ref("GenericObject"))),
            }
        },
        "/formal": {
            "get": {
                "operationId": "getFormalProof",
                "summary": "Run Z3 SMT formal verification of all 4 Stage 1-3 kill-chain convergence theorems",
                "tags": ["verification"],
                "security": _AUTH_REQUIRED,
                "responses": _auth_responses("Z3 formal proof certificate", _json_content(_ref("GenericObject"))),
            }
        },
        "/index/stats": {
            "get": {
                "operationId": "getIndexStats",
                "summary": "Persistent cross-architecture behavioral DNA SQLite index statistics",
                "tags": ["index"],
                "security": _AUTH_REQUIRED,
                "responses": _auth_responses("Behavioral index stats", _json_content(_ref("GenericObject"))),
            }
        },
        "/index/query": {
            "post": {
                "operationId": "postIndexQuery",
                "summary": "Query persistent behavioral DNA index by set-theoretic Jaccard similarity",
                "tags": ["index"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("IndexQueryRequest"))},
                "responses": _auth_responses("Similar indexed artifacts", _json_content(_ref("GenericObject"))),
            }
        },
        "/metrics": {
            "get": {
                "operationId": "getMetrics",
                "summary": "Live Prometheus 0.0.4 exposition or JSON operational telemetry",
                "tags": ["observability"],
                "security": _AUTH_REQUIRED,
                "parameters": [
                    {
                        "name": "format",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "string", "enum": ["prometheus", "json"], "default": "prometheus"},
                    }
                ],
                "responses": _auth_responses(
                    "Prometheus text or JSON metrics",
                    {
                        "text/plain; version=0.0.4; charset=utf-8": {"schema": {"type": "string"}},
                        "application/json": {"schema": _ref("GenericObject")},
                    },
                ),
            }
        },
        "/pareto": {
            "post": {
                "operationId": "postPareto",
                "summary": "Compute exact non-dominated (predicted_p90_s, distinct_branches) Pareto frontier",
                "tags": ["analytics"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("ParetoRequest"))},
                "responses": _auth_responses("Pareto frontier report", _json_content(_ref("GenericObject"))),
            }
        },
        "/threat-graph": {
            "get": {
                "operationId": "getThreatGraph",
                "summary": "Bipartite artifact <-> behavioral-DNA threat graph with Tarjan pivot tokens",
                "tags": ["analytics"],
                "security": _AUTH_REQUIRED,
                "responses": _auth_responses("Bipartite threat graph JSON", _json_content(_ref("GenericObject"))),
            }
        },
        "/drift": {
            "get": {
                "operationId": "getDrift",
                "summary": "Non-parametric two-sample KS latency drift and split-conformal coverage report",
                "tags": ["observability"],
                "security": _AUTH_REQUIRED,
                "responses": _auth_responses("Conformal drift report", _json_content(_ref("GenericObject"))),
            }
        },
        "/coverage/navigator": {
            "get": {
                "operationId": "getCoverageNavigator",
                "summary": "MITRE ATT&CK Navigator v4.5 JSON coverage layer across all registered tools and kill-chains",
                "tags": ["analytics"],
                "security": _AUTH_REQUIRED,
                "parameters": [
                    {
                        "name": "include_z3",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "string", "enum": ["0", "1"], "default": "0"},
                    }
                ],
                "responses": _auth_responses("MITRE ATT&CK Navigator v4.5 layer", _json_content(_ref("GenericObject"))),
            }
        },
        "/dag": {
            "get": {
                "operationId": "getDag",
                "summary": "Export live tool-graph DAG topology snapshot as JSON, Mermaid, or Graphviz DOT",
                "tags": ["analytics"],
                "security": _AUTH_REQUIRED,
                "parameters": [
                    {
                        "name": "format",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "string", "enum": ["json", "mermaid", "dot"], "default": "json"},
                    },
                    {
                        "name": "domain",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "string"},
                    },
                ],
                "responses": _auth_responses(
                    "DAG snapshot (JSON, Mermaid, or Graphviz DOT)",
                    {
                        "application/json": {"schema": _ref("GenericObject")},
                        "text/plain; charset=utf-8": {"schema": {"type": "string"}},
                        "text/vnd.graphviz; charset=utf-8": {"schema": {"type": "string"}},
                    },
                ),
            }
        },
        "/k8s/admission": {
            "post": {
                "operationId": "postK8sAdmission",
                "summary": "Evaluate a Kubernetes ValidatingAdmissionWebhook AdmissionReview v1 payload",
                "tags": ["policy"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("K8sAdmissionRequest"))},
                "responses": _auth_responses("Kubernetes AdmissionReview v1 response", _json_content(_ref("GenericObject"))),
            }
        },
        "/shapley": {
            "post": {
                "operationId": "postShapley",
                "summary": "Compute exact analytical Shapley value attribution for every finding in a verdict",
                "tags": ["explainability"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("ShapleyRequest"))},
                "responses": _auth_responses("Exact Shapley attribution report", _json_content(_ref("GenericObject"))),
            }
        },
        "/explain-deep": {
            "post": {
                "operationId": "postExplainDeep",
                "summary": "Compute exact layer-level Shapley/Banzhaf attribution, MWCs, and evasion_k resilience",
                "tags": ["explainability"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("ExplainDeepRequest"))},
                "responses": _auth_responses("Layer-level deep explanation report", _json_content(_ref("GenericObject"))),
            }
        },
        "/deep-pack": {
            "post": {
                "operationId": "postDeepPack",
                "summary": "Build an RFC 6962 Merkle + Ed25519 cryptographically signed deep-verdict pack",
                "tags": ["attestation"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("DeepPackRequest"))},
                "responses": _auth_responses("Signed rewb.signed_deep_pack.v1 bundle", _json_content(_ref("GenericObject"))),
            }
        },
        "/deep-pack/verify": {
            "post": {
                "operationId": "postDeepPackVerify",
                "summary": "Fail-closed offline verification of a signed deep-verdict pack Merkle root and Ed25519 signature",
                "tags": ["attestation"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("DeepPackVerifyRequest"))},
                "responses": _auth_responses("Signed deep-verdict pack verification report", _json_content(_ref("GenericObject"))),
            }
        },
        "/pcv-prove": {
            "post": {
                "operationId": "postPcvProve",
                "summary": "Build a Z3-proved, Ed25519-signed Proof-Carrying Verdict (PCV) certificate",
                "tags": ["attestation"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("PcvProveRequest"))},
                "responses": _auth_responses("Signed Proof-Carrying Verdict certificate", _json_content(_ref("GenericObject"))),
            }
        },
        "/pcv-verify": {
            "post": {
                "operationId": "postPcvVerify",
                "summary": "Fail-closed offline verification of a PCV Ed25519 signature, verdict parity, and Z3 SMT proof",
                "tags": ["attestation"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("PcvVerifyRequest"))},
                "responses": _auth_responses("PCV verification report", _json_content(_ref("GenericObject"))),
            }
        },
        "/evasion-audit": {
            "post": {
                "operationId": "postEvasionAudit",
                "summary": "Run deterministic single-layer ablation, extension-spoof, and overlay-padding evasion resilience audit",
                "tags": ["explainability"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("EvasionAuditRequest"))},
                "responses": _auth_responses("Adversarial evasion audit report", _json_content(_ref("GenericObject"))),
            }
        },
        "/web-scan": {
            "post": {
                "operationId": "postWebScan",
                "summary": "Inspect URL lexical/homograph/redirect surface and optional read-only HTTP/TLS headers (offline-safe default)",
                "tags": ["network"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("WebScanRequest"))},
                "responses": _auth_responses("Web/URL surface inspection report", _json_content(_ref("GenericObject"))),
            }
        },
        "/net-recon": {
            "post": {
                "operationId": "postNetRecon",
                "summary": "Audit IP/domain/DNS entropy, fast-flux, SPF/DMARC, and C2 infrastructure indicators (offline-safe default)",
                "tags": ["network"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("NetReconRequest"))},
                "responses": _auth_responses("IP/domain/DNS reconnaissance report", _json_content(_ref("GenericObject"))),
            }
        },
        "/iac-scan": {
            "post": {
                "operationId": "postIacScan",
                "summary": "Audit Dockerfile, Terraform, Kubernetes manifests, and GitHub Actions CI/CD workflows (offline-safe default)",
                "tags": ["supply-chain"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("IacScanRequest"))},
                "responses": _auth_responses("IaC/CI-CD supply-chain audit report", _json_content(_ref("GenericObject"))),
            }
        },
        "/ml-scan": {
            "post": {
                "operationId": "postMlScan",
                "summary": "Zero-execution static audit of PyTorch/Pickle (pickletools), SafeTensors, GGUF, and ONNX model artifacts",
                "tags": ["supply-chain"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("MlScanRequest"))},
                "responses": _auth_responses("AI/ML model supply-chain audit report", _json_content(_ref("GenericObject"))),
            }
        },
        "/evm-scan": {
            "post": {
                "operationId": "postEvmScan",
                "summary": "Deterministic static audit of Solidity, Vyper, and EVM smart contract artifacts",
                "tags": ["supply-chain"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("EvmScanRequest"))},
                "responses": _auth_responses("Smart contract/EVM audit report", _json_content(_ref("GenericObject"))),
            }
        },
        "/auto-deep": {
            "post": {
                "operationId": "postAutoDeep",
                "summary": "Universal omni-artifact auto-deep router across binary, APK, web/URL, IP/domain, IaC, AI/ML, and EVM surfaces",
                "tags": ["triage"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("AutoDeepRequest"))},
                "responses": _auth_responses("Universal auto-deep analysis report", _json_content(_ref("GenericObject"))),
            }
        },
        "/email-scan": {
            "post": {
                "operationId": "postEmailScan",
                "summary": "Offline RFC 5322 email (.eml) and MIME web archive (.mht/.mhtml) phishing forensics audit",
                "tags": ["supply-chain"],
                "security": _AUTH_REQUIRED,
                "requestBody": {"required": True, "content": _json_content(_ref("EmailScanRequest"))},
                "responses": _auth_responses("Email phishing forensics report", _json_content(_ref("GenericObject"))),
            }
        },
        "/shutdown": {
            "post": {
                "operationId": "postShutdown",
                "summary": "Gracefully flush autonomous state + CAS to disk and stop the local daemon",
                "tags": ["system"],
                "security": _AUTH_REQUIRED,
                "responses": _auth_responses("Shutdown acknowledgement", _json_content(_ref("GenericObject"))),
            }
        },
    }


def build_openapi_spec(
    *,
    version: str = DEFAULT_API_VERSION,
    server_url: str = DEFAULT_SERVER_URL,
) -> dict[str, Any]:
    """Build the complete OpenAPI 3.1.0 specification dictionary for `warm_daemon`."""
    return {
        "openapi": OPENAPI_VERSION,
        "info": {
            "title": "tool-graph Warm Daemon API",
            "version": str(version),
            "description": (
                "Authenticated loopback HTTP/1.1 Keep-Alive API for empirical typed "
                "multi-branch reverse-engineering, convergent threat triage, supply-chain "
                "differential analysis, Z3 formal verification, and offline Merkle attestation."
            ),
            "license": {"name": "MIT"},
        },
        "servers": [{"url": str(server_url), "description": "Local loopback warm_daemon"}],
        "security": _AUTH_REQUIRED,
        "paths": _build_paths(),
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Per-launch 256-bit random token stored in <state_dir>/daemon.json (0o600).",
                }
            },
            "schemas": _build_schemas(),
        },
    }


def export_openapi_json(
    *,
    version: str = DEFAULT_API_VERSION,
    server_url: str = DEFAULT_SERVER_URL,
    indent: int | None = 2,
) -> str:
    """Serialize the OpenAPI 3.1.0 specification to deterministic JSON text."""
    return json.dumps(build_openapi_spec(version=version, server_url=server_url), indent=indent, ensure_ascii=False)


def export_openapi_bytes(
    *,
    version: str = DEFAULT_API_VERSION,
    server_url: str = DEFAULT_SERVER_URL,
    indent: int | None = None,
) -> bytes:
    """Serialize the OpenAPI 3.1.0 specification directly to UTF-8 JSON bytes."""
    return export_openapi_json(version=version, server_url=server_url, indent=indent).encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export OpenAPI 3.1.0 JSON spec for tool-graph warm_daemon.")
    parser.add_argument("--version", default=DEFAULT_API_VERSION, help="API version string")
    parser.add_argument("--server-url", default=DEFAULT_SERVER_URL, help="Base server URL")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON")
    args = parser.parse_args(argv)
    print(export_openapi_json(version=args.version, server_url=args.server_url, indent=None if args.compact else 2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
