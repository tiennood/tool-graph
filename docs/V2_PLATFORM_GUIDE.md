# tool-graph `v2.0.0` Platform Guide

This guide summarizes the **`tool-graph` v2.0.0** platform surface (historical): 22 HTTP/1.1 Keep-Alive daemon routes, 7-tool MCP `2024-11-05` stdio server, 7-tab zero-CDN Explorer UI, and formal Z3 / Cooperative Game Theory / Cryptographic Supply-Chain verification. Tool prices, proof/gate status and registered counts are not frozen in this archive; use the live registry and the [v8 baseline](V8_BASELINE.md).

---

## 1. Core Execution & Planning Engine

- **Typed Product Lattice (`L_py × L_domain`)**: registered `@REG.tool` nodes priced by `log2(1 + empirical_p90)` from the [latency ledger](../latency_ledger.jsonl). Unmeasured tools remain unpriced; verify the current registry rather than using a historical release count.
- **64-Bit Bitmask Steiner Hypergraph (`compiled_hypergraph.py`)**: Cold multi-goal planning in `0.13–0.35 ms`; wave-parallel execution (`wave_executor.py`) + SIMD `xxh3_128` + LZ4 disk-backed Content CAS (`content_cas.py`).
- **Throughput**: `1.587 ms` warm `/scan` on a 460.6 MB PE (`2,662x` vs cold CLI, `63.0%` of physical floor), `36.95 ms` (`1,106x`) on a 9-file 1.12 GB batch, `0.249 ms` Keep-Alive `/health` RTT.

---

## 2. Formal Methods & Cooperative Game Theory

| Capability | CLI / API | Verified Latency & Guarantee |
|---|---|---|
| **Z3 Kill-Chain & Verdict Proof** | `python entrypoint.py verify-formal` / `GET /formal` | `73 ms` — proves Soundness (`UNSAT`), Monotonicity (`UNSAT`), Non-Vacuity (`SAT`), Lattice Isolation |
| **Z3 Policy Equivalence Prover** | `python entrypoint.py policy-equiv a.toml b.toml` | `24.27 ms` — proves `equivalent` / `a_stricter` / `b_stricter` / `incomparable` + minimal counterexample witnesses |
| **Exact Rational Shapley Values** | `python entrypoint.py shapley-verdict env.json` / `POST /shapley` | `28.4 µs` — exact `fractions.Fraction`, `max_abs_diff = 0.0` vs $2^n$ brute force |
| **Penrose-Banzhaf & Veto Players** | `python entrypoint.py banzhaf-verdict env.json` | `49.1 µs` — exact swing counts, normalized Banzhaf index, veto/dummy detection |
| **Proof-Carrying Counterfactuals** | `POST /explain` | `< 0.5 ms` — Minimal Hitting Set flip proof verified by `verdict.decide()` |
| **Non-Dominated Pareto Frontier** | `python entrypoint.py pareto ./sample.exe` / `POST /pareto` | `< 5 ms` — exact `(predicted_p90_s, distinct_branches)` curve + marginal ms/branch |

---

## 3. Cryptographic Supply Chain, SBOM & Admission Control

- **SLSA / in-toto v1 + DSSE v1 Ed25519 (`in_toto_statement.py`)**: `6.8 µs` statement build, `66.6 µs` Ed25519 DSSE PAE sign, `89.7 µs` verify (`intoto-statement`).
- **Sigstore Bundle v0.3 / OCI Cosign (`oci_cosign_bundle.py`)**: `95.7 µs` build / `105.3 µs` offline fail-closed verify (`oci-bundle`).
- **Self-Contained Verdict Certificate (`verdict_certificate.py`)**: `3.263 ms` build / `27 µs` offline verify / `248 µs` Ed25519 signed verify (`certify-verdict`).
- **RFC 6962 Transparency Log & Consistency Proofs (`evidence_transparency_log.py`, `merkle_log_consistency.py`)**: SQLite WAL `synchronous=FULL` append-only log + `7.4 µs` 256-leaf `O(log N)` consistency proof verifying zero split-view equivocation (`tlog-append`, `tlog-verify`, `tlog-consistency`).
- **Kubernetes Validating Admission Webhook (`k8s_admission_webhook.py`)**: `admission.k8s.io/v1` `AdmissionReview` (`11.7 µs` policy / `101.6 µs` full Ed25519 OCI Cosign verification) via `k8s-admission` and `POST /k8s/admission`.
- **SBOM & Threat Intelligence Exporters**: OASIS SARIF 2.1.0 (`--format sarif`), STIX 2.1 (`--format stix2`, `44.6 µs`), OWASP CycloneDX 1.5 (`--format cyclonedx`, `35 µs`), Linux Foundation SPDX 3.0.1 JSON-LD (`--format spdx3`, `32.9 µs`), and YARA-X / SigmaHQ v2.0 rule synthesis (`synth-yara`, `synth-sigma`).

---

## 4. 22-Route Keep-Alive Daemon, SDKs & 7-Tab Explorer UI v4

- **Loopback Daemon (`warm_daemon.py`)**: Strictly bound to `127.0.0.1`, Bearer-authenticated (`0o600` `daemon.json`, `secrets.compare_digest`), optional Token-Bucket & concurrency limiter (`REWB_DAEMON_RPS`, `REWB_DAEMON_BURST`, `REWB_DAEMON_MAX_INFLIGHT`, `78 ns` pass-through / `619 ns` active, HTTP `429` + `Retry-After`, `/health` exempt).
- **OpenAPI 3.1.0 & Typed SDKs (`openapi_spec.py`, `sdk_client_generator.py`)**: `GET /openapi.json` documents all **22** routes and **16** schemas; `generate-sdk --lang python|typescript` generates zero-dependency Keep-Alive Python (`55.3 µs`) and strict TypeScript (`75.8 µs`) clients.
- **Zero-CDN Explorer UI v4 (`GET /ui`, `live_explorer_ui.py`)**: `13.0 µs` render, `0` `innerHTML`, strict `Content-Security-Policy`, 7 interactive tabs:
  1. Live DAG Topology (`/topology`)
  2. File Scan & Counterfactual Proof (`/scan`, `/explain`, `/bundle`)
  3. Supply-Chain Diff `v1` vs `v2` (`/diff`)
  4. Z3 Formal Proof (`/formal`)
  5. Behavioral DNA Index (`/index/stats`, `/index/query`)
  6. Pareto & Drift Analytics (`/pareto`, `/threat-graph`, `/drift`)
  7. Game-Theory & Platform (`/shapley`, `/coverage/navigator`, `/dag`, `/k8s/admission`)

---

## 5. Agent & CI/CD Integration

- **7-Tool MCP `2024-11-05` Stdio Server (`mcp_server_stdio.py`)**:
  ```bash
  python entrypoint.py mcp-stdio
  ```
  Exposes `scan_artifact`, `shapley_verdict`, `banzhaf_verdict`, `explain_verdict`, `rule_coverage`, `export_dag`, and `verify_formal` (`0.40 µs` `ping`/`tools/list`, `11.30 µs` `tools/call(shapley_verdict)`).
- **CI/CD Gates & Reporting**:
  - `python entrypoint.py bench-gate` (Ruff + cost monotonicity + Z3 formal proofs + PII hygiene + hot-path latency)
  - `python entrypoint.py corpus-diff baseline.ndjson candidate.ndjson` (fail-closed `BLOCK->ALLOW` exit `1`)
  - `python entrypoint.py pr-comment envelope.json --diff corpus_diff.json` (GitHub Flavored Markdown PR gate with Shapley + Counterfactual MHS)
  - `python entrypoint.py repro-manifest --out repro.json` (reproducible SHA-256 + BLAKE3 source/proof manifest)
  - `python entrypoint.py rule-coverage --format navigator --include-z3` (292 rules, 18 MITRE ATT&CK v15 techniques, Navigator v4.5 JSON)
