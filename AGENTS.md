# AGENTS.md — Onboarding Guide for AI Coding Agents

Read this file and [docs/ARCHITECTURE_MAP.md](docs/ARCHITECTURE_MAP.md) **before** modifying any code in `toolgraph-sec` (`tool-graph`).

## 1. What This Repo Is
`toolgraph-sec` (`pip install toolgraph-sec`, CLI `tool-graph`) is a **zero-weight, empirically priced, multi-branch security triage, formal Z3/Datalog proof & decision engine** (`p50 = 11ms`). It routes any artifact through 5 Universal Primitives + 14 vertical analyzers, fuses findings via 72 Z3/CaDiCaL-proved Boolean kill-chain rules + Z3 Datalog multi-hop PoC reasoning, and serves decisions over CLI, HTTP/ASGI daemons (`warm_daemon.py` & Rust `granian_server.py`, `40` routes), MCP (`32` tools), SARIF 2.1.0 / STIX 2.1 / OCSF 2004, and 5 inline Capture/Enforce adapters.

## 2. Core Entrypoints & Data Flow
1. **CLI**: `entrypoint.py:main(argv=None)` (`scan`, `auto-deep`, `gen-poc`, `mcp-install`, `granian-daemon`, `setup-tools`, `verify-formal`, `--mcp`).
2. **HTTP & Rust ASGI Daemons**: `warm_daemon.py` (`WarmDaemonServer`) & `granian_server.py` (Rust ASGI, 12k+ RPS, 256-bit Bearer auth): `/scan`, `/auto-deep`, `/v1/reason/poc`, `/v1/k8s/validate`, `/v1/proxy/scan`, `/v1/capture/triage`, `/v1/edr/event`.
3. **Universal Router & Bounded Fixpoint Decomposer**: `universal_artifact_router.py:auto_deep_scan()` + `fixpoint_decomposer.py:run_fixpoint_worklist()` — content-first magic + extension dispatch + keyless multi-layer self-peeling (`.eml`, `.zip`/`.tar`, OOXML, PDF, RTF, `-EncodedCommand`, Base64/zlib, and embedded `hf://`/`oci://`/`pkg:`/`git+https://` live refs) across all 5 primitives and vertical analyzers (`--profile balanced|strict|malware-only`).
4. **Core Planner & Datalog Reasoner**: `typed_graph.py` (memoized `is_subtype`/`supertypes`) + `planner_runtime.py` + `cost_model.py` (`log2(1 + empirical_p90)`) + `datalog_poc_reasoner.py` (`z3.Fixedpoint(engine="datalog")`, provenance-DAG ingestion, dominator root-cause cuts, runnable non-destructive `reproducer_py` PoCs). Use `len(REG.nodes)` after `planner_runtime` loads; registered nodes before pricing sync are not proof that every node is priceable.
5. **5 Primitives**: `primitive_recursive_unpacker.py`, `primitive_declarative_text.py` (`rules/declarative_formats.toml`), `primitive_live_resolver.py`, `primitive_forensic_binary.py`, plus unknown-blob fallback.
6. **Schema & Exporters**: `models.py` (`normalize_finding`, `strip_host_path`, `normalize_verdict_envelope`), `sarif_stix_exporter.py`, `ocsf_event_exporter.py`.
7. **5-Layer Capture/Enforce Adapters**: `enforcement_adapters.py` + drop-in configs in `integrations/` (Falco/Tetragon/Wazuh EDR, Squid ICAP/1.0, mitmproxy, PE-sieve/CAPE, K8s ValidatingWebhook, Git pre-receive).

## 3. Non-Negotiable Invariants (NEVER Break)
1. **Zero Hand-Tuned Weights / Hardcoded `TOOL_P90`**: Every tool cost is strictly `log2(1 + p90)` from `latency_ledger.jsonl` (**0 Kendall inversions**).
2. **Zero `*test*` Filenames**: Never name files `test_*.py` or `*_test.py` (use `verify_*.py` and print `PASS=True` on stdout for `ci_runner.py`).
3. **Zero Host-Path PII & Zero Secrets**: Never leak `C:\Users\...`, `/home/...`, or `/Users/...` in outputs/SARIF/OCSF. Always pass paths through `models.strip_host_path()`.
4. **Zero `pickle` Execution**: Use `pickletools.genops()` only; never `import pickle` to deserialize untrusted inputs.
5. **Schema Contract Separation**: Internal analyzer bugs (missing `rule`, non-canonical `severity`, host-path leak) must fail fast (`strict_internal=True` -> `SchemaContractError`); untrusted external input errors must never crash (`strict_internal=False` -> `evidence["_input_warnings"]`).
6. **4-Key Envelope Compatibility**: `scan` and `normalize_verdict_envelope()` preserve the exact 4 top-level keys (`execution`, `findings`, `route`, `verdict`).
7. **Circular Import & Zero-Orphan Discipline**: See [docs/ARCHITECTURE_MAP.md](docs/ARCHITECTURE_MAP.md) §3B for the generated import inventory. Gate #8 enforces `orphan_count == 0` and `unaccounted_verify == 0`. Do not use careless top-level imports as a replacement for a boundary; keep lazy loading where the Gate proves the acyclic graph.

## 4. Mandatory Verification Commands Before Commit
```bash
python generate_arch_map.py --impact <module_or_symbol>  # REQUIRED before deleting/refactoring any file or symbol
python -m ruff check . --no-cache                        # Must be 0 errors
python benchmark_gate.py                                 # Must be 8/8 gates PASS (0 orphans, 0 unaccounted verify)
python ci_runner.py                                      # All registered checks, FULL-ENV
python ci_runner.py --clean-env                          # Same checks with optional imports masked
python generate_arch_map.py --write                      # Refresh AST map if modules/imports changed
```

## 5. External Tools Available for Deep Graph Inspection
- `python -m tach ...` (Rust AST dependency & boundary checker)
- `python corpus_eval.py` (real sample SHA-256 Precision/Recall benchmark in `.corpus_cache/`, git-ignored; a missing cache is not a 52-sample run). Skip `GROW=1` unless a live evaluation run is requested: it writes runtime samples into the ledger too. Use [v8 baseline](docs/V8_BASELINE.md) for the observed procedure and scope.

## 6. API-Extraction Lessons (Permanent)

Read [docs/UNITY_OBFUSCATED_API_EXTRACTION.md](docs/UNITY_OBFUSCATED_API_EXTRACTION.md) before claiming that an API inventory for a Unity/Android artifact is exhaustive.

- **tool-graph is first-pass triage, not the API extractor.** Protected Unity apps hide business endpoints in runtime-decrypted config, not in static DEX strings.
- `apk-core` counters must be read with scope: one observed XAPK had `dex_count=11`, `dex_analyzed=8`, `so_count=0`; all native libraries were in a separate config split.
- `apk-cert-c2` `external_url_count` is not an inventory and `external_urls_sample` is only a sample. A zero-finding report only means no matching rule fired.
- `apk-arm64` findings do not decrypt IL2CPP metadata or Obfuz constants. Check the metadata header; if parsing fails, record it as a blocker, not as "no API".
- Observed case: 24 config endpoints plus one runtime-only `pre_login_v4` path came from live-process memory/traffic. Static URL lists were dominated by SDK noise; the same host also served SDK telemetry. Classify by path and evidence, never by host alone.
- Other permanent rules and the verification playbook live in that document. Do not put host paths, live tokens, app secrets or raw device identifiers in the repository copy.
- Read [docs/RUNTIME_GATE_AND_API_EXPLOIT_LESSONS.md](docs/RUNTIME_GATE_AND_API_EXPLOIT_LESSONS.md) when an app stalls before its UI or a captured endpoint looks forgeable.
- Startup gates are layered: installer/licence, app-namespace TLS trust, then application login. A fix for one does not prove the others; verify with the next real request.
- On modern Android, the app's real CA store may be `/apex/com.android.conscrypt/cacerts` inside the app's mount namespace, not `/system/etc/security/cacerts`. Verify with a captured HTTP exchange, not with `ls`.
- Signature/body checks vary per endpoint. An accepted forged body is not impact until an authoritative state endpoint changes; if a fresh-state claim was already consumed, a later concurrency test proves nothing.
- Limit memory/Frida scans and fuzz sweeps: restart hung Frida, read `/proc/<pid>/mem` in bounded chunks as the actual uid, and state exactly which heap/range was dumped. Missing literals in one heap are not proof that no route exists.
