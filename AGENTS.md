# AGENTS.md — Onboarding Guide for AI Coding Agents

Read this file, [docs/ARCHITECTURE_MAP.md](docs/ARCHITECTURE_MAP.md), [docs/MAINTENANCE_PLAN.md](docs/MAINTENANCE_PLAN.md), and [docs/CROSS_SURFACE_ARCHITECTURE.md](docs/CROSS_SURFACE_ARCHITECTURE.md) **before** modifying any code in `toolgraph-sec` (`tool-graph`).

## 1. What This Repo Is
`toolgraph-sec` (`pip install toolgraph-sec`, CLI `tool-graph`) is a **zero-weight, empirically priced, multi-branch security triage, cross-surface exposure graph, formal Z3/Datalog proof & decision engine** (`v8.0.3`). Canonical production code lives under the PEP 562 package `src/toolgraph_sec/` (`core`, `primitives`, `analyzers`, `fusion`, `exporters`, `routing`, `servers`, `tools`). Flat legacy imports (`import models`, `import cost_model`, etc.) resolve automatically via `_FlatCompatFinder` in `src/toolgraph_sec/__init__.py` (activated on startup in wheels by `toolgraph_sec_compat.pth`), keeping only `entrypoint.py` as a root CLI shim.

## 2. Core Entrypoints & Data Flow
1. **CLI**: `entrypoint.py:main(argv=None)` (`cross-surface`, `auto-deep [--live]`, `gen-poc`, `scan`, `doctor`, `mcp-install`, `mcp-stdio`, `granian-daemon`, `setup-tools`, `verify-formal`).
2. **MCP Server (`16` tools)**: `src/toolgraph_sec/servers/mcp_server_stdio.py` (`2024-11-05` JSON-RPC 2.0 stdio; `rewb_cross_surface`, `rewb_auto_deep`, `rewb_datalog_poc`, `rewb_web_scan`, `rewb_net_recon`, `rewb_iac_scan`, `rewb_ml_scan`, `rewb_evm_scan`, `rewb_email_scan`, `apk_core_inspect`, `scan_container_oci`, `scan_package_ecosystem`, `unpack_ram_blobs`, `deobf_unicorn_z3`, `analyze_kernel_pcap`, `devirt_vm_handlers`). Auto-wire via `tool-graph mcp-install --client antigravity|claude|cursor|generic`.
3. **HTTP & Rust ASGI Daemons**: `warm_daemon.py` (`WarmDaemonServer`) & `granian_server.py` (Rust ASGI, loopback-only `127.0.0.1`, 256-bit Bearer auth): `/auto-deep`, `/cross-surface`, `/scan`, `/v1/reason/poc`, `/v1/k8s/validate`, `/v1/proxy/scan`, `/v1/capture/triage`, `/v1/edr/event`.
4. **Cross-Surface Exposure Graph (`rewb.cross_surface.v1`)**: `src/toolgraph_sec/fusion/cross_surface_graph.py` (`correlate_cross_surface`, `enrich_surface_target`) — unifies Mobile APK/IPA (Flutter `libapp.so`, RN/Hermes, `resources.arsc`, Manifest, DEX), Web JS/`.js.map` (`sourcesContent`, routes, GraphQL, DOM sinks), and Repo/Git History/IaC/Docker/`.asar` via SHA-256 secret digests (zero cleartext), endpoint/cloud pivots, Z3 Datalog multi-hop proofs (`datalog_poc_reasoner`), campaign correlation (`campaign_correlator_graph`), and RFC 6962 Merkle sealing (`evidence_bundle`).
5. **Universal Router & Bounded Fixpoint Decomposer**: `src/toolgraph_sec/routing/universal_artifact_router.py:auto_deep_scan()` + `src/toolgraph_sec/routing/fixpoint_decomposer.py:run_fixpoint_worklist()` — content-first magic + extension dispatch, Domain Pack route hooks (`register_deep_route`), non-hijacking parallel surface enrichers (`register_surface_enricher`), opt-in `--live` network probes (`httpx`/`katana`/`nuclei`/`dnsx`/`tlsx`/`subfinder`), and keyless multi-layer self-peeling across all 5 primitives and vertical analyzers (`--profile balanced|strict|malware-only`).
6. **Core Planner, Dynamic Lattice & Datalog Reasoner**: `src/toolgraph_sec/core/typed_graph.py` (`DomainLattice.register_domain`, `_version`, `REG.register_lazy_tool`, `_LazyToolCallable` guarded by `_LAZY_IMPORT_LOCK`) + `src/toolgraph_sec/routing/compiled_hypergraph.py` (default `analyze()` solver via `scan_driver.py`, `528/528` graph oracle parity) + `planner_runtime.py` + `cost_model.py` (`log2(1 + empirical_p90)`) + `datalog_poc_reasoner.py` (`z3.Fixedpoint(engine="datalog")`, provenance-DAG ingestion, dominator root-cause cuts, runnable non-destructive `reproducer_py` PoCs). Use `len(REG.nodes)` after `planner_runtime` loads; registered nodes before pricing sync are not proof that every node is priceable.
7. **Declarative Domain Packs**: `src/toolgraph_sec/tools/plugin_loader.py:load_pack()` loads `plugins/packs/<pack>/pack.toml` atomically in 2 phases (validate all domains/tools first, commit to `LAT`/`REG`/`router`/`universal_artifact_router` only if 0 rejections; packaged in wheels via `setup.py` and hashed in `run_suite.py`).
8. **5 Primitives**: `primitive_recursive_unpacker.py`, `primitive_declarative_text.py` (`rules/declarative_formats.toml`), `primitive_live_resolver.py`, `primitive_forensic_binary.py`, plus unknown-blob fallback.
9. **Schema, Evidence & Exporters**: `models.py` (`normalize_finding`, `strip_host_path`, `normalize_verdict_envelope`), `core/evidence_bundle.py` (backend- & hash-seed-invariant `canonical_json_bytes`), `sarif_stix_exporter.py`, `ocsf_event_exporter.py`, `html_report_generator.py`.
10. **5-Layer Capture/Enforce Adapters**: `enforcement_adapters.py` + drop-in configs in `integrations/` (Falco/Tetragon/Wazuh EDR, Squid ICAP/1.0, mitmproxy, K8s ValidatingWebhook, Git pre-receive).

## 3. Non-Negotiable Invariants (NEVER Break)
1. **Zero Hand-Tuned Weights / Hardcoded `TOOL_P90`**: Every tool cost is strictly `log2(1 + p90)` from `latency_ledger.jsonl` (**0 Kendall inversions**).
2. **Zero `*test*` Filenames**: Never name files `test_*.py` or `*_test.py` (place checks under `verify/verify_*.py`, register in `ci_runner.py`, and print `PASS=True` on stdout).
3. **Zero Host-Path PII & Zero Secrets**: Never leak `C:\Users\...`, `/home/...`, or `/Users/...` in outputs/SARIF/OCSF. Always pass paths through `models.strip_host_path()`.
4. **Zero `pickle` Execution**: Use `pickletools.genops()` only; never `import pickle` to deserialize untrusted inputs.
5. **Schema Contract Separation**: Internal analyzer bugs (missing `rule`, non-canonical `severity`, host-path leak) must fail fast (`strict_internal=True` -> `SchemaContractError`); untrusted external input errors must never crash (`strict_internal=False` -> `evidence["_input_warnings"]`).
6. **4-Key Envelope Compatibility**: `scan` and `normalize_verdict_envelope()` preserve the exact 4 top-level keys (`execution`, `findings`, `route`, `verdict`).
7. **Circular Import & Zero-Orphan Discipline**: See [docs/ARCHITECTURE_MAP.md](docs/ARCHITECTURE_MAP.md) §3B for the generated import inventory. Gate #8 enforces `orphan_count == 0` and `unaccounted_verify == 0`. Do not use careless top-level imports as a replacement for a boundary; keep lazy loading where the Gate proves the acyclic graph.
8. **Scoped Format Authority & Atomic Domain Packs**: `plugins/auto/` may NEVER claim `authority="format"`. Reviewed Domain Packs under `plugins/packs/<pack>/pack.toml` may claim `authority="format"` ONLY for a concrete `in_domain` (`not in {"", "any", "artifact"}`), must never eagerly import analyzer Python modules before execution, and must roll back atomically on any rejected domain/tool.
9. **Deterministic Canonical Merkle JSON**: `evidence_bundle.canonical_json_bytes()` must NEVER route through optional C/Rust serializers (`orjson`/`msgspec`) whose float/set output can diverge across environments or `PYTHONHASHSEED`.
10. **Generated Docs, Clean Ledger & Version Discipline**: Never commit local benchmark noise to `latency_ledger.jsonl` (isolate `REWB_LATENCY_LEDGER` / `REWB_STATE_DIR` during local runs). Never reuse a published release version/tag; follow [docs/MAINTENANCE_PLAN.md](docs/MAINTENANCE_PLAN.md) and keep `docs/ARCHITECTURE_MAP.md` + `docs/QUALITY_INVENTORY.md` synced.

## 4. Mandatory Verification Commands Before Commit
```bash
python generate_arch_map.py --impact <module_or_symbol>  # REQUIRED before deleting/refactoring any file or symbol
python -m ruff check . --no-cache                        # Must be 0 errors
python scripts/check_maintenance.py                      # Cache, fixture & pricing contract regressions
python scripts/check_quality.py                          # Release guard & doctor contract regressions
python scripts/quality.py check-docs                     # Generated QUALITY_INVENTORY.md drift check
python benchmark_gate.py                                 # Must be 8/8 gates PASS (0 orphans, 0 unaccounted verify)
python ci_runner.py                                      # All registered checks, FULL-ENV
python ci_runner.py --clean-env                          # Same checks with optional imports masked
python generate_arch_map.py --write                      # Refresh AST map if modules/imports changed
python scripts/quality.py docs                           # Refresh QUALITY_INVENTORY.md if version/registry changed
```

## 5. External Tools Available for Deep Graph Inspection
- `python -m tach ...` (Rust AST dependency & boundary checker)
- `python corpus_eval.py` (real sample SHA-256 Precision/Recall benchmark in `.corpus_cache/`, git-ignored; a missing cache is not a 52-sample run). Skip `GROW=1` unless a live evaluation run is requested: it writes runtime samples into the ledger too.

## 6. API-Extraction Lessons (Permanent)

Before claiming that an API inventory for a Unity/Android artifact is exhaustive:

- **tool-graph is first-pass triage, not the API extractor.** Protected Unity apps hide business endpoints in runtime-decrypted config, not in static DEX strings.
- `apk-core` counters must be read with scope: one observed XAPK had `dex_count=11`, `dex_analyzed=8`, `so_count=0`; all native libraries were in a separate config split.
- `apk-cert-c2` `external_url_count` is not an inventory and `external_urls_sample` is only a sample. A zero-finding report only means no matching rule fired.
- `apk-arm64` findings do not decrypt IL2CPP metadata or Obfuz constants. Check the metadata header; if parsing fails, record it as a blocker, not as "no API".
- Observed case: 24 config endpoints plus one runtime-only `pre_login_v4` path came from live-process memory/traffic. Static URL lists were dominated by SDK noise; the same host also served SDK telemetry. Classify by path and evidence, never by host alone.
- Do not put host paths, live tokens, app secrets or raw device identifiers in the repository copy.
- When an app stalls before its UI or a captured endpoint looks forgeable: startup gates are layered (installer/licence, app-namespace TLS trust, then application login). A fix for one does not prove the others; verify with the next real request.
- On modern Android, the app's real CA store may be `/apex/com.android.conscrypt/cacerts` inside the app's mount namespace, not `/system/etc/security/cacerts`. Verify with a captured HTTP exchange, not with `ls`.
- Signature/body checks vary per endpoint. An accepted forged body is not impact until an authoritative state endpoint changes; if a fresh-state claim was already consumed, a later concurrency test proves nothing.
- Limit memory/Frida scans and fuzz sweeps: restart hung Frida, read `/proc/<pid>/mem` in bounded chunks as the actual uid, and state exactly which heap/range was dumped. Missing literals in one heap are not proof that no route exists.

## 7. Cross-Surface Exposure Graph Direction & Verified Boundaries (Permanent)

Read [docs/CROSS_SURFACE_ARCHITECTURE.md](docs/CROSS_SURFACE_ARCHITECTURE.md) before modifying or extending cross-surface extraction.

- **Unify, do not silo:** Deep Secret Hunting, Web/JS Bundle & API Surface Extraction, Commercial Mobile Auditing (APK/IPA/Flutter/React Native), and Repo/Git History/Cloud/CI scanning live in **one connected cross-surface graph** (`src/toolgraph_sec/fusion/cross_surface_graph.py`, verified by `verify/verify_cross_surface.py`) linked via 3 shared pivot entities (`SecretEntity` SHA-256 digests, `EndpointEntity`, `CloudInfraEntity`). Do not build disconnected single-purpose scanners.
- **Respect the verified architectural boundaries** when extending surfaces:
  1. `universal_artifact_router.classify_artifact()` routes directories to `"workspace"` before `_sync_deep_routes()` and `workspace_sept_deep_scanner.SKIP_DIRS` skips `.git`; Git history walking belongs in `cross_surface_graph.extract_git_history_surface()`, never in file-only `router.detect_domain()`.
  2. `plugins/packs/` `[[deep_routes]]` is **exclusive single-family dispatch** — never hijack `.apk`/`.js` built-in stacks. Use the non-hijacking `universal_artifact_router.register_surface_enricher(families, fn)` hook for parallel enrichment.
  3. Keep malware-C2 anchors (`ioc_extractor_simd.py`) separate from appsec secret/route/cloud extractors (`cross_surface_graph.py`); never emit cleartext secrets (SHA-256 digests + redacted previews only).
  4. Specialized peelers (`.js.map` `sourcesContent`, `.git/objects`, Flutter `libapp.so`, React Native Hermes, `resources.arsc`, nested `docker.tar -> layer.tar -> app.asar`) run inside `cross_surface_graph.py` rather than weakening `fixpoint_decomposer.py`'s binary caps.
  5. Multi-artifact correlation operates on report/surface lists (`correlate_cross_surface` + `campaign_correlator_graph.py` `surface_entities` pivots + `datalog_poc_reasoner` multi-hop chains), not single-file `REG` ports.
