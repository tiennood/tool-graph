# Changelog

All notable changes to `tool-graph` (`toolgraph-sec`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [8.0.3] - 2026-12-23

### Fixed & Documentation
- **Docker Image Packaging Fix (`Dockerfile`, `docker-compose.yml`)**: Added missing `COPY --chown=rewb:rewb src/ ./src/` and build-time `tool-graph doctor --json` verification to `Dockerfile` (the `8.0.2` GHCR container image omitted `src/toolgraph_sec/`; PyPI wheel and sdist `8.0.2` were unaffected), and updated `docker-compose.yml` to reference `ghcr.io/tiennood/tool-graph:latest`.
- **GitHub & Operator Documentation Sync (`README.md`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/CROSS_SURFACE_ARCHITECTURE.md`)**: Updated `SECURITY.md` supported versions (`8.0.x`), aligned `CONTRIBUTING.md` / `AGENTS.md` / `README.md` with `v8.0.x` Domain Packs, canonical `src/toolgraph_sec/` layout, `32` MCP tools, and recorded the cross-surface exposure graph architecture and code-verified falsification audit.

## [8.0.2] - 2026-12-23

### Architecture & Extensibility
- **Declarative Domain Packs & Zero-`if/else` Router (`plugin_loader.py`, `typed_graph.py`, `router.py`, `universal_artifact_router.py`, `planner_runtime.py`, `compiled_hypergraph.py`)**:
  - Added atomic `plugins/packs/<pack>/pack.toml` loading (`load_pack()`), onboarding `[[domains]]` (`DomainLattice.register_domain()` + `DomainLattice.detect()`), `[[tools]]` (`Registry.register_lazy_tool()` with `_LazyToolCallable` and `_LAZY_IMPORT_LOCK` thread-safe deferred module loading), and `[[deep_routes]]` (`register_deep_route()`) with zero core router `if/else` edits and lattice-versioned planner/router cache invalidation (`LAT._version`).
  - Added scoped `authority = "format"` enforcement: forbidden in `plugins/auto/`, permitted in reviewed `plugins/packs/<pack>/pack.toml` only when `in_domain` is a concrete format (`in_domain not in {"", "any", "artifact"}`), plus two-phase atomic pack validation so any rejected tool or cyclic domain rolls back the entire pack cleanly.
  - Wired `plugins/packs/*/*.{toml,py}` into `setup.py` wheel assets and `run_suite.py` shared cache hashing, and expanded `plugin_loader._protected_core_names()` to dynamically cover all repository Python modules.
- **Backend- & Hash-Seed-Invariant Merkle Canonical JSON (`evidence_bundle.py`)**: Replaced optional C-backend dispatch in `canonical_json_bytes()` with deterministic `_canonical_normalize()` (`-0.0 -> 0.0`, sorted `set`/`frozenset`, strict finite floats, UTF-8 `json.dumps`), guaranteeing identical RFC 6962 Merkle roots and Ed25519 signatures across `[native]` (`orjson`/`msgspec`) and pure-stdlib (`--clean-env`) environments while cutting the `core/evidence_bundle -> tools/fast_serializer` coupling (`+0` new layer violations, `33` unchanged).
- **Release Evidence Clean-Checkout Isolation (`.github/workflows/release.yml`, `.github/workflows/ci.yml`, `scripts/quality.py`)**: Isolated `REWB_LATENCY_LEDGER` and `REWB_STATE_DIR` during `scripts/quality.py benchmark` and restored CRLF checkout cleanliness after `generate_arch_map.py --write` on Windows runners so `ci_runner.evidence_commit()` stays bound during release verification.

## [8.0.1] - 2026-12-23

### Performance & Algorithms
- **Default Compiled Bitmask Hypergraph Planner (`scan_driver.py`, `compiled_hypergraph.py`, `planner_runtime.py`)**: Switched `analyze()` default solver from `best_first` to `hypergraph` (retaining automatic fallback to `best_first` on policy/depth edge cases), slashing cold-domain archive scans (`data/smi.deb`) from `1,416.7 ms` to `19.2 ms` (`73.8x` faster) and cold PE scans from `2,891.5 ms` to `955.0 ms` with `0/35` cost parity deviations.
- **Proven-Unreachable Fast Exit & Depth-Aware Steiner Extraction (`compiled_hypergraph.py`, `planner_runtime.py`)**: Added `status_out["unreachable"]` (certified only when neither derived policy rejection nor multi-input truncation occurred), cutting unreachable queries from `9–41 ms` to `<1.1 ms`, and made backward `_collect()` depth-aware (`rem_depth`) to backtrack onto shorter valid plans within `max_depth`.
- **Order-Invariant State Pruning & Lattice Hashing (`typed_graph.py`, `planner_runtime.py`)**: Cached `PortSpec.__hash__` / `OutDomain.__hash__`, memoized `product_is_subtype` and `DomainLattice._parent_targets`, converted `_rpg()` to an incremental inverted index with cached `_output_port_with_key`, and replaced `best_first` slot-key `seen` with a Pareto `(cost, depth)` frontier over `(producer, PortSpec)` multisets — cutting `best_first` pushes by `59%–85%`.

### Architecture, Packaging & Verification
- **Full 585-File AST Architecture & Boundary Audit (`generate_arch_map.py`, `docs/ARCHITECTURE_MAP.md`)**: Expanded scanning to all `585` Git-visible `.py` files (including `promote/`), prioritized physical `src/toolgraph_sec/<subpkg>` layer classification (reducing false `L6_Aux` from `103` to `8`), added AST verification for all `201` root compatibility shims, separated `zero_indegree_breakdown` from unexplained orphans, surfaced `dynamic_import_sccs` (`2` lazy cycles) and `33` physical subpackage upward edges, and added transitive `--impact` plus `--diff BASELINE.json`.
- **528/528 Graph Oracle Parity (`verify_graph_oracle.py`)**: Included registered `adapter` nodes and enforced the all-different input constraint in `reachable_ports()`, achieving `528/528` agreement (`256` reachable, `272` infeasible, `0` disagreements, `0` budget inconclusive).
- **Packaging, Doctor & Release Quality Controls (`setup.py`, `src/toolgraph_sec/servers/doctor.py`, `scripts/quality*.py`, `docs/MAINTENANCE_PLAN.md`, `docs/QUALITY_INVENTORY.md`)**: Bundled `latency_ledger.jsonl` and `rewb_config.toml` into built wheels, added offline `tool-graph doctor`, and wired non-editable wheel install smoke tests plus fail-closed release evidence guards (`scripts/quality.py`).

## [8.0.0] - 2026-12-18

### Changed
- **PEP 562 Package Layout (`src/toolgraph_sec/`)**: Reorganized production modules into `core`, `primitives`, `analyzers`, `fusion`, `exporters`, `routing`, `servers`, and `tools` subpackages with lazy top-level exports (`toolgraph_sec.__init__`) and `201` root compatibility shims preserving legacy flat imports.
- **Known Packaging Note**: The published `8.0.0` wheel omitted `latency_ledger.jsonl` and `rewb_config.toml` (resolved in source for `8.0.1`).

## [7.6.2] - 2026-12-18

### Security
- **Closed 6 Adversarial Static-Bypass Probes (`fixpoint_decomposer.py`, `script_auditor.py`, `universal_artifact_router.py`, `package_ecosystem_deep_scanner.py`)**:
  - Content/magic verification before `_REENTRY_SKIP_NAMES` skip (blocks malware disguised as `LICENSE`/`README`).
  - Risk-prioritized archive member ranking before `MAX_ARCHIVE_MEMBERS = 24` truncation (blocks 30+ padding-file eviction bypasses).
  - Sub-millisecond in-process secret (`AKIA...`, `ghp_...`, PEM private keys) & disguised-script (`eval(atob(...))`, `powershell -enc`) detection on re-entered archive children (`_reentry_depth > 0`).
  - Encrypted ZIP member fail-closed detection (`container.archive.encrypted_opaque_payload` -> `warn`) and supply-chain live-ref scanning inside `.whl` packages (`0` FP on benign wheels).
- **Primary-Branch Fail-Open Closure (`universal_artifact_router.py`)**: Returns `inconclusive` (via `plan_status="degraded"`) instead of silent `allow` if all primary branches crash with 0 findings.
- **Daemon Host-Path Sandbox (`warm_daemon.py`, `granian_server.py`)**: Added opt-in `REWB_ALLOWED_ROOT` enforcement returning HTTP `403 Forbidden` (`target_outside_allowed_root`) for local paths escaping the configured sandbox root.
- **SSRF DNS-Rebinding TOCTOU Pinning (`ml_model_supplychain_analyzer.py`)**: Pins TCP connections directly to the pre-validated public IP while preserving TLS SNI (`server_hostname=host`).
- **Adversarial CI Lock #70 (`verify_adversarial_bypasses.py`, `ci_runner.py`)**: Locked all 9 fixes into `70/70` cross-OS CI (`FULL-ENV` & `CLEAN-ENV`) with zero latency/precision regression (`P1 p90 = 202 ms`, `OVERALL p90 = 459 ms`, `OVERALL F1 = 0.981`, `MALWARE-ONLY F1 = 1.000`).

## [7.6.1] - 2026-12-18

### Security & Performance
- **SSRF & HTTP-Redirect DNS-Rebinding Guard (`ml_model_supplychain_analyzer.py`)**: Added `_validate_public_http_url()` + `_SsrfSafeRedirectHandler` (`max_redirections=5`) resolving DNS pre-connect and on every `301/302/303/307/308` redirect hop, blocking loopback, private, link-local, metadata (`169.254.169.254`), and non-`http(s)` targets.
- **Daemon Server-Side `REWB_ALLOW_LIVE_NETWORK` Opt-In Lock (`warm_daemon.py`, `granian_server.py`)**: Defaults outbound live-network scanning to `False` at the daemon boundary unless operators explicitly set `REWB_ALLOW_LIVE_NETWORK=1`.
- **Zero Silent `except Exception: pass` Repo-Wide (`58 -> 0`)**: Replaced all 58 silent catch-all blocks across production modules with narrowed exception tuples and structured debug logging.
- **Fixpoint Re-Entry Latency Breakthrough (`universal_artifact_router.py`)**: Eliminated per-child external subprocess fan-out (`opengrep`/`gitleaks`/`deep_budget_orchestrator`) on benign archive children (`_reentry_depth > 0`), slashing **P1 `p90` from `5.94 s` to `209 ms` (`28.4x` faster)** and **OVERALL `p90` from `1.29 s` to `468 ms` (`p50 = 12 ms`)** while maintaining **`OVERALL F1 = 0.981` / `MALWARE-ONLY F1 = 1.000` (`0` FP, `0` FN)**.
- **Ponytail Codebase Deduplication (`-779` net production lines across 60+ files)**: Removed dead `_reenter_extracted_children`, centralized `models.{hash_file_sha256, extract_sha256, dedup_findings, dicts_to_findings, has_embedded_pe}` (using Python 3.11+ `hashlib.file_digest`), `typed_graph.known_domain`, `rego_policy_compiler.normalize_policy_input`, and `native_accelerators.{get_lief, get_capstone, get_z3}` while keeping `sccs = 4`, `orphans = 0`, `129` tools / `0` Kendall inversions.

## [7.6.0] - 2026-12-17

### Added
- **Universal Bounded Fixpoint Worklist & Keyless Multi-Format Decomposer (`fixpoint_decomposer.py`, `universal_artifact_router.py`)**: Automatically peels nested `.eml`/MHTML MIME attachments, `.zip`/`.tar`/`.gz`/`.xz`/`.bz2` archives, OOXML (`word|xl|ppt/embeddings/*`, `vbaProject.bin`), PDF `/EmbeddedFile` Flate streams, RTF `\objdata`, PowerShell `-EncodedCommand` UTF-16LE Base64, inline `b64decode`/`atob` + `zlib`/`gzip`, and embedded supply-chain live refs (`hf://`, `https://huggingface.co/...`, `from_pretrained(...)`, `pkg:`, untrusted `oci://`/`docker://`, `git+https://`) up to bounded `max_depth` with SHA-256 cycle deduplication and fail-closed encrypted ZIP/PDF handling (`container.archive.encrypted_opaque_payload`, `doc.pdf.encrypted_opaque_payload` -> minimum `warn`).
- **Full 129-Tool `@REG.tool` Lattice Unification (`planner_runtime.py`, `latency_ledger.jsonl`, `plugin_loader.py`)**: Registered all 11 previously standalone primitives & vertical analyzers (`fixpoint_decomposer`, `primitive_*`, `ml_model`, `smart_contract_evm`, `iac_cicd`, `email_phishing`, `web_url`, `ip_domain`) onto `typed_graph.REG` (`118 -> 129` tools) with empirical `latency_ledger.jsonl` calibration (**`0` Kendall inversions**, **`0` RPG/binding truncations**).
- **Zero-Download Hugging Face HTTP-Range Supply-Chain Scanner (`ml_model_supplychain_analyzer.py`, `primitive_live_resolver.py`)**: Audits remote Hugging Face model repos (`hf://org/repo` & `https://huggingface.co/org/repo`) via surgical HTTP `Range` reads for SafeTensors headers, PyTorch ZIP/ZIP64 `pickletools.genops` streams, two-stage GGUF KV `chat_template` SSTI (`512 KB -> 8 MiB`, catching CVE-2024-34359 `Retr0REG/gguf-ssti`), `config.json` `auto_map` AST sinks, `weight_map` path traversal, and HF `?securityStatus=true` / HTTP `401/403` quarantine detection (`63,932x` bandwidth reduction on `9.04 GB` `nvidia/Llama-3.1-Nemotron-Nano-4B-v1.1`).
- **Provenance-DAG Z3 Datalog Ingestion & Multi-Layer PoC Closure (`datalog_poc_reasoner.py`, `verify_fixpoint_self_connect.py`, `ci_runner.py`)**: Feeds live `provenance_dag.edges` into `z3.Fixedpoint(engine="datalog")` (`100%` semi-naive parity), proves exact intermediate Dominator Root-Cause Cuts, and generates standalone RAM-peeling `fixpoint_chain_proof` PoCs (`exit=1 VULNERABILITY_PROVEN` vs `exit=0 CLEAN_VERIFIED`). Locked in `ci_runner.py` as CI check #69 (`69/69` PASS across `FULL-ENV` and `CLEAN-ENV`).
- **IaC Precision & Fusion Dedup Breakthrough (`iac_cicd_supplychain_analyzer.py`, `universal_artifact_router.py`)**: Added Dockerfile `ADD http://`, Netcat reverse shell, linear $O(N)$ GHA untrusted-expression scanner, and `_fuse_findings` echo deduplication — lifting the 52-sample real-world corpus benchmark to **`OVERALL F1 = 0.981`** (`26/26` TP, `1` `warn` FP, `0` FN) and **`MALWARE-ONLY F1 = 1.000`** (`26/26` TP, `26/26` TN, **`0` FP, `0` FN**).

## [7.5.3] - 2026-12-17

### Added
- **AV-Safe Compressed & Masked YARA-X Disk Cache (`yara_rule_compiler_cache.py`, `_FORMAT_VERSION = 2`)**: Enveloped serialized `.yrx` bytecode with `zlib` (`level=1`, `256 MiB` anti-bomb cap) + 64 KiB-chunked C-level `BLAKE2b-64B` XOR stream masking and automatic `v1` `.yrx` purge. Shrinks on-disk YARA-Forge cache by **57%** (`8.46 MB -> 3.66 MB`), speeds cold YARA-Forge load by **`3.45x`**, and eliminates Windows Defender false positives (`Trojan:JS/Webshell.DSK1!MTB`) on literal rule strings at rest.
- **CVE ZIP & TAR Symlink-Escape Detection + Datalog PoC Parity (`primitive_recursive_unpacker.py`, `datalog_poc_reasoner.py`, `verify_datalog_poc.py`)**: Detects UNIX `S_IFLNK` (`0o120000`) ZIP entries and TAR symbolic/hard links escaping the extraction root (`container.archive.symlink_escape`, `high`, MITRE `T1036`, zero FP on internal relative symlinks) and generates runnable non-destructive `reproducer_py` PoCs via `tool-graph gen-poc`.
- **Malformed/Overlapping PE Header & Forged Brand-Relay Email Detection (`elf_pe_callgraph_taint.py`, `email_phishing_forensics.py`)**: Fixed unguarded `fast_pe_mmap.mmap_pe_sections()` exception on malformed PEs and added `native.pe.overlapping_or_sectionless_header` (`e_lfanew < 0x40` or zero-section executable PE), RFC 7208 `Received-SPF: fail|softfail`, and 3-way forged brand `Message-ID` relay spoofing — lifting 52-sample real-world benchmark F1 to **`0.946`** (`Recall = 1.000`, `0` FN, `0` Err) in `balanced` mode and **`0.939`** (`Precision = 1.000`, **`0` FP**) in `malware-only` mode.
- **Wheel Hygiene & Zero-Orphan Lock (`setup.py`, `generate_arch_map.py`, `benchmark_gate.py`)**: Excluded repo-only CI/research scripts from end-user PyPI wheels and tightened Gate #8 (`arch_boundary`) to enforce **`orphan_count == 0`**.

## [7.5.2] - 2026-12-17

### Added
- **Container Vertical Re-Entry, Polyglot EOF Fan-Out & 7 Operational Control Locks (`universal_artifact_router.py`, `ci_runner.py`, `benchmark_gate.py`, `install_git_hooks.py`, `setup_tools.py`)**: Wired direct-child `max_depth=0` container re-entry (`outer.zip -> app.apk -> libhook.so`), EOF-appended polyglot archive fan-out, ISO 32000-1 `%PDF-` 1024-byte masquerade routing, Gate #8 `arch_boundary` (`8/8` gates), `68/68` portable CI checks (`--clean-env` + `--impact-git`), 2-OS release verification (`ubuntu-latest` + `windows-latest`), and Windows Winsock HTTP 401/429 request-drain stability (`verify_routing_pivots.py`).

## [7.5.0] - 2026-12-17

### Added
- **Unified Z3 Datalog Multi-Hop Reasoner & Non-Destructive PoC Generator (`datalog_poc_reasoner.py`, `verify_datalog_poc.py`)**: Deterministic C++ `z3.Fixedpoint(engine="datalog")` multi-hop reachability over `BitVecSort(16)` with pure-Python semi-naive parity verification, exact graph dominator root-cause cuts (`root_cause_cuts`), and standalone non-destructive regression PoCs (`tool-graph gen-poc`, `POST /v1/reason/poc`, MCP tool #32 `rewb_datalog_poc`).

## [7.4.0] - 2026-12-17

### Added
- **Ecosystem Adoption Surface & Verdict Policy Profiles (`action.yml`, `mcp_installer.py`, `universal_artifact_router.py`, `verify_v74_ecosystem.py`)**: Added 1-line GitHub Marketplace Action (`action.yml` with automatic SARIF upload), `tool-graph mcp-install` (`claude-desktop`, `claude-code`, `cursor`, `windsurf`, `vscode`), `--profile balanced|strict|malware-only`, general AWS/GCP/Azure Terraform storage rules, and full `granian_server.py` route parity (`40` routes).

## [7.3.0] - 2026-12-17

### Added
- **Rust Granian ASGI, 64-Bit Bitmask Fusion & CaDiCaL SAT Backend (`granian_server.py`, `bitmask_fusion_engine.py`, `convergence_formal_verifier.py`, `verify_perf_v73.py`)**: `12,000+ RPS` loopback ASGI server, `1.84 µs/eval` 128-bit integer bitmask kill-chain evaluator (`72/72` Z3 XOR equivalence), and C++ CaDiCaL 1.9.5 formal verification (`13.3x` faster, `16.2 ms`).

## [7.2.2] - 2026-12-16

### Added
- **5 Inline Capture/Enforce Decision Adapters (`enforcement_adapters.py`, `integrations/`, `verify_enforcement_adapters.py`)**: Falco/Tetragon/Wazuh EDR (`POST /v1/edr/event`), Squid ICAP/1.0 (`icap-daemon`) & `mitmproxy` (`POST /v1/proxy/scan`), PE-sieve/CAPE memory triage (`POST /v1/capture/triage`), Kubernetes `admission.k8s.io/v1` ValidatingAdmissionWebhook (`POST /v1/k8s/validate`), and Git pre-receive / CI gate (`integrations/git-pre-receive-hook.sh`).

## [7.1.2] - 2026-12-16

### Added
- **PyPI OIDC Trusted Publishing (`toolgraph-sec`), Schema Mapping Manifesto & Planner Memoization (`models.py`, `typed_graph.py`, `planner_runtime.py`, `corpus_eval.py`, `verify_schema_contract.py`)**: Published `toolgraph-sec` to PyPI and `ghcr.io/tiennood/tool-graph`, enforced `models.normalize_finding()` / `strip_host_path()` across all exporters (Gate #7 `schema_contract`), memoized lattice subtype/supertype lookups (`6.09x` faster cold suite), and added 52-sample external SHA-256 benchmark (`corpus_eval.py`).

## [7.0.0] - 2026-12-16

### Added
- **5-Primitive Universal Decomposition Engine (`docs/V7_FIVE_PRIMITIVES.md`)**: Major architecture release consolidating universal artifact coverage into 5 composable primitives wired into `universal_artifact_router.py` (`auto-deep`) and locked in `plugin_loader.CORE_NAMES`:
  1. **Primitive 1 — Recursive Container Unpacker (`primitive_recursive_unpacker.py`, `unpack-deep`, `route_family="recursive_container"`)**: Pure-stdlib ZipSlip/TarSlip-safe unpacker (`max_depth=3`, `max_members=64`, `max_total_bytes=32 MiB`) for `.asar` (Electron Chromium Pickle + JSON table), `.ipa` (`Info.plist`/entitlements/Mach-O), `.deb` (`ar` + `control.tar.*`/`data.tar.*`), `.iso` (ISO 9660), and `.zip`/`.tar`/`.tgz`, emitting `container.asar.hidden_preload_or_exec`, `container.ipa.dangerous_entitlement_or_ats_bypass`, `container.deb.maintainer_script_exec`, and `container.iso.executable_lure_dropper`.
  2. **Primitive 2 — Declarative Text/Markup/Log Engine (`primitive_declarative_text.py` + `rules/declarative_formats.toml`, `decl-scan`, `route_family="declarative_text"`)**: Pure-stdlib `tomllib` + `re` rule engine (zero weights; future text/markup/log formats plug in via TOML only) covering `.svg`, `.har`, `.pem`/`.key`/`.jwt`/`.kubeconfig`, `CloudTrail`, `Sysmon`, `Zeek`, and SBOM logs, emitting `markup.svg.script_or_event_xss`, `log.har.credential_or_bearer_leak`, `crypto.key.private_key_material`, `crypto.jwt.alg_none_or_weak_secret`, `log.cloudtrail.root_or_iam_escalation`, and `log.sysmon.encoded_powershell_or_lsass`.
  3. **Primitive 3 — Live Reference Resolver (`primitive_live_resolver.py`, `resolve-ref`, `route_family="live_ref"`)**: Pure-stdlib, offline-safe (`live_network=False` default, never hijacks local files) classifier/resolver for `git+https://...`, `github.com/owner/repo`, `docker://...`, `oci://...`, `pkg:pypi/...`, and `pkg:npm/...`, emitting `ref.purl.typosquat_or_malicious_pattern`, `ref.git.untrusted_hook_or_repo_ref`, and `ref.oci.unpinned_latest_or_untrusted_registry`.
  4. **Primitive 4 — Forensic Binary Parser (`primitive_forensic_binary.py`, `forensic-scan`, `route_family="forensic_binary"`)**: Pure-stdlib `sqlite3` + `struct` magic-byte parser (`SQLite format 3\x00`, `regf`, `MDMP`), emitting `forensic.sqlite.credential_or_c2_table`, `forensic.reg.run_key_or_ifeo_persistence`, and `forensic.dmp.lsass_or_credential_dump`.
  5. **Primitive 5 — Universal Unknown-Blob Fallback (`universal_artifact_router.py`)**: Routes any unrecognized file through magic/Magika + entropy + YARA-X + IOC/carver so no artifact is ever dropped as unsupported.
- **72-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.container.trojanized_app_bundle`, `killchain.markup.svg_or_har_credential_theft`, `killchain.forensic.persistence_and_credential_dump`, and `killchain.ref.supply_chain_typosquat_install`, formally proving all **`72/72`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation (`0` counterexamples).
- **Verification**: `verify_wave68.py` added to `run_suite.py` (**94/94 PASS**) and `ci_runner.py` (**57** CI checks), `ruff=0`, `126` tools, `0` Kendall inversions, `72/72` Z3 rules proved, `6/6` `benchmark_gate.py` gates (`fusion_parity` `0` phantom).

## [6.3.0] - 2026-12-16

### Added
- **Cross-OS External Tool Installer (`setup_tools.py`, `tool_manifest.json`)**: Pure-stdlib `tool-graph setup-tools` CLI (`rewb.setup_tools.v1`) with pinned versions, direct GitHub Release URLs, and verified SHA-256 checksums across `windows_amd64`, `linux_amd64`, and `darwin_arm64` for 12 zero-Java binaries (`rg`, `fd`, `gitleaks`, `trivy`, `syft`, `httpx`, `nuclei`, `subfinder`, `dnsx`, `tlsx`, `katana`, `opengrep`) plus optional `jadx` (`--with-jadx`). Verifies SHA-256 strictly before extraction (aborting and deleting temp files on mismatch) and installs to `%LOCALAPPDATA%\tool-graph\bin` on Windows or `~/.local/share/tool-graph/bin` (`XDG_DATA_HOME`) on Linux/macOS.
- **Cross-OS Binary Discovery & Non-Blocking `auto-deep` Hints (`workspace_sept_deep_scanner.py`, `ip_domain_recon_analyzer.py`, `web_url_surface_analyzer.py`, `universal_artifact_router.py`)**: Unified `setup_tools.default_bin_dir()` lookup across Windows/Linux/macOS; `auto_deep_scan()` never performs silent network I/O when optional tools are absent, emitting `missing_optional_tools` + `setup_hint` (or opt-in `--auto-setup`).
- **Standalone Parallel CI Runner (`ci_runner.py`, `.github/workflows/ci.yml`)**: Replaced inline `python -c` CI blocks with `ci_runner.py` (`ThreadPoolExecutor(max_workers=4)`, per-check isolated temp `REWB_LATENCY_LEDGER` + `REWB_STATE_DIR`, `$GITHUB_STEP_SUMMARY` Markdown table) and cached `python setup_tools.py --only rg,fd,tlsx,katana` across `ubuntu-latest` and `windows-latest`.
- **Verification**: `verify_wave67.py` added to `run_suite.py` and `ci_runner.py` (**93/93 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `68/68` Z3 rules proved, `6/6` `benchmark_gate.py` gates).

## [6.2.0] - 2026-12-16

### Added
- **Permanent `fusion_parity` Gate #6 (`benchmark_gate.py`)**: Statically extracts every rule and prefix predicate from `convergent_apk_fusion.py` and verifies every single predicate is emitted in production analyzer code (outside `_self_check`), permanently preventing phantom kill-chain predicates (`6/6` gates).
- **Email & Phishing API / MCP / Explorer Parity (`mcp_server_stdio.py`, `warm_daemon.py`, `openapi_spec.py`, `sdk_client_generator.py`, `live_explorer_ui.py`)**: Added `rewb_email_scan` (**31 MCP tools**, `SERVER_VERSION = "6.2.0"`), Bearer-authenticated `POST /email-scan` (**35 routes**, `DEFAULT_API_VERSION = "6.2.0"`, `35/35` Python/TypeScript SDK parity), and Explorer v8 `68/68` Z3 badge + Tab 12 `/email-scan` & omni-endpoint support.
- **Deterministic Network & Web Predicates (`ip_domain_recon_analyzer.py`, `web_url_surface_analyzer.py`)**: Added real deterministic emitters for `net.dns.dangling_cname_or_takeover`, `net.tls.rogue_ja3_or_mismatched_sni`, `web.url.ssrf_or_internal_target`, and `web.crawl.hidden_js_endpoint`, plus offline-safe `run_httpx_probe()` and `run_nuclei_scan()` (`skipped_offline` by default).
- **Verification**: `verify_wave66.py` added to `run_suite.py` (**92/92 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `68/68` Z3 rules proved, `6/6` `benchmark_gate.py` gates including `fusion_parity`).

### Fixed
- **ML Model Supply-Chain Parsing (`ml_model_supplychain_analyzer.py`)**: Opened `.pt`/`.pth`/`.ckpt` PyTorch ZIPs directly on disk (capping only individual `.pkl` member reads instead of truncating the outer ZIP at 16 MB), read exact SafeTensors 8-byte header lengths up to 64 MB, and fixed Pickle Protocol-4 `MEMOIZE` index desync + `BINUNICODE8` stack tracking.
- **Universal Router Precedence & Magic-First Classification (`universal_artifact_router.py`, `ip_domain_recon_analyzer.py`)**: Routed bare domains to network only when `not Path(raw_target).exists()`, expanded the non-domain local file extension deny-list (35+ extensions), prioritized executable/container magic bytes (`MZ`/`PE`, `\x7fELF`, Mach-O, ZIP/APK, WASM, GGUF, Pickle) before text extensions so renamed PE/ELF binaries cannot bypass native analysis and ASCII Python `.pth` hooks route to `source_code`, and preserved `message`/`swc` fields in `_finding_to_dict()`.
- **Live `tlsx` CLI Flag Conflict (`ip_domain_recon_analyzer.py`)**: Removed conflicting `-san`/`-cn` flags from `tlsx` invocation (`-json` already includes SAN/CN).
- **Concolic & Fusion Wiring (`concolic_c2_protocol_fuzzer.py`, `convergent_apk_fusion.py`, `deep_budget_orchestrator.py`)**: Emitted standard `"rule"`/`"message"` keys in `concolic_c2_protocol_fuzzer.py`, normalized `"rule_id"`/`"summary"` fallbacks in fusion/orchestrator, and fixed `"cfg.wl2."` -> `"attribution.cfg."` + `"concolic.trigger."` fusion trigger prefixes.
- **Analyzer Precision Hardening (`smart_contract_evm_analyzer.py`, `email_phishing_forensics.py`, `iac_cicd_supplychain_analyzer.py`)**: Stripped Vyper `#` comments and Solidity/Vyper string literals, bounded reentrancy per function block, stopped EVM opcode scanning at `0xFE`/CBOR metadata; added `re.IGNORECASE` URL matching, scanned inline HTML/text parts with `filename=`, and aligned `Return-Path` by registrable parent domain; stripped YAML/Dockerfile/Terraform `#` comments, scoped Terraform `0.0.0.0/0` to `ingress` blocks, and checked Dockerfile `USER` after the final `FROM` stage.
- **Suite Cache Soundness (`run_suite.py`)**: Hashed shared config/ledger/plugin/YARA inputs, `REWB_*` environment variables, and `_EXTRA_DYNAMIC_DEPS` dynamic-loader edges into `compute_check_hash()`.

## [6.1.0] - 2026-12-16

### Added
- **Email & Phishing Forensics Analyzer (`email_phishing_forensics.py`)**: Pure-stdlib `email.policy.default` offline analyzer (`rewb.email_phishing_forensics.v1`, basename-only zero-PII evidence) classifying `.eml` and `.mht`/`.mhtml` artifacts to detect `email.auth.spf_dkim_dmarc_fail`, `email.header.display_name_or_replyto_spoof`, `email.body.phishing_link_or_homograph` (via offline `web_url_surface_analyzer.inspect_url`), and `email.attachment.executable_or_double_ext` via CLI `email-scan` and `auto-deep` (`route_family="email_phishing"`).
- **68-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.email.spoofed_credential_phish` and `killchain.email.malicious_attachment_dropper`, proving all **`68/68`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation (`0` counterexamples).
- **Verification**: `verify_wave65.py` added to `run_suite.py` (**91/91 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `68/68` Z3 rules proved).

## [6.0.0] - 2026-12-16

### Added
- **Omni-Artifact Security Engine (`v6.0.0` Major Release) & Architecture Guide (`docs/V6_OMNI_ARCHITECTURE.md`)**: Unified documentation and runtime surface spanning all 15 binary/APK layers, Web/URL/Domain/IP, IaC/CI-CD, AI/ML models, Smart Contracts/EVM, 12 external engines, and Explorer v8 (`12` pure-DOM tabs).
- **30-Tool MCP `2024-11-05` Stdio Server (`mcp_server_stdio.py`)**: Expanded from 28 to **30 native MCP tools** (`SERVER_VERSION = "6.0.0"`) adding `rewb_evm_scan` and `rewb_auto_deep` while preserving all 28 prior tools and legacy `--mcp` `["scan"]`.
- **34-Route `warm_daemon`, OpenAPI 3.1.0 & SDK Generator v3 (`warm_daemon.py`, `openapi_spec.py`, `sdk_client_generator.py`)**: Added Bearer-authenticated `POST /evm-scan` and `POST /auto-deep` (`DEFAULT_API_VERSION = "6.0.0"`, **34 routes**) and upgraded Python + TypeScript SDK generation to v3 with `34/34` route parity.
- **66-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added cross-surface omni kill-chains `killchain.omni.cross_surface_c2_exfil` and `killchain.omni.supply_chain_backdoor_deploy`, proving all **`66/66`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation (`0` counterexamples).
- **Verification**: `verify_wave64.py` added to `run_suite.py` (**90/90 PASS milestone**, `ruff=0`, `126` tools, `0` Kendall inversions, `66/66` Z3 rules proved).

## [5.8.0] - 2026-12-16

### Added
- **Smart Contract & EVM Static Analyzer (`smart_contract_evm_analyzer.py`)**: Pure-stdlib static analyzer (`rewb.smart_contract_evm.v1`, zero hand-tuned weights) classifying Solidity (`.sol`), Vyper (`.vy`), and EVM bytecode (`.evm`) to detect `evm.sol.reentrancy_external_call_before_state`, `evm.sol.delegatecall_untrusted_target`, `evm.sol.tx_origin_auth_bypass`, `evm.sol.selfdestruct_or_arbitrary_suicide`, and `evm.sol.hidden_mint_or_owner_drain` via CLI `evm-scan` and `auto-deep` (`route_family="smart_contract_evm"`).
- **28-Tool MCP `2024-11-05` Stdio Server (`mcp_server_stdio.py`)**: Added `rewb_ml_scan` (`ml_model_supplychain_analyzer.analyze_ml_model_artifact`, `SERVER_VERSION = "5.8.0"`) while preserving all 27 prior tools and legacy `--mcp` `["scan"]`.
- **32-Route `warm_daemon` & OpenAPI 3.1.0 Spec (`warm_daemon.py`, `openapi_spec.py`)**: Added Bearer-authenticated `POST /ml-scan` (`DEFAULT_API_VERSION = "5.8.0"`) bringing `warm_daemon` and OpenAPI 3.1.0 to **32 routes**.
- **64-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.evm.reentrancy_or_delegatecall_drain` and `killchain.evm.owner_rugpull_or_tx_origin_hijack`, proving all **`64/64`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave63.py` added to `run_suite.py` (**89/89 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `64/64` Z3 rules proved).

## [5.7.0] - 2026-12-16

### Added
- **Zero-Execution AI/ML Model Supply-Chain Analyzer (`ml_model_supplychain_analyzer.py`)**: Pure-stdlib `pickletools.genops` (never imports `pickle`, zero deserialization execution) + binary header analyzer (`rewb.ml_model_supplychain.v1`) classifying PyTorch ZIP (`.pt`/`.pth`/`.ckpt`), Pickle (`.pkl`), SafeTensors (`.safetensors`), GGUF (`.gguf`), and ONNX (`.onnx`) artifacts to detect `ml.pickle.dangerous_global_exec`, `ml.pickle.reduce_or_build_gadget`, `ml.gguf.jinja_ssti_template`, `ml.onnx.external_data_path_traversal`, and `ml.safetensors.malformed_or_polyglot_header` via CLI `ml-scan` and `auto-deep` (`route_family="ml_model"`).
- **Live Explorer UI v8 (`live_explorer_ui.py`)**: Upgraded to **12 zero-CDN pure-DOM tabs** (`0` `innerHTML`/`outerHTML`/`document.write`, strict CSP) adding **Tab 12: IaC / CI-CD & AI/ML Model Supply-Chain Matrix** (`iac_ml_supplychain`).
- **62-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.ml.pickle_deserialization_rce` and `killchain.ml.model_template_or_path_escape`, proving all **`62/62`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave62.py` added to `run_suite.py` (**88/88 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `62/62` Z3 rules proved).

## [5.6.0] - 2026-12-16

### Added
- **60/60 Z3 Formal Proof Milestone (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.iac.public_cloud_data_exposure` and `killchain.cicd.supply_chain_remote_dropper`, formally proving all **`60/60`** kill-chain rules in Z3 4.13.0 across Soundness (`UNSAT`), Monotonicity (`UNSAT`), Non-Vacuity (`SAT`), and Authority & Lattice Isolation (`0` counterexamples).
- **LPT-Scheduled `run_suite.py` & `suite_xdist_plugin.py`**: Added Longest-Processing-Time-First (LPT) scheduling persisted in `rewb_suite_cache.json` (starting slowest uncached checks first) + `--xdist` / `suite_xdist_plugin.py` (`python -m pytest -p suite_xdist_plugin -n auto` / `--testmon`, zero `*test*` filenames) running isolated `verify_*.py` checks in parallel.
- **27-Tool MCP `2024-11-05` Stdio Server (`mcp_server_stdio.py`)**: Added `rewb_iac_scan` (`iac_cicd_supplychain_analyzer.analyze_iac_artifact`, `SERVER_VERSION = "5.6.0"`) while preserving all 26 prior tools and legacy `--mcp` `["scan"]`.
- **31-Route `warm_daemon` & OpenAPI 3.1.0 Spec (`warm_daemon.py`, `openapi_spec.py`)**: Added Bearer-authenticated `POST /iac-scan` (`DEFAULT_API_VERSION = "5.6.0"`) bringing `warm_daemon` and OpenAPI 3.1.0 to **31 routes**.
- **Verification**: `verify_wave61.py` added to `run_suite.py` (**87/87 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `60/60` Z3 rules proved).

## [5.5.0] - 2026-12-16

### Added
- **IaC & CI/CD Supply-Chain Analyzer (`iac_cicd_supplychain_analyzer.py`)**: Pure-stdlib + optional `trivy config` offline analyzer (`rewb.iac_cicd_supplychain.v1`) classifying `Dockerfile`, Kubernetes manifests, Terraform (`.tf`), and GitHub Actions workflows (`.github/workflows/*.yml`) to detect `cicd.gha.pull_request_target_injection`, `cicd.gha.unpinned_third_party_action`, `cicd.gha.broad_write_all_permissions`, `cicd.gha.remote_script_pipe_exec`, `iac.container.privileged_or_host_escape`, `iac.container.root_user_or_latest_tag`, `iac.container.remote_script_pipe_exec`, `iac.tf.public_wildcard_ingress_or_iam`, and `iac.tf.unencrypted_storage_or_public_acl` via CLI `iac-scan` and `auto-deep` (`route_family="iac_cicd"`).
- **Rust `fd` Fast Directory Walker (`workspace_sept_deep_scanner.py`)**: Added generic `discover_fd_binary()` and `fd_fast_walk()` (with automatic `os.walk` fallback, skipping `SKIP_DIRS`, exposing `fd_available`) for high-throughput workspace traversal.
- **58-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.cicd.workflow_injection_secret_exfil` and `killchain.iac.privileged_container_host_escape`, proving all **`58/58`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave60.py` added to `run_suite.py` (**86/86 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `58/58` Z3 rules proved).

## [5.4.0] - 2026-12-16

### Added
- **Rust SIMD `ripgrep 16.0.0` AVX2 Workspace Prefilter (`workspace_sept_deep_scanner.py`)**: Added generic `discover_ripgrep_binary()` and `ripgrep_fast_prefilter()` (with automatic pure-Python fallback, exposing `ripgrep_available`) for 20×–50× faster string/IOC prefiltering across large workspaces.
- **ProjectDiscovery `tlsx v1.5.0` Deep TLS/JA3/SAN Probe (`ip_domain_recon_analyzer.py`)**: Added `discover_tlsx_binary()` and opt-in `run_tlsx_probe(target, *, live_network=False)` (strictly `status="skipped_offline"` with zero network I/O by default / in `--self-check`, exposing `tlsx_available`).
- **ProjectDiscovery `katana v1.9.0` JS & Endpoint Crawler (`web_url_surface_analyzer.py`)**: Added `discover_katana_binary()` and opt-in `run_katana_crawl(url, *, live_fetch=False, depth=2)` (strictly `status="skipped_offline"` with zero network I/O by default / in `--self-check`, exposing `katana_available`).
- **`SUITE`-Append-Safe AST Cache in `run_suite.py`**: Computes the runner-logic fingerprint from the AST of `run_suite.py` excluding top-level `SUITE`/`FULL_SUITE` lists, so registering new wave verifiers never invalidates cached results for unchanged checks (`0.30 s` warm validation).
- **56-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.web.hidden_js_endpoint_exfil` and `killchain.net.rogue_tls_ja3_c2_channel`, proving all **`56/56`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave59.py` added to `run_suite.py` (**85/85 PASS milestone**, `ruff=0`, `126` tools, `0` Kendall inversions, `56/56` Z3 rules proved).

## [5.3.0] - 2026-12-16

### Added
- **26-Tool MCP `2024-11-05` Stdio Server v6 (`mcp_server_stdio.py`)**: Expanded from 24 to **26 native MCP tools** adding `rewb_web_scan` (`web_url_surface_analyzer.inspect_url`) and `rewb_net_recon` (`ip_domain_recon_analyzer.analyze_network_target`) while preserving 100% backward compatibility with all 24 prior tools and legacy `--mcp` `["scan"]`.
- **30-Route `warm_daemon` & OpenAPI 3.1.0 Spec (`warm_daemon.py`, `openapi_spec.py`)**: Added 2 Bearer-authenticated, offline-safe routes (`POST /web-scan`, `POST /net-recon`) bringing `warm_daemon` and OpenAPI 3.1.0 to **30 routes** with zero overhead on `POST /scan`.
- **Live Explorer UI v7 (`live_explorer_ui.py`)**: Upgraded to **11 zero-CDN pure-DOM tabs** (`0` `innerHTML`, strict CSP) adding **Tab 11: Web / URL / Domain / IP Surface & Network Kill-Chains** (`web_network`).
- **Optional ProjectDiscovery `subfinder` & `dnsx` Probes (`ip_domain_recon_analyzer.py`)**: Generic CI-safe binary discovery (`%LOCALAPPDATA%/tool-graph/bin` / `PATH`, disabled by default in offline mode, opt-in via `live_network=True`, zero network I/O in `--self-check`).
- **Sub-Second Memoized `run_suite.py`**: Added per-run `_file_ast_cache` & `_file_hash_cache` memoization for transitive import closure hashing, cutting warm 83+ check validation from `15.11 s` to **`< 1.0 s`**.
- **54-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.web.ssrf_or_open_redirect_chain` and `killchain.net.subdomain_takeover_or_dangling_dns`, proving all **`54/54`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave58.py` added to `run_suite.py` (**84/84 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `54/54` Z3 rules proved).

## [5.2.0] - 2026-12-16

### Added
- **Web / URL Surface Analyzer (`web_url_surface_analyzer.py`)**: Pure-stdlib lexical & HTTP/TLS analyzer (`rewb.web_url_surface.v1`, strictly offline by default, zero network I/O in `--self-check`) detecting IDN punycode (`xn--`), mixed-script homographs, raw IPv4/IPv6 URLs, `@` userinfo tricks, `data:`/`javascript:` payloads (`web.url.phishing_or_homograph`, `T1566.002`), missing CSP/HSTS + wildcard CORS (`web.http.weak_security_headers`), external-origin password forms / hidden iframes / obfuscated JS (`web.http.credential_harvester_or_obf_js`, `T1056.003`), and self-signed/expired TLS (`web.tls.self_signed_or_expired`), with generic CI-safe optional discovery for `httpx` (`v1.13.1`) and `nuclei` (`v3.11.1`) via CLI `web-scan`.
- **IP & Domain Reconnaissance Analyzer (`ip_domain_recon_analyzer.py`)**: Pure-stdlib network target classifier (`url`/`ipv4`/`ipv6`/`domain`/`not_network`) and offline/opt-in analyzer (`rewb.ip_domain_recon.v1`, `0.245 ms` self-check) detecting RFC1918/bogon/public IP scope (`net.ip.untrusted_public_c2_endpoint`, `T1071`), high-entropy DNS tunneling/DGA (`net.dns.tunneling_or_dga`, `T1071.004`), and fast-flux / missing SPF+DMARC (`net.dns.fast_flux_or_missing_auth`) via CLI `net-recon`.
- **Network-Aware Universal `auto-deep` Router (`universal_artifact_router.py`)**: Classifies URL, domain, and IPv4/IPv6 targets before filesystem checks so `auto-deep` routes seamlessly to `web_url_surface_analyzer` and `ip_domain_recon_analyzer` without `FileNotFoundError`.
- **AST Transitive Import-Closure Cached `run_suite.py`**: Added `--workers N`, `--no-cache`/`--all`, `--only`, and `--clear-cache` with a pure-stdlib AST import-closure + subprocess `.py` reference SHA-256 cache stored in OS temp (never dirtying the repo), enabling 10×–30× faster incremental verification alongside `pytest-xdist`/`pytest-testmon`.
- **52-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.web.phishing_credential_harvester` and `killchain.net.malicious_c2_infrastructure`, proving all **`52/52`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave57.py` added to `run_suite.py` (**83/83 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `52/52` Z3 rules proved).

## [5.1.0] - 2026-12-16

### Added
- **50/50 Z3 Formal Proof Milestone (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.apk.full_stack_runtime_compromise` (`T1574`/`T1027.002`) and `killchain.native.vmp_concolic_backdoor` (`T1027`/`T1497`), formally proving all **`50/50`** kill-chain rules in Z3 4.13.0 (`3.90 s`) across Soundness (`UNSAT`), Monotonicity (`UNSAT`), Non-Vacuity (`SAT`), and Authority & Lattice Isolation.
- **Live Explorer UI v6 (`live_explorer_ui.py`)**: Upgraded to **10 zero-CDN pure-DOM tabs** (`17.03 µs` render, `50,093 B`, `0` `innerHTML`, strict `default-src 'none'` CSP) adding **Tab 10: 15-Layer Exhaustive Stack & 50/50 Z3 Matrix** with interactive `POST /pcv-prove` & `POST /evasion-audit` cards.
- **28-Route `warm_daemon` & OpenAPI 3.1.0 Spec (`warm_daemon.py`, `openapi_spec.py`)**: Added 3 Bearer-authenticated, rate-limited routes (`POST /pcv-prove`, `POST /pcv-verify`, `POST /evasion-audit`) bringing `warm_daemon` and OpenAPI 3.1.0 (`version="5.1.0"`) to **28 routes** with zero overhead on `POST /scan`.
- **Verification**: `verify_wave56.py` added to `run_suite.py` (**82/82 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `50/50` Z3 rules proved).

## [5.0.0] - 2026-12-16

### Added
- **Unified 16-Branch / 15-Layer Live Exhaustive `--deep` Engine (`deep_budget_orchestrator.py`)**: Wired Layers 13–15 (`vm_devirt_scan`, `concolic_c2_scan`, `cfg_wl2_fingerprint`) unconditionally as Branches 14–16 alongside all prior static/native/APK/runtime layers (`10.18 s` wall time across all 16 parallel branches on a 160 MB 4-DEX APK, `48/48` Z3 kill-chain fusion, exact 4-key envelope `["execution", "findings", "route", "verdict"]`).
- **Live ADB Auto-Install, Frida Auto-Start & `/proc/<pid>/maps` RWX/SO Snapshotter (`adb_frida_dynamic_bridge.py`)**: Upgraded Layer 9 runtime bridge with `auto_install=True` (`adb install -r -g`), `auto_start_frida=True` (`/data/local/tmp/frida-server -D`), and `parse_proc_maps_snapshot()` (`7.83 µs` median) detecting anonymous `rwxp` mappings and injected/writable-dir `.so`/`.dex` regions.
- **24-Tool MCP `2024-11-05` Stdio Server v5 (`mcp_server_stdio.py`)**: Expanded from 20 to **24 native MCP tools** (`SERVER_VERSION = "5.0.0"`) adding `unpack_ram_blobs`, `deobf_unicorn_z3`, `analyze_kernel_pcap`, and `devirt_vm_handlers` while keeping 100% backward compatibility with all 20 prior tools.
- **Verification**: `verify_wave55.py` added to `run_suite.py` (**81/81 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `48/48` Z3 rules proved).

## [4.4.0] - 2026-12-16

### Added
- **Layer 10 — Runtime Memory Unpacker (`runtime_memory_unpacker.py`)**: Read-only Frida memory-scanner JS + pure-Python RAM carver (`rewb.runtime_unpack.v1`, `273.8 µs` median) carving validated DEX (`035`..`040`) and ELF32/64 blobs from memory dumps and re-feeding carved ELFs into `apk_native_so_analyzer` & `apk_arm64_so_disasm` (`runtime.unpack.inmemory_dex_carved`, `runtime.unpack.inmemory_elf_carved`) via CLI `unpack-ram`.
- **Layer 11 — Unicorn CPU Micro-Emulator & Z3 BitVec Opaque-Predicate Prover (`native_unicorn_z3_deobf.py`)**: Bounded ARM64 & x86_64 decryptor-stub micro-emulation (`unicorn 2.1.4`, `15.88 ms` warm) recovering encrypted strings/URLs (`native.deobf.encrypted_string_recovered`, `T1140`) + Z3 `BitVec` opaque-predicate proof (`15.03 ms`, `native.deobf.opaque_predicate_detected`, `T1027.009`) via CLI `deobf-unicorn`.
- **Layer 12 — Pure-Python PCAP & Kernel `strace` Analyzer (`kernel_pcap_trace_analyzer.py`)**: Zero-dependency classic PCAP parser (TLS ClientHello SNI, DNS QNAME, HTTP `Host:`, raw public IPv4 beacons -> `network.pcap.c2_sni_or_beacon`, `T1071`) + `strace` syscall log analyzer (`memfd_create`, `ptrace`, `mprotect(PROT_EXEC)`, staging `execve`, external `connect` -> `kernel.syscall.raw_exec_or_ptrace`, `T1106`, `169 µs` self-check) via CLI `kernel-pcap`.
- **Layer 13 — VM Handler Lifting & Devirtualizer (`vm_handler_devirt_analyzer.py`)**: Capstone ARM64/x86_64 indirect-jump dispatch-loop detector (`vm.devirt.dispatch_loop_detected`, `T1027.002`) + stack-VM bytecode lifter to Z3 `BitVec` symbolic expressions for constant/symbolic key recovery (`vm.devirt.symbolic_key_recovered`, `T1140`) via CLI `vm-devirt`.
- **Layer 14 — Z3 Concolic Trigger Solver & Offline Mock C2 Responder (`concolic_c2_protocol_fuzzer.py`)**: Z3 `BitVec` path-constraint solver (`18.88 ms` warm median) synthesizing verified concrete witnesses for hidden magic/epoch/XOR trigger gates (`concolic.trigger.hidden_branch_unlocked`, `T1497`) + zero-network-I/O `OfflineMockC2Responder` (`concolic.c2.protocol_schema_inferred`, `T1071`) via CLI `concolic-c2`.
- **Layer 15 — Cross-Binary Weisfeiler-Lehman (WL-2) CFG Fingerprinter (`cross_binary_cfg_fingerprint.py`)**: Register- and address-agnostic WL-2 CFG graph hashing (`rewb.cfg_fingerprint.v1`, exact `fractions.Fraction` multiset Jaccard `1/1` across renamed/re-addressed ARM64 & x86_64 functions vs `0/1` unrelated) emitting `attribution.cfg.known_malware_function_reuse` (`T1587.001`) via CLI `cfg-fingerprint`.
- **48-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added 6 Layer 10–15 cross-branch kill-chain rules (`killchain.unpack.inmemory_payload_exec`, `killchain.deobf.unicorn_hidden_c2`, `killchain.kernel.syscall_c2_exfil`, `killchain.vm.devirtualized_key_dropper`, `killchain.concolic.unlocked_c2_trigger`, `killchain.attribution.reused_malware_family`), proving all **`48/48`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave54.py` added to `run_suite.py` (**80/80 PASS milestone**, `ruff=0`, `126` tools, `0` Kendall inversions, `48/48` Z3 rules proved).

## [4.3.0] - 2026-12-16

### Added
- **Layer 9 ADB & Frida Read-Only Runtime Bridge (`adb_frida_dynamic_bridge.py`)**: CI-safe runtime instrumentation bridge (`rewb.adb_frida_dynamic.v1`, `7.42 µs` event parser) with generic `adb`/`frida` + Android AVD/emulator auto-discovery (`discover_emulators()`, basename/bool only, 0 host paths, opt-in `--boot-emulator`), read-only JS hooks (`dlopen`, `android_dlopen_ext`, `mprotect(PROT_EXEC)`, `DexClassLoader`, `SSL_write`), and deterministic findings (`runtime.frida.rwx_mprotect_or_unpack`, `runtime.frida.dynamic_dex_or_so_load`, `runtime.frida.c2_plaintext_endpoint`), wired as **Branch 13 (`runtime_frida_probe`)** in `deep_budget_orchestrator.py` and CLI `frida-probe`.
- **37.8× Multi-DEX JADX Speedup (`apk_jadx_sast_bridge.py`)**: Targets the smallest non-empty `classes*.dex` in multi-DEX APKs with `--no-res --no-imports --no-debug-info -j 4`, cutting live 4-DEX JADX->Opengrep latency from `60.9 s` to **`1.61 s` (`37.8×` speedup)**.
- **`.init_array` + `SHT_DYNSYM` Targeted ARM64 Disassembly (`apk_arm64_so_disasm.py`)**: Maps `.init_array` constructors and prioritized exported functions (`JNI_OnLoad`, `RegisterNatives`, `hook*`, `trampoline*`, `init*`) via `PT_LOAD` (`p_vaddr -> p_offset`) with zero-copy `mmap` slices (`70 ms–290 ms`, `0` FP).
- **AXML Package <-> X.509 Vendor Certificate Mismatch Detector (`apk_cert_c2_extractor.py`)**: Pure-stdlib Android Binary XML `package` extraction cross-checked against X.509 Subject/Org to emit `apk.cert.suspicious_self_signed_repackage` (`high`, `T1553.002`) with `0` FP on clean release APKs.
- **42-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.runtime.frida_unpacked_c2` (`T1027.002`/`T1071`) and `killchain.apk.forged_cert_hook_mod` (`T1553.002`/`T1574`), proving all **`42/42`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave53.py` added to `run_suite.py` (**79/79 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `42/42` Z3 rules proved).

## [4.2.0] - 2026-12-16

### Added
- **Unconditional ARM64/ARM `.so` Disassembly & Inline-Hook Scanner (`apk_arm64_so_disasm.py`)**: Bounded in-memory Capstone (`CS_ARCH_ARM64` + `CS_ARCH_ARM`, pure-opcode 4-byte LE fallback) disassembler (`rewb.apk_arm64_disasm.v1`, `67.47 ms` across 16 `.so` libs with `0` FP) inspecting ALL `lib/*/*.so` executable segments for AArch64 `ADRP+ADD+BR` / `LDR+BR` inline-hook trampolines (`apk.arm64.inline_hook_trampoline`, `T1574`) and raw `SVC #0` syscall evasion (`apk.arm64.raw_syscall_evasion`, `T1106`) via CLI `apk-arm64`.
- **Pure-Python DEX `ACC_NATIVE` <-> ELF `.so` JNI Bridge Tracer (`apk_jni_bridge_tracer.py`)**: Zero-dependency DEX ULEB128 `class_data` + ELF `SHT_DYNSYM`/`PT_DYNAMIC` symbol tracer (`rewb.apk_jni_bridge.v1`, `396 ms–413 ms` on 4-DEX APKs) constructing the exact Java `native` <-> `.so` bridge table and emitting `apk.jni.dynamic_register_natives` (`T1027`) and `apk.jni.hooked_native_bridge` (`T1574`) via CLI `apk-jni`.
- **APK X.509 Certificate & Hardcoded C2/Webhook Extractor (`apk_cert_c2_extractor.py`)**: Parses `META-INF/*.RSA|*.DSA|*.EC` PKCS#7 certificates + APK Signing Block v2/v3 magic (`"APK Sig Block 42"`) and scans all `classes*.dex` + `lib/*/*.so` for token-redacted Discord/Telegram webhooks, executor-key APIs, and raw non-private IPv4:port endpoints (`rewb.apk_cert_c2.v1`), emitting `apk.cert.debug_or_resigned` and `apk.c2.hardcoded_endpoint_or_webhook` via CLI `apk-cert-c2`.
- **Unconditional 8-Layer `--deep` Sweep & 40-Rule Z3 Formal Proof (`deep_budget_orchestrator.py`, `apk_jadx_sast_bridge.py`, `convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Wired Layers 5–8 (`apk_arm64_disasm`, `apk_jni_bridge`, `apk_cert_c2`, plus `budget_s >= 15` JADX->Opengrep SAST) unconditionally into `run_deep_scan()`, added `killchain.apk.arm64_inline_hook_jni` (`T1574`/`T1106`) and `killchain.apk.resigned_c2_dropper` (`T1071`/`T1553`), and proved all **`40/40`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave52.py` added to `run_suite.py` (**78/78 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `40/40` Z3 rules proved).

## [4.1.0] - 2026-12-16

### Added
- **Adversarial Evasion Robustness Auditor (`adversarial_evasion_audit.py`)**: Zero-weight perturbation auditor (`rewb.adversarial_evasion.v1`, `129.8 µs` median) running deterministic single-layer ablation, extension-spoof masquerade resilience, and overlay-padding invariance to compute exact `fractions.Fraction` `survival_rate_exact`, `survived_count`, and `evasion_k` consistency against `deep_verdict_explainer` via CLI `evasion-audit`.
- **Zero-Copy Semantic Binary & APK Trojanization Diff (`binary_patch_diff_analyzer.py`)**: Zero-copy differential analyzer (`rewb.binary_diff.v1`, `1.52 ms` median PE diff) comparing `orig` vs `modded` APKs (`classes*.dex` SHA-256 + injected `lib/*/*.so` ELF/hook analysis -> `diff.apk.injected_native_library`, `diff.apk.dex_repackaged_delta`) and PE/ELF binaries (`packing_ratio` vs measured threshold, RWX sections, dangerous API deltas -> `diff.binary.added_rwx_or_injection_api`, `diff.binary.packing_regression`) via CLI `diff-binary`.
- **20-Tool MCP `2024-11-05` Stdio Server v4 (`mcp_server_stdio.py`)**: Expanded from 18 to **20 native MCP tools** (`SERVER_VERSION = "4.1.0"`) adding `auto_deep_scan` and `prove_verdict_pcv` while preserving 100% backward compatibility with all 18 prior tools.
- **38-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.diff.trojanized_apk_mod` (`T1195.002`/`T1574`) and `killchain.diff.backdoored_binary_patch` (`T1554`), proving all **`38/38`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave51.py` added to `run_suite.py` (**77/77 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `38/38` Z3 rules proved).

## [4.0.0] - 2026-12-16

### Added
- **Proof-Carrying Verdict (`PCV`) Certificates (`policy_proof_carrying_verdict.py`)**: Offline-verifiable cryptographic + formal verdict bundle (`rewb.proof_carrying_verdict.v1`, `23.73 ms` build / `23.92 ms` verify) combining basename-only findings, a 3-part **Z3 4.13.0 SMT Witness** (Boolean kill-chain entailment, threshold compliance `UNSAT`, and `evasion_k` optimality `UNSAT` proving no `< evasion_k` layers can hit all MWCs), `deep_verdict_explainer` summary, and Ed25519 signature rejecting 1-bit tamper via CLI `pcv-prove`.
- **Universal Zero-Config `auto-deep` Artifact Router (`universal_artifact_router.py`)**: Single-command deep dispatcher (`rewb.universal_deep.v1`, `routes={apk, oci_container, package, wasm, document, firmware, native_binary, source_code, generic, workspace}`) classifying any file or directory via Magika + magic bytes + extension, executing the specialized deep stack + `convergent_apk_fusion` + `deep_verdict_explainer` (`evasion_k`) + optional `signed_deep_verdict_pack` via CLI `auto-deep`.
- **Single-Command Community Health & Invariant Auditor (`community_health_audit.py`) & v4.0.0 Architecture Guide (`docs/V4_ARCHITECTURE_GUIDE.md`)**: Automated open-source invariant gate (`rewb.community_health.v1`, `7/7` checks: `cost_model` `0` inversions, `36/36` Z3 rules proved, `25` OpenAPI routes, `18` MCP tools, `9` pure-DOM tabs with `0` `innerHTML`, `0` `*test*`/PII/secrets, and all 6 governance files) via CLI `health-audit`.
- **Verification**: `verify_wave50.py` added to `run_suite.py` (**76/76 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `36/36` Z3 rules proved).

## [3.7.0] - 2026-12-16

### Added
- **Bipartite Campaign Correlator & MITRE Navigator v4.5 Exporter (`campaign_correlator_graph.py`)**: Pure-stdlib Artifact <-> Indicator bipartite graph engine (`rewb.campaign_correlator.v1`, `0.504 ms` median on 50-artifact corpus, basename-only zero-PII) computing Union-Find campaign connected components (`>= min_shared` shared indicators), exact `fractions.Fraction` pairwise Jaccard similarity, ranked pivot indicators, and MITRE ATT&CK Navigator v4.5 JSON layers via CLI `campaign-correlate`.
- **PDF & OOXML Stage-2 Payload Deep Extractor (`document_payload_deep_extractor.py`)**: Pure-stdlib bounded extractor (`rewb.doc_payload_deep.v1`, `8.353 ms` self-check) inspecting PDF streams (bounded `zlib.decompressobj`) for `/JavaScript`/`/JS`/`/Launch`/`/OpenAction`/`/AA` (`doc.pdf.js_or_launch_action`) and embedded ELF/PE/Mach-O/ZIP executables (`doc.pdf.embedded_executable`), plus OOXML `*.rels` remote template injection (`doc.ooxml.external_template_injection`) and `vbaProject.bin` / `embeddings/*.bin` shell launchers (`doc.ooxml.vba_macro_with_shell`) via CLI `doc-deep`.
- **25-Route Python & TypeScript SDK Generator v2 (`sdk_client_generator.py`)**: Upgraded to v2.0.0 (`0.288 ms` generation, `ast.parse` + `py_compile` + balanced-TS verified) covering all **25** OpenAPI 3.1.0 routes and **19** component schemas including `scan(..., deep=..., budget_s=...)`, `explain_deep`/`explainDeep`, `deep_pack`/`deepPack`, and `verify_deep_pack`/`verifyDeepPack`.
- **36-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.doc.macro_stage2_dropper` (`T1566.001`/`T1059`) and `killchain.doc.pdf_active_exploit_dropper` (`T1204.002`/`T1027`), proving all **`36/36`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave49.py` added to `run_suite.py` (**75/75 PASS milestone**, `ruff=0`, `126` tools, `0` Kendall inversions, `36/36` Z3 rules proved).

## [3.6.0] - 2026-12-16

### Added
- **IoT Firmware & Embedded ELF Deep Analyzer (`firmware_elf_iot_analyzer.py`)**: Pure-stdlib read-only `mmap` scanner (`rewb.firmware_deep.v1`, `105 µs` self-check / `20.32 ms` per 1 MiB composite image, up to 32 MiB) detecting U-Boot `uImage` / SquashFS / CPIO / JFFS2 headers (`fw.fs.squashfs_or_uboot_image`), embedded multi-arch ELF32/64 binaries (`fw.fs.embedded_elf_binary`), redacted root shadow/telnet credentials (`fw.fs.hardcoded_shadow_or_cred`), and init/rcS shell backdoors (`fw.fs.backdoor_init_script`) via CLI `fw-scan`.
- **25-Route `warm_daemon` & OpenAPI 3.1.0 Spec (`warm_daemon.py`, `openapi_spec.py`)**: Added 3 Bearer-authenticated, rate-limited routes (`POST /explain-deep`, `POST /deep-pack`, `POST /deep-pack/verify`) bringing `warm_daemon` and OpenAPI 3.1.0 (`version="3.6.0"`) to **25 routes** with zero overhead on `POST /scan`.
- **Live Explorer UI v5 (`live_explorer_ui.py`)**: Upgraded to **9 zero-CDN pure-DOM tabs** (`15.16 µs` render, `44,172 B`, `0` `innerHTML`, strict CSP) adding **Tab 8: Deep Layer Attribution & Evasion Resilience** (`evasion_k`, layer Shapley/Banzhaf, MWCs) and **Tab 9: External Engines & Input Surface** (12 engines + `34/34` Z3 badge).
- **34-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.firmware.backdoor_root_image` (`T1542`/`T1078`) and `killchain.native.packed_cfg_evasion` (`T1027`/`T1055`), proving all **`34/34`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave48.py` added to `run_suite.py` (**74/74 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `34/34` Z3 rules proved).

## [3.5.0] - 2026-12-16

### Added
- **Native PE/ELF Call-Graph & Control-Flow Sink Reachability Analyzer (`elf_pe_callgraph_taint.py`)**: Zero-copy `mmap` + bounded Capstone disassembly (`max_insns=1024`, `max_funcs=64`, pure-stdlib fallback, `rewb.native_callgraph.v1`, `2.49 ms` median on a 460.6 MB PE / `2.82 ms` on a 1.1 MB PE) detecting co-occurring dangerous native control-flow chains (`native.cfg.rwx_loader_chain`, `native.cfg.process_injection_chain`, `native.cfg.anti_debug_trap`) via CLI `cfg-scan`.
- **Zero-Dependency WebAssembly Deep Bytecode Analyzer (`wasm_bytecode_deep_analyzer.py`)**: Pure-stdlib WebAssembly v1 (`\x00asm\x01\x00\x00\x00`) LEB128 section parser (`rewb.wasm_deep.v1`, `54 µs` self-check) inspecting sections `0..12` to emit `wasm.import.wasi_fs_or_net`, `wasm.data.embedded_binary_payload` (ELF/PE/Mach-O/ZIP magics + measured `config.settings().packing.threshold`), and `wasm.code.obfuscated_or_miner` via CLI `wasm-scan`.
- **Cryptographically Signed Deep-Verdict Pack (`signed_deep_verdict_pack.py`)**: Portable offline-verifiable bundle (`rewb.signed_deep_pack.v1`, `142.3 µs` build / `108.9 µs` offline verify) combining basename-sanitized deep report, exact `Fraction` layer Shapley/Banzhaf + `evasion_k` explanation, RFC 6962 Merkle root + per-section inclusion proofs, and domain-separated Ed25519 signature detecting 1-bit tamper in findings, explanation, or signature via CLI `deep-pack`.
- **32-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.native.verified_cfg_injector` (`T1055`) and `killchain.wasm.wasi_payload_dropper` (`T1027`/`T1105`), proving all **`32/32`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave47.py` added to `run_suite.py` (**73/73 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `32/32` Z3 rules proved).

## [3.4.0] - 2026-12-16

### Added
- **JADX -> Opengrep APK Java AST SAST Bridge (`apk_jadx_sast_bridge.py`)**: Generic CI-safe JADX discovery (`REWB_JADX_BIN` -> `%LOCALAPPDATA%/tool-graph/bin` -> `PATH`, graceful `available=False`) running bounded decompilation (`--no-res --deobf-min 3 --threads-count 2`) into an ephemeral temp directory and piping decompiled Java sources into `opengrep_ast_scanner` (with pure-stdlib fallback) + `convergent_apk_fusion` (`rewb.apk_jadx_sast.v1`, `155.4 ms` self-check firing `killchain.apk.decompiled_rce_hook`, 0 PII) via CLI `apk-sast`.
- **18-Tool MCP `2024-11-05` Stdio Server v3 (`mcp_server_stdio.py`)**: Expanded from 12 to **18 native MCP tools** (`SERVER_VERSION = "3.4.0"`) adding `scan_deep`, `apk_core_inspect`, `apkid_detect`, `magika_verify`, `scan_container_oci`, and `scan_package_ecosystem` while preserving 100% backward compatibility with all 12 prior tools.
- **Exact Layer-Level Shapley/Banzhaf & Counterfactual Evasion Explainer (`deep_verdict_explainer.py`)**: Zero-weight `fractions.Fraction` cooperative-game explainer (`rewb.deep_explainer.v1`, `162.1 µs` median for 6 active layers) grouping deep findings by independent detection layer (`manifest`, `dex`, `native_so`, `apkid`, `magika`, `yarax`, `opengrep`, `gitleaks`, `trivy`, `oci`, `pkg`, `killchain`) to compute exact layer-level Shapley (`sum == 1/1`), Penrose-Banzhaf, Minimal Winning Coalitions, and minimum simultaneous-evasion resilience (`evasion_k = min_hitting_set(MWCs)`) via CLI `explain-deep`.
- **Verification**: `verify_wave46.py` added to `run_suite.py` (**72/72 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `30/30` Z3 rules proved).

## [3.3.0] - 2026-12-16

### Added
- **Opengrep v2.1.0 Multi-Language AST SAST Scanner (`opengrep_ast_scanner.py`)**: Generic CI-safe binary discovery (`REWB_OPENGREP_BIN` -> `%LOCALAPPDATA%/tool-graph/bin` / `~/.local/bin` -> `PATH`, graceful `available=False`) shipping an embedded zero-weight Python/JS/TS/Java YAML rulepack (`rewb.opengrep_ast.v1`, `151 ms–259 ms` live scans, `0` FP on `SafeLoader`, basename-only zero-PII evidence) emitting `sast.opengrep.code_exec`, `sast.opengrep.deserialization`, `sast.opengrep.command_injection`, and `sast.opengrep.dynamic_class_loading` via CLI `sast-scan`.
- **Gitleaks v8.30.1 Secret Scanner with Mandatory Redaction (`gitleaks_secret_scanner.py`)**: Generic CI-safe binary discovery (`rewb.gitleaks_scan.v1`, `330 ms` live scan, `authority="enrichment"`) redacting all raw secret strings to `sha256_prefix` + `length` (never leaking secret material in findings or evidence) to emit `secret.gitleaks.private_key_material` and `secret.gitleaks.credential_leak` via CLI `secret-scan`.
- **30-Rule Z3 Formal Proof & Opt-In Workspace SAST/Secret Fusion (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`, `workspace_sept_deep_scanner.py`)**: Added `killchain.sast.rce_with_secret_exfil` (`T1059`/`T1552`) and `killchain.apk.decompiled_rce_hook` (`T1574`/`T1406`), proving all **`30/30`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation, and wired opt-in `--sast` / `--secrets` flags into `scan-dir`.
- **Verification**: `verify_wave45.py` added to `run_suite.py` (**71/71 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `30/30` Z3 rules proved).

## [3.2.0] - 2026-12-16

### Added
- **OCI Container & Docker `.tar` Layer Scanner (`oci_container_layer_scanner.py`)**: Pure-stdlib bounded in-memory scanner (`rewb.oci_container_scan.v1`, `1.855 ms` self-check) supporting both Docker `docker save` (`manifest.json` + `layer.tar`) and OCI Image Layout (`oci-layout` + `index.json` + `blobs/sha256/*`), tracking `.wh.*` / `.wh..wh..opq` whiteouts, rejecting `..` path traversal, and detecting `oci.config.root_user`, `oci.config.env_secret_or_pipe`, `oci.layer.suid_binary`, `oci.layer.tmp_executable`, and `oci.layer.path_traversal` via CLI `oci-scan`.
- **Ecosystem Package Supply-Chain Deep Scanner (`package_ecosystem_deep_scanner.py`)**: Pure-stdlib bounded scanner (`rewb.package_ecosystem.v1`, `0.208 ms` median) auto-detecting `.whl`, `.nupkg`, `.vsix`, `.crx` (stripping CRX2/CRX3 headers), and `.jar` archives with zip-slip protection to detect `pkg.whl.pth_code_exec`, `pkg.whl.suspicious_init_exec`, `pkg.ext.dangerous_permissions`, `pkg.ext.obfuscated_js`, `pkg.nupkg.install_script_exec`, `pkg.jar.native_jni_drop`, and `pkg.archive.path_traversal` via CLI `pkg-scan`.
- **Smith's Rule SEPT Directory & Repository Deep Scanner (`workspace_sept_deep_scanner.py`)**: Bounded non-symlink workspace walker (`rewb.workspace_scan.v1`, `max_files=500`, relative POSIX paths only, 0 PII) scheduling files via exact Smith's Rule SEPT within a hard wall-clock budget, running parallel per-type scans (`magika`, `pkg-scan`, `oci-scan`, `apk-core`, optional `trivy`), and emitting aggregated verdict + optional SARIF 2.1.0 summary via CLI `scan-dir`.
- **28-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Added `killchain.oci.privileged_secret_layer` (`T1611`/`T1552`) and `killchain.pkg.supply_chain_backdoor` (`T1195.002`/`T1059`), proving all **`28/28`** rules in Z3 4.13.0 across Soundness, Monotonicity, Non-Vacuity, and Authority Isolation.
- **Verification**: `verify_wave44.py` added to `run_suite.py` (**70/70 PASS milestone**, `ruff=0`, `126` tools, `0` Kendall inversions, `28/28` Z3 rules proved).

## [3.1.0] - 2026-12-16

### Added
- **Isolated APKiD External Deep-Layer Adapter (`apkid_layer_adapter.py`)**: Generic CI-safe binary discovery (`REWB_APKID_BIN` -> isolated venv -> `PATH`, graceful `available=False`) parsing `apkid -j` into deterministic, basename-only findings (`rewb.apkid_layer.v1`, `0.195 ms` parser self-check; `4.83 s` on a 160 MB packed/repackaged APK detecting `DexGuard`, `Appdome`, `dexlib 2.x`, and native `anti_hook:syscalls`, vs `2.77 s` with `0` high findings on a clean R8 APK) via CLI `apkid-scan`.
- **Neural Content-Type Masquerade Verifier (`magika_content_verifier.py`)**: Lazy thread-safe in-process Google `Magika()` singleton (`rewb.magika_verify.v1`, `4.50 ms` warm median, graceful `available=False` fallback) cross-checking neural content classification against declared extension and 16-byte header magic to detect `content.magika.executable_masquerade` (`high`) and `content.magika.extension_mismatch` (`medium`) via CLI `magika-verify`.
- **Trivy, Syft & Quark-Engine Supply-Chain / Enrichment Adapter (`supply_chain_trivy_syft.py`)**: Generic CI-safe binary discovery (`rewb.supply_chain_scan.v1`, `1.15 s–1.25 s` parallel Trivy secret scan + Syft CycloneDX 1.7 SBOM extraction, plus optional `budget_s >= 60` `authority="enrichment"` Quark-Engine runner that can never emit verdict-blocking `high` findings) via CLI `sbom-scan`.
- **26-Rule Z3 Formal Proof & Budget-Gated `--deep` External Layers (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`, `deep_budget_orchestrator.py`)**: Added `killchain.apk.repackaged_hooked_mod` and `killchain.content.masqueraded_dropper`, formally proved all **`26/26`** rules + `quark_enrichment` authority isolation in Z3 4.13.0, and wired budget-gated `magika_verify`, `trivy_secrets`, `syft_sbom`, `apkid_layer`, and `quark_enrichment` into `run_deep_scan()`.
- **Verification**: `verify_wave43.py` added to `run_suite.py` (**69/69 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `26/26` Z3 rules proved).

## [3.0.0] - 2026-12-16

### Added
- **Zero-Extraction Deep APK `.dex` & Native `lib/*/*.so` ELF Analyzer (`apk_native_so_analyzer.py`)**: Bounded in-memory analyzer (`rewb.apk_native_core.v1`, `382 ms` / `1,287 ms` with YARA-Forge on a 160 MB 4-DEX / 11-SO APK; `445 ms` / `691 ms` on a 23 MB 4-DEX / 16-SO APK) combining single-pass `ahocorasick_rs` DEX scanning (`apk.dex.dynamic_code_loading`, `apk.dex.native_loader`, `apk.dex.reflection_abuse`, `apk.dex.hooking_framework`, `apk.dex.anti_tamper_bypass`) with pure-Python `struct.unpack_from` ELF32/64 parsing (`apk.native.trampoline_or_hook`, `apk.native.rwx_segment`, `apk.native.missing_hardening`, `apk.native.high_packing_ratio` against measured `config.settings().packing.threshold`, and `apk.native.yara_match`) plus >100x zip-bomb and path-traversal guards via CLI `apk-core`.
- **5-Branch Convergent Android Kill-Chain Fusion & 24-Rule Z3 Formal Proof (`convergent_apk_fusion.py`, `convergence_formal_verifier.py`)**: Pure Boolean cross-branch Android kill-chain engine (`rewb.convergent_apk.v1`, `25.4 µs` median) fusing `manifest`, `dex`, `native_so`, `tampering`, and `signatures` into 4 formally verified rules (`killchain.apk.native_hook_injector`, `killchain.apk.dynamic_dex_dropper`, `killchain.apk.tampered_hooked_mod`, `killchain.apk.rwx_native_payload`), expanding Z3 4.13.0 formal verification from `20` to **`24` rules proved** (`168.4 ms`) across Soundness (`UNSAT`), Monotonicity (`UNSAT`), Non-Vacuity (`SAT`), and Authority Isolation.
- **Parallel Budgeted Deep Multi-Branch Orchestrator (`deep_budget_orchestrator.py`)**: Pareto + Dreyfus-Wagner Steiner budget-admitted parallel deep scanner (`rewb.deep_orchestrator.v1`, `129.9 ms` warm PE median with `27.83%` Steiner savings) wired into `entrypoint.py scan --deep --budget-s` and `warm_daemon.py` `POST /scan` (`deep`, `budget_s`) while preserving the exact 4-key envelope `["execution", "findings", "route", "verdict"]` and zero-overhead default `deep=False`.
- **Verification**: `verify_wave42.py` added to `run_suite.py` (**68/68 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions, `24/24` Z3 rules proved).

## [2.9.0] - 2026-12-16

### Added
- **Exact Minimum-Cost Directed Steiner Subgraph Planner (`dag_steiner_plan.py`)**: Zero-weight node-weighted Dreyfus-Wagner DP (`rewb.steiner_plan.v1`, `0.450 ms` median on the live 126-tool PE 3-terminal DAG) using strictly `cost_model.derive_cost(p90) = log2(1 + p90)` to achieve **`54.8%` cost savings** over independent shortest paths (`0.002404` vs `0.005319`) with exact `shared_nodes` reporting via CLI `steiner-plan`.
- **Exact Cooperative Game Theory Deegan-Packel MWC Power Index (`verdict_deegan_packel.py`)**: Zero-weight exact `fractions.Fraction` MWC power index (`rewb.deegan_packel.v1`, `123.1 µs` 15-finding block / `151.6 µs` compound APK, `efficiency_error = 0.0`, exact `0/1` for dummy players) with side-by-side Shapley and normalized Banzhaf comparisons via CLI `deegan-packel`.
- **Offline-Verifiable Compliance & Forensics Audit Pack (`verifiable_audit_pack.py`)**: Atomic 10-file signed forensics bundle (`rewb.audit_pack.v1`, `40.39 ms` build / `1.59 ms` offline verify) packaging `verdict_certificate.json`, signed DSSE `slsa_provenance.json`, `attribution.json` (Shapley + Banzhaf + Owen + Core), all 6 standards under `exchange/`, and Ed25519-signed zero-PII `audit_pack_manifest.json` with fail-closed 1-byte tamper & missing-file detection via CLI `audit-pack`.
- **Verification**: `verify_wave41.py` added to `run_suite.py` (**67/67 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.8.0] - 2026-12-16

### Added
- **Exact Algebraic Graph Theory Spectral Analyzer (`dag_spectral_analysis.py`)**: Zero-weight symmetric Laplacian $L = D - A$ and adjacency $A$ eigensolver (`rewb.dag_spectral.v1`, `6.078 ms` `numpy.linalg.eigh` on the 126-tool DAG / `70 µs` pure-stdlib cyclic Jacobi fallback on $P_4$) computing exact Fiedler algebraic connectivity ($\lambda_2 = 0.154411$), deterministic Fiedler spectral bisection (`22 vs 101`, `cut_edge_count=12`), largest Laplacian eigenvalue ($\lambda_{\max} = 52.5157$), spectral radius ($\rho(A) = 20.7350$), and graph energy ($167.8362$) via CLI `dag-spectral`.
- **Exact Cooperative Game Theory Owen Coalition-Union Value (`verdict_owen_coalition.py`)**: Zero-weight exact `fractions.Fraction` $O(m^2)$ capped-state DP (`rewb.owen_verdict.v1`, `95.4 µs` multi-union / `204.6 µs` compound APK+PE, `max_abs_diff = 0.0` vs brute force) computing two-level Owen values grouped by tool family, verifying exact Efficiency and Quotient-Game axioms and eliminating multi-finding attribution inflation via CLI `owen-verdict`.
- **Atomic 6-Standard Security Exchange Bundle Exporter (`exchange_format_matrix.py`)**: Pure-stdlib orchestrator (`rewb.exchange_bundle.v1`, `546.7 µs` median) atomically generating SARIF 2.1.0, CycloneDX 1.5, OASIS STIX 2.1, Linux Foundation SPDX 3.0.1, OASIS CSAF 2.0 VEX, and OCSF v1.3.0 plus a zero-PII SHA-256 `exchange_manifest.json` via CLI `export-all`.
- **Verification**: `verify_wave40.py` added to `run_suite.py` (**66/66 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.7.0] - 2026-12-16

### Added
- **Z3 SMT Redundant-Clause Policy Minimizer (`policy_z3_conflict_minimizer.py`)**: Formal `z3 4.13.0` policy pruner (`rewb.policy_minimize.v1`, `217.0 ms` median for 8->4 clauses) iteratively removing subsumed `block_rules` and `block_mitre_techniques` clauses iff `prove_policy_equivalence(original, candidate)["equivalent"] == True`, with final Z3 equivalence verification and `tomllib`-valid TOML output via CLI `policy-minimize`.
- **Iterative Linear $O(V+E)$ Tarjan Articulation Points, Bridges & Biconnected Components Analyzer (`dag_tarjan_bridges.py`)**: Zero-weight, zero-recursion-limit Tarjan DFS analyzer (`rewb.dag_biconnected.v1`, `0.789 ms` median over the 126-tool DAG / `589` undirected edges, `largest_biconnected_size=97`, `11` articulation points, `26` bridges) identifying structural cut vertices and biconnected blocks via CLI `dag-articulation`.
- **SARIF 2.1.0 Fingerprint-Based Regression Diff Gate (`github_sarif_baseline_gate.py`)**: Pure-stdlib CI diff gate (`rewb.sarif_diff.v1`, `6.029 ms` median / 1,000 findings = `6.0 µs/finding`) computing deterministic PII-free `(rule_id, level, basename_uri, fingerprint)` `new_findings`, `fixed_findings`, and `persisting_findings` with fail-closed `0`/`1` exit codes via CLI `sarif-diff`.
- **Verification**: `verify_wave39.py` added to `run_suite.py` (**65/65 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.6.0] - 2026-12-16

### Added
- **OCSF v1.3.0 Detection Finding Exporter (`ocsf_event_exporter.py`)**: Pure-stdlib deterministic exporter (`OCSF_VERSION = "1.3.0"`, `class_uid=2004`, `type_uid=200401`, `10.0 µs` single / `22.2 µs` 3-file batch) mapping exact verdicts to OCSF severities (`block->4`, `warn->3`, `inconclusive->2`, `allow->1`), deterministic UUIDv5 `finding_info.uid`, MITRE ATT&CK `attacks`, and PII-free basename-only `evidences` with SHA-256 `hashes` via `--format ocsf` and CLI `ocsf-export`.
- **Exact Brandes Betweenness Centrality Analyzer (`dag_betweenness_centrality.py`)**: Zero-weight Brandes (2001) algorithm (`rewb.dag_centrality.v1`) over the live 126-tool DAG — `2.487 ms` unweighted BFS / `4.434 ms` `log2(1+p90)` weighted Dijkstra (`0.695 ms` / `1.123 ms` on 61-node PE subgraph), skipping unpriceable `None` tools cleanly — identifying structural hub tools via CLI `dag-centrality`.
- **12-Tool MCP `2024-11-05` Stdio Server v2 (`mcp_server_stdio.py`)**: Expanded from 7 to 12 native MCP tools (`SERVER_VERSION = "2.6.0"`, `0.40 µs` `tools/list`, `26.60 µs` `coalition_core`) adding `coalition_core`, `policy_equiv`, `synth_policy`, `dag_mincut`, and `dag_dominators`.
- **Verification**: `verify_wave38.py` added to `run_suite.py` (**64/64 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.5.0] - 2026-12-16

### Added
- **Multi-Target Policy Compiler Bundle (`policy_multi_target_compiler.py`)**: Zero-dependency atomic compiler (`rewb.policy_bundle.v1`, `126.6 µs` median) compiling `policy_engine` TOML policies simultaneously to OPA Rego v1, AWS Cedar v4, and Kubernetes `ValidatingAdmissionPolicy` CEL v1, verifying cross-target semantic parity (identical normalized `policy_sha256` + unconditional fail-closed tamper guard across all 3 targets) and writing `policy.rego`, `policy.cedar`, `policy.cel.yaml`, and PII-free `policy_bundle_manifest.json` via CLI `compile-policy-all`.
- **Exact Cooper-Harvey-Kennedy Dominator & Post-Dominator Tree Analyzer (`dag_dominator_tree.py`)**: Zero-weight iterative RPO CHK dominator/post-dominator and dominance-frontier analyzer (`rewb.dag_dominators.v1`, `0.443 ms` forward / `0.249 ms` post-dominators over the 126-tool DAG) identifying exact `mandatory_choke_points` with 100% agreement against 1-vertex cuts from `dag_min_cut_analyzer` (`0` SPOFs on PE & ELF DAGs) via CLI `dag-dominators`.
- **OASIS CSAF 2.0 VEX Advisory Exporter (`csaf_vex_exporter.py`)**: Pure-stdlib deterministic exporter (`CSAF_VERSION = "2.0"`, `csaf_vex`, `15.4 µs` single / `29.8 µs` 3-file batch) emitting deduplicated basename-only `product_tree` with SHA-256 `file_hashes` (0 host-path PII) and `known_affected` / `known_not_affected` VEX `vulnerabilities` via `--format csaf` and CLI `csaf-export`.
- **Verification**: `verify_wave37.py` added to `run_suite.py` (**63/63 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.4.0] - 2026-12-16

### Added
- **Kubernetes `ValidatingAdmissionPolicy` CEL v1 Compiler (`cel_policy_compiler.py`)**: Zero-dependency deterministic compiler (`rewb.cel_policy.v1`, `37.2 µs` median, `yaml.safe_load()` verified) translating `policy_engine` TOML policies into fail-closed `admissionregistration.k8s.io/v1` `ValidatingAdmissionPolicy` YAML (`failurePolicy: Fail`) with 7 CEL validations covering unconditional tamper denial, `block_decisions`, exact/prefix `block_rules` (`startsWith`), MITRE parent `block_mitre_techniques`, SLA caps, PE X.509 verification, and verified-signer allowlists via CLI `compile-cel`.
- **Exact Edmonds-Karp Max-Flow / Min-Cut & Menger's Theorem Resilience Analyzer (`dag_min_cut_analyzer.py`)**: Zero-weight vertex-splitting Edmonds-Karp solver (`rewb.dag_mincut.v1`, `0.753 ms` solver over the 126-tool DAG) computing exact Menger vertex-connectivity, fault tolerance, minimal vertex cuts with post-removal BFS disconnect proof, and explicit vertex-disjoint tool chains (`domain:pe` connectivity=`2`, `domain:elf` connectivity=`3`, `0` SPOFs) via CLI `dag-mincut`.
- **Official SLSA Provenance v1.0 Generator & DSSE Ed25519 Verifier (`slsa_provenance_v1.py`)**: Zero-dependency `https://slsa.dev/provenance/v1` in-toto v1 statement builder (`17.9 µs`), DSSE Ed25519 signer (`72.0 µs`), and fail-closed offline verifier (`101.8 µs`) emitting PII-free basename-only `buildDefinition` + `runDetails` (deterministic UUIDv5 `invocationId` and verdict/tool-chain byproduct SHA-256 digests) via CLI `slsa-provenance`.
- **Verification**: `verify_wave36.py` added to `run_suite.py` (**62/62 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.3.0] - 2026-12-16

### Added
- **AWS Cedar v4 Fail-Closed Policy Compiler (`cedar_policy_compiler.py`)**: Zero-dependency deterministic compiler (`rewb.cedar_policy.v1`, `22.8 µs` median) translating `policy_engine` TOML policies into `@id`-annotated Cedar v4 `forbid`/`permit` statements with unconditional tamper denial, exact/prefix `block_rules` & MITRE parent `block_mitre_techniques` (`like`), SLA latency caps, and verified-signer `permit` rules via CLI `compile-cedar`.
- **Hardened Kubernetes Production Manifest Generator (`k8s_helm_chart_generator.py`)**: Pure-stdlib multi-document YAML generator (`rewb.k8s_manifests.v1`, `103.0 µs` median, `yaml.safe_load_all()` 5/5 verified) emitting hardened non-root `Deployment` (`runAsUser: 10001`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `RuntimeDefault` seccomp, `/health` probes), `Service`, default-deny `NetworkPolicy`, `PodDisruptionBudget`, and fail-closed `ValidatingWebhookConfiguration` (`/k8s/admission`) via CLI `generate-k8s-manifests`.
- **Exact Cooperative Game Theory Core, Minimal Winning Coalitions & Blocking-Set Analyzer (`verdict_coalition_core.py`)**: Zero-weight analyzer (`rewb.coalition_core.v1`, `32.9 µs` 15-finding block / `40.5 µs` compound APK) computing exact Minimal Winning Coalitions (MWCs), veto players, canonical rational Bondareva-Shapley Core imputations (`fractions.Fraction`, `0` violations across all $2^n$ coalitions), and minimum blocking sets via CLI `coalition-core`.
- **Verification**: `verify_wave35.py` added to `run_suite.py` (**61/61 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.2.0] - 2026-12-16

### Added
- **M-of-N Multi-Party Ed25519 Quorum Signer & Verifier (`k_of_n_threshold_signer.py`)**: Zero-dependency domain-separated (`rewb.quorum_sig.v1`) threshold Ed25519 quorum approval reusing `ed25519_signer.py` (`174.5 µs` median 2-of-3 verify), strictly enforcing `>= threshold` distinct trusted signers and rejecting duplicate signers, untrusted/unauthorized keys, and 1-byte payload tamper via CLI `quorum-sign` and `quorum-verify`.
- **Exact Topological DP Critical-Path & Brent/Amdahl Speedup Analyzer (`dag_critical_path.py`)**: Zero-weight Tarjan SCC + Kahn forward/backward DP analyzer (`rewb.critical_path.v1`, `0.987 ms` DP over 126 tools / 590 typed edges) computing exact `work_s`, `span_s`, per-tool `slack_s`, `bottleneck_tools`, and theoretical parallel speedup bounds (`2.11x` full DAG / `2.25x` PE subgraph) via CLI `critical-path`.
- **OPA Rego v1 Fail-Closed Policy Compiler (`rego_policy_compiler.py`)**: Pure-stdlib deterministic compiler (`rewb.rego_policy.v1`, `20.5 µs` median) translating `policy_engine` TOML policies into `import rego.v1` with `default allow := false`, unconditional cryptographic tamper denial, exact/prefix-glob `block_rules` & MITRE parent-prefix `block_mitre_techniques`, SLA thresholds, and verified-signer allowlists via CLI `compile-rego`.
- **Verification**: `verify_wave34.py` added to `run_suite.py` (**60/60 PASS milestone**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.1.0] - 2026-12-16

### Added
- **Z3 Optimize Minimal-Clause Policy-as-Code Synthesizer (`policy_z3_synthesizer.py`)**: Isolated per-call `z3 4.13.0` `z3.Optimize()` solver (`rewb.policy_synth.v1`, `5.456 ms` median) synthesizing minimum-cardinality hitting-set TOML policies (`block_rules` + `block_mitre` with parent-technique generalization, 100% recall on `must_block`, 0% FP on `must_allow`, cross-verified against `policy_engine.evaluate_policy()`), with tracked `unsat_core` conflict diagnostics on UNSAT via CLI `synth-policy`.
- **C2SP `signed-note` / Ed25519 Signed Tree Head Checkpoint (`tlog_signed_checkpoint.py`)**: Zero-dependency C2SP Checkpoint + Ed25519 STH signer/verifier (`rewb.tlog_checkpoint.v1`, `84.9 µs` checkpoint verify / `180.4 µs` 2× Ed25519 + RFC 6962 `verify_consistency_proof` append-only evolution verify, rejecting 1-byte tamper and split-view equivocation) via CLI `tlog-checkpoint`.
- **OpenTelemetry OTLP/JSON v1 Distributed Trace Exporter (`otel_trace_exporter.py`)**: Pure-stdlib OTLP/JSON v1 exporter (`rewb.otel_trace.v1`, `16.8 µs` median) emitting deterministic W3C TraceContext `traceId`/`spanId`, parent-child tool execution spans, PII-free basename-only `artifact.name` attributes, and `CODE_OK`/`CODE_ERROR` status via CLI `otel-export`.
- **Verification**: `verify_wave33.py` added to `run_suite.py` (**59/59 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [2.0.0] - 2026-12-16

### Added
- **Formal Z3 Policy-as-Code Equivalence & Subsumption Prover (`policy_z3_equivalence.py`)**: Isolated per-call `z3 4.13.0` SMT prover (`rewb.policy_equiv.v1`, `24.27 ms` median) encoding prefix-glob subsumption, MITRE ATT&CK parent/child hierarchy, cryptographically gated X.509 allowlists, and SLA thresholds to prove `equivalent` / `a_stricter` / `b_stricter` / `incomparable` with concrete minimal counterexample witnesses via CLI `policy-equiv`.
- **Zero-Dependency MCP `2024-11-05` JSON-RPC 2.0 Stdio Server (`mcp_server_stdio.py`)**: Pure-stdlib Model Context Protocol server (`0.40 µs` `ping`/`tools/list`, `11.30 µs` `tools/call(shapley_verdict)`) exposing 7 typed tools (`scan_artifact`, `shapley_verdict`, `banzhaf_verdict`, `explain_verdict`, `rule_coverage`, `export_dag`, `verify_formal`) via CLI `mcp-stdio`.
- **Live Explorer UI v4 (`live_explorer_ui.py`)**: Upgraded to 7 zero-CDN pure-DOM tabs (`13.0 µs` render, `0` `innerHTML`, strict CSP) adding **Tab 7: Game-Theory & Platform** (`POST /shapley`, `GET /coverage/navigator`, `GET /dag`, `POST /k8s/admission`).
- **v2.0.0 Platform Guide (`docs/V2_PLATFORM_GUIDE.md`)**: Concise end-to-end operator and integrator reference for the 2.0.0 platform.
- **Verification**: `verify_wave32.py` added to `run_suite.py` (**58/58 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.9.0] - 2026-12-16

### Added
- **Exact Rational Penrose-Banzhaf Power Index & Veto-Player Detector (`banzhaf_power_index.py`)**: Exact `fractions.Fraction` swing-count, Penrose-Banzhaf probability, normalized Banzhaf index, and veto/dummy player detection (`rewb.banzhaf_verdict.v1`, `49.1 µs` compound APK / `54.8 µs` 15-finding block, `max_abs_diff = 0.0` vs $2^n$ brute force) via CLI `banzhaf-verdict`.
- **Linux Foundation SPDX 3.0.1 JSON-LD Security SBOM + VEX Exporter (`spdx3_sbom_exporter.py`)**: Pure-stdlib deterministic UUIDv5 SPDX 3.0.1 JSON-LD exporter (`32.9 µs` single / `64.9 µs` 3-file batch) emitting deduplicated `SpdxDocument`, PII-free `software_File`, `security_Vulnerability`, and VEX affected/not-affected relationships via `--format spdx3` and CLI `spdx-export`.
- **22-Route `warm_daemon` & OpenAPI 3.1.0 Sync (`warm_daemon.py`, `openapi_spec.py`)**: Added 4 Bearer-protected routes (`POST /k8s/admission`, `POST /shapley`, `GET /coverage/navigator`, `GET /dag`) bringing `warm_daemon` + OpenAPI 3.1.0 + Python/TypeScript SDKs to `22` routes and `16` schemas.
- **Verification**: `verify_wave31.py` added to `run_suite.py` (**57/57 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.8.0] - 2026-12-16

### Added
- **RFC 6962 Logarithmic Merkle Inclusion & Consistency Proofs (`merkle_log_consistency.py`)**: Pure-stdlib RFC 6962 §2.1 `O(log N)` inclusion and `SUBPROOF` consistency proof generator/verifier (`rewb.merkle_consistency.v1`, `7.4 µs` on 256-leaf trees, 153/153 inclusion + 153/153 consistency proofs verified, split-view equivocation rejected) integrated with `TransparencyLog` via CLI `tlog-consistency`.
- **Kubernetes `admission.k8s.io/v1` Validating Admission Webhook (`k8s_admission_webhook.py`)**: Fail-closed `AdmissionReview` v1 evaluator across `Pod`/`Deployment`/`DaemonSet`/`StatefulSet`/`ReplicaSet`/`Job`/`CronJob` (`11.7 µs` verdict+policy / `101.6 µs` full Ed25519 OCI Cosign bundle + in-toto v1 verification) via CLI `k8s-admission`.
- **GitHub Flavored Markdown PR Security Gate Renderer (`github_sarif_pr_comment.py`)**: Deterministic, PII-free, XSS/Markdown-escaped PR comment generator (`rewb.pr_report.v1`, `8.1 µs` clean / `0.55 ms` blocked PR) combining exact Shapley attribution, Counterfactual MHS remediation steps, and corpus regression diffs via CLI `pr-comment`.
- **Verification**: `verify_wave30.py` added to `run_suite.py` (**56/56 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.7.0] - 2026-12-16

### Added
- **Exact Rational Shapley Rule Attribution (`shapley_rule_attribution.py`)**: Cooperative Game Theory attribution (`rewb.shapley_verdict.v1`) computing exact `fractions.Fraction` Shapley values (`28.4 µs` for 15 findings, `max_abs_diff = 0.0` vs $2^n$ brute force, exact Efficiency/Symmetry/Null-Player axioms, zero Monte Carlo/magic weights) via CLI `shapley-verdict`.
- **Sigstore Bundle v0.3 / OCI Cosign Exporter (`oci_cosign_bundle.py`)**: Wraps DSSE v1 Ed25519 in-toto attestations and optional transparency-log checkpoints into `application/vnd.dev.sigstore.bundle.v0.3+json` bundles (`95.7 µs` build / `105.3 µs` offline fail-closed verify) via CLI `oci-bundle`.
- **Zero-Overhead Token-Bucket & Concurrency Rate Limiter (`daemon_rate_limiter.py`)**: Pure-stdlib `TokenBucketLimiter` (`78 ns` pass-through / `619 ns` active) wired into `warm_daemon.py` (`REWB_DAEMON_RPS`, `REWB_DAEMON_BURST`, `REWB_DAEMON_MAX_INFLIGHT`), returning HTTP `429 Too Many Requests` + `Retry-After` while exempting `/health`.
- **Verification**: `verify_wave29.py` added to `run_suite.py` (**55/55 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.6.0] - 2026-12-16

### Added
- **Deterministic SigmaHQ v2.0 Detection Rule Synthesizer (`sigma_rule_synthesizer.py`)**: Pure-stdlib YAML 1.2 Sigma rule synthesizer (`rewb.sigma_synth.v1`, `26.3 µs` median, `yaml.safe_load()` verified) with deterministic UUIDv5 IDs, domain-to-logsource mapping, MITRE `attack.t1xxx` tags, and PII path filtering via CLI `synth-sigma`.
- **Exact Smith's Rule SEPT & EDF Triage Queue Scheduler (`triage_queue_scheduler.py`)**: Empirical `p90`-driven multi-worker scheduler (`rewb.triage_schedule.v1`, `0.410 ms` for 5 files / `2.046 ms` for 100 items) minimizing mean flow time via Smith's Rule (`policy="sept"`) or deadlines (`policy="edf"`) with strict budget admission and unpriceable deferral via CLI `schedule-triage`.
- **Append-Only Cryptographic Evidence Transparency Log (`evidence_transparency_log.py`)**: SQLite WAL (`PRAGMA synchronous=FULL`) hash-chained transparency ledger (`rewb.tlog.v1`, `10.45 ms` durable append / `0.88 ms` full-chain verify) with inclusion proofs and 1-byte payload/gap tamper detection via CLI `tlog-append` and `tlog-verify`.
- **Verification**: `verify_wave28.py` added to `run_suite.py` (**54/54 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.5.0] - 2026-12-16

### Added
- **Deterministic YARA-X Rule Synthesizer (`yara_rule_synthesizer.py`)**: Synthesizes PII-free, domain-magic-guarded YARA rules (`rewb.yara_synth.v1`) directly from scan envelopes (`33 µs` synthesis / `2.374 ms` with live `yara_x.compile()` validation) via CLI `synth-yara`.
- **SLSA / in-toto v1 & DSSE v1 Ed25519 Attestation (`in_toto_statement.py`)**: Emits `https://in-toto.io/Statement/v1` predicates (`6.8 µs`) and signs/verifies exact DSSE v1 Pre-Authentication Encoding envelopes with Ed25519 (`66.6 µs` sign / `89.7 µs` verify) via CLI `intoto-statement`.
- **Self-Contained Verdict Certificate (`verdict_certificate.py`)**: Composes canonical verdict, counterfactual proof, RFC 6962 Merkle root, optional Z3 formal proof summary, and domain-separated `certificate_sha256` (`rewb.verdict_cert.v1`, `3.263 ms` build / `27 µs` offline verify / `248 µs` Ed25519 signed verify) via CLI `certify-verdict`.
- **Verification**: `verify_wave27.py` added to `run_suite.py` (**53/53 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.4.0] - 2026-12-16

### Added
- **Deterministic STIX 2.1 Intelligence Bundle Exporter (`stix2_exporter.py`)**: Pure-stdlib deterministic UUIDv5 STIX 2.1 exporter (`44.6 µs` single / `97.4 µs` 3-file batch) emitting deduplicated `identity`, PII-free `file`, `indicator`, MITRE `attack-pattern`, `report`, and `relationship` objects via `--format stix2` and CLI `stix-export`.
- **Stage-Clustered Graphviz DOT & Mermaid DAG Exporter (`dag_dot_exporter.py`)**: Live 126-tool empirical DAG snapshot (`rewb.dag_snapshot.v1`, `1.653 ms` snapshot / `0.332 ms` DOT / `0.298 ms` Mermaid) with Stage 1–3 convergent cluster subgraphs and `p90`/`log2(1+p90)` edge labels via CLI `export-dag`.
- **Fail-Closed Corpus Regression Diff Report (`corpus_diff_report.py`)**: Pure-stdlib corpus diff engine (`rewb.corpus_diff.v1`, `8.085 ms` across 1,000 artifacts) computing exact verdict transition matrices, rule/artifact deltas, latency ratios, and fail-closed `BLOCK->ALLOW` downgrade detection (`rc=1`) via CLI `corpus-diff`.
- **Verification**: `verify_wave26.py` added to `run_suite.py` (**52/52 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.3.0] - 2026-12-16

### Added
- **Zero-Dependency Python & TypeScript SDK Generator (`sdk_client_generator.py`)**: Deterministic Keep-Alive Python (`ToolGraphClient`, `55.3 µs`, `ruff == 0`) and strict zero-dependency TypeScript (`75.8 µs`, 14 interfaces) client generator covering all 18 `warm_daemon` OpenAPI 3.1.0 routes via CLI `generate-sdk`.
- **MITRE ATT&CK v15 Rule Coverage & Navigator v4.5 Exporter (`rule_coverage_analyzer.py`)**: Pure-stdlib AST + live `REG` + optional Z3 witness coverage analyzer (`rewb.rule_coverage.v1`, `17.23 ms` warm) mapping `126` tools, `292` unique rules (`30` kill-chain rules), and `18` ATT&CK techniques across 5 tactics to ATT&CK Navigator v4.5 JSON via CLI `rule-coverage`.
- **Reproducible Build & Cryptographic Provenance Manifest (`repro_manifest.py`)**: Deterministic `rewb.repro.v1` SHA-256 + BLAKE3 source-tree manifest (`18.72 ms` build / `13.50 ms` verify / `616.2 ms` full Z3 + cost-audit proof) with 1-byte tamper detection and Ed25519 signing bridge via CLI `repro-manifest`.
- **Verification**: `verify_wave25.py` added to `run_suite.py` (**51/51 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.2.0] - 2026-12-16

### Added
- **Zero-Dependency OpenAPI 3.1.0 Specification Generator (`openapi_spec.py`)**: Pure-stdlib OpenAPI 3.1.0 spec generator documenting all 18 `warm_daemon` routes, `bearerAuth` HTTP security scheme, and request/response schemas (`openapi` CLI and `GET /openapi.json`).
- **Formal Policy-as-Code Auditor (`policy_optimizer.py`)**: Deterministic set/prefix subsumption auditor (`rewb.policy_audit.v1`) detecting overbroad wildcards (`high`), shadowed warn rules (`medium`), unreachable SLA thresholds (`medium`), redundant rules (`low`), and un-gated signer allowlists (`info`) via CLI `policy-audit`.
- **Live Explorer UI v3 (`live_explorer_ui.py`)**: Added **Tab 6: Pareto & Drift Analytics** backed by Bearer-authenticated `POST /pareto`, `GET /threat-graph`, and `GET /drift` routes in `warm_daemon.py` (pure DOM, 0 `innerHTML`, 0 external CDNs, strict CSP).
- **Verification**: `verify_wave24.py` added to `run_suite.py` (**50/50 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.1.0] - 2026-12-16

### Added
- **Exact Non-Dominated Budget/Coverage Pareto Frontier (`pareto_frontier.py`)**: Pure symbolic `O(E log V)` Pareto frontier (`rewb.pareto_frontier.v1`) over `compiled_hypergraph` + empirical `p90` costs (`pareto` CLI), returning strictly non-dominated `(predicted_p90_s, distinct_branches)` tiers and exact marginal ms-per-branch slopes.
- **Exact Bipartite Artifact ↔ Behavioral-DNA ↔ MITRE Threat Graph (`corpus_threat_graph.py`)**: Deterministic bipartite campaign clustering and iterative Tarjan articulation-point pivot detection (`rewb.threat_graph.v1`) with Cytoscape JSON and Mermaid `flowchart LR` export (`threat-graph` CLI, zero magic weights, zero PII).
- **Surgical KS-Drift-Triggered Auto-Recalibrator (`ledger_recalibrator.py`)**: Read-only-by-default recalibration planner (`rewb.recalibration_plan.v1`) driven by `conformal_monitor` KS drift and `abs(cost_delta_bits)` priority ordering (`recalibrate-drifted` CLI).
- **Verification**: `verify_wave23.py` added to `run_suite.py` (**49/49 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [1.0.0] - 2026-12-16

### Added
- **Non-Parametric Latency Drift & Split-Conformal Monitor (`conformal_monitor.py`)**: Pure-stdlib `rewb.drift_report.v1` drift analyzer computing tie-safe two-sample Kolmogorov-Smirnov statistics (`D_{m,n}` + Stephens survival p-value), finite-sample split-conformal 90% coverage bounds, and `log2(1 + p90)` empirical cost deltas via CLI `drift-check` (zero magic weights/EMA, read-only over `latency_ledger.jsonl`).
- **Hardened Non-Root Container Packaging (`Dockerfile`, `docker-compose.yml`, `.dockerignore`)**: Python 3.12-slim non-root container with `HEALTHCHECK`, `127.0.0.1:8765` loopback binding, `no-new-privileges:true`, `cap_drop: [ALL]`, read-only `/samples` mount, and persistent `rewb_state` volume.
- **Publication-Grade Architecture Reference (`docs/ARCHITECTURE.md`)**: Formal mathematical foundations for empirical `log2(1 + p90)` monotonicity (0 Kendall inversions), 64-bit bitmask Steiner hypergraph planning, Stage 1–3 convergent lattice isolation (`0/0` RPG truncations), Z3 4-theorem verification, Counterfactual Minimum Hitting Set, RFC 6962 + Ed25519 attestation, and non-parametric KS + split-conformal drift monitoring.
- **Verification**: `verify_wave22.py` added to `run_suite.py` (**48/48 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [0.19.0] - 2026-12-16

### Added
- **Ed25519 Cryptographic Signing (`ed25519_signer.py`)**: `rewb.attestation.v1` Ed25519 signing and offline verification for evidence bundles and policy receipts (`keygen`, `sign-bundle`, `verify-signed-bundle`), catching payload tampering even if Merkle roots are recomputed.
- **Zero-Dependency Prometheus & JSON Live Metrics (`metrics_exporter.py`)**: Thread-safe `MetricsRegistry` exposing Prometheus `0.0.4` text exposition and JSON telemetry via Bearer-authenticated `GET /metrics` in `warm_daemon.py` (exact counters and summaries, zero weights/EMA).
- **Release History (`CHANGELOG.md`)**: Keep-a-Changelog tracking across public releases.

## [0.18.0] - 2026-12-16

### Added
- **Zero-Weight Policy-as-Code Engine (`policy_engine.py`)**: Fail-closed Boolean/set-algebra policy evaluation (`rewb.policy_eval.v1`) supporting TOML/JSON policies (`allowlist_signers` gated on verified non-tampered X.509, `block_mitre_techniques`, `block_rules`, `warn_rules`, `require_x509_verified_for_pe`, `max_predicted_p90_s`) and CLI `policy-check`.
- **OWASP CycloneDX 1.5 SBOM + VEX Exporter (`cyclonedx_exporter.py`)**: Sub-millisecond `--format cyclonedx` export with deterministic UUIDv5 `serialNumber`, PII-free basename `metadata.component`, extracted toolchain/library components, and VEX vulnerability mappings.
- **Live Explorer UI v2 (`live_explorer_ui.py`)**: Added zero-CDN pure-DOM **Z3 Formal Proof** (`GET /formal`) and **Behavioral DNA Index** (`GET /index/stats`, `POST /index/query`) tabs behind strict Bearer authentication and CSP headers.
- **Verification**: `verify_wave20.py` added to `run_suite.py` (**46/46 PASS**, `ruff=0`, `126` tools, `0` Kendall inversions).

## [0.17.0] - 2026-12-16

### Added
- **Zero-Buffering NDJSON Streaming Triage (`streaming_pipeline.py`)**: Bounded `O(workers)` RAM streaming triage (`rewb.stream_event.v1`), CLI `stream`, and Bearer-authenticated `POST /scan_stream` (`application/x-ndjson`) with rolling campaign clustering.
- **Persistent Zero-Weight Behavioral DNA Index (`behavioral_index.py`)**: SQLite WAL inverted index (`<state_dir>/behavioral_index.db`) indexing deterministic behavioral tokens (`imphash:*`, `rich:*`, `yara:*`, `killchain:*`, `rule:*`, `ioc_host:*`, `ctph_shingle:*`) with `< 2 ms` exact Jaccard & containment queries (`index-add`, `index-query`).
- **Unified Zero-Drift CI/PR Regression Gate (`benchmark_gate.py`)**: Single-command `bench-gate` (`rewb.bench_gate.v1`) enforcing `ruff`, `cost_model` 0 inversions, Z3 formal theorems, PII/hygiene, and sub-ms hot-path bounds, wired into `.github/workflows/ci.yml`.
- **Verification**: `verify_wave19.py` added to `run_suite.py` (**45/45 PASS**).

## [0.16.0] - 2026-12-16

### Added
- **Z3 Formal Kill-Chain Verifier (`convergence_formal_verifier.py`)**: Formal SMT proofs (Soundness, Monotonicity, Non-Vacuity, and Authority & Lattice Isolation) over all Stage 1–3 convergent kill-chain rules and `verdict.decide()` via CLI `verify-formal` (`~73 ms`).
- **Zero-CDN Interactive Local Explorer (`live_explorer_ui.py`)**: Self-contained dark-mode SPA served at `warm_daemon` `GET /ui` with Bearer-protected `/topology`, `/explain`, `/diff`, and `/bundle` routes.
- **Community Plugin SDK & Scaffolder (`plugin_sdk.py`)**: CLI `plugin-init` and static AST/truncation `plugin-validate` gate enforcing `TOOL_P90[name] = None`, zero magic weights, and handle cleanup.
- **Verification**: `verify_wave18.py` added to `run_suite.py` (**44/44 PASS**).

## [0.15.0] - 2026-12-16

### Added
- **Initial Public Open-Source Release (`126` Empirical Priceable Tools, `0` Kendall Inversions)**:
  - **Typed Product-Lattice & 64-bit Bitmask Steiner Hypergraph Planner** (`typed_graph.py`, `compiled_hypergraph.py`, `planner_runtime.py`) with zero-weight empirical `log2(1 + p90)` routing (`cost_model.py`, `latency_ledger.py`) and wave-parallel execution (`wave_executor.py`).
  - **Stage 1–3 Multi-Branch Convergent Kill-Chain Architecture** (`convergent_pe_fusion.py`, `convergent_unix_fusion.py`, `convergent_doc_fusion.py`, `convergent_dynamic_fusion.py`, `convergent_meta_fusion.py`) and stacked recursive payload bridges (`recursive_bridges.py`, `stacked_payload_bridges.py`).
  - **Zero-Copy `mmap` & Native Rust/C++/SIMD Analyzers**: PE/ELF/Mach-O/Strings/OOXML/DEX/Wasm/OLE2-MSI/PDF/RTF-EML/LNK/.NET/JVM/Image-Polyglot/Shellcode/Firmware/EVTX/SQLite/Minidump/PCAP/Structured-Data + Unicorn micro-emulation + Z3 SMT deobfuscation + YARA-X/YARA-Forge + LIEF/cryptography/signify X.509 attribution.
  - **3 Core Algorithmic Breakthroughs**: Proof-Carrying Counterfactual Verdicts (`counterfactual_explainer.py`), Supply-Chain Differential Behavioral Graph (`supply_chain_diff.py`), and Deterministic Offline Evidence Bundles (`evidence_bundle.py`, `rewb.bundle.v1`).
  - **High-Throughput Runtime & Exporters**: Authenticated `127.0.0.1` HTTP/1.1 Keep-Alive `warm_daemon.py` + `WarmDaemonClient` (`async_daemon_client.py`), `parallel_batch.py`, `watch_daemon.py`, LZ4/msgpack disk-backed `content_cas.py`, SARIF 2.1.0 / STIX 2.1 (`sarif_stix_exporter.py`), self-contained HTML dashboard (`html_report_generator.py`), and MCP server (`entrypoint.py --mcp`).
  - **Community Packaging & Governance**: `pyproject.toml`, `LICENSE` (MIT), `.gitignore`, `SECURITY.md`, `CONTRIBUTING.md`, `vendor_bootstrap.py`, `README.md`, and `.github/workflows/ci.yml` (**43/43 PASS**, `ruff=0`).

[6.1.0]: https://github.com/tiennood/tool-graph/compare/v6.0.0...v6.1.0
[6.0.0]: https://github.com/tiennood/tool-graph/compare/v5.8.0...v6.0.0
[5.8.0]: https://github.com/tiennood/tool-graph/compare/v5.7.0...v5.8.0
[5.7.0]: https://github.com/tiennood/tool-graph/compare/v5.6.0...v5.7.0
[5.6.0]: https://github.com/tiennood/tool-graph/compare/v5.5.0...v5.6.0
[5.5.0]: https://github.com/tiennood/tool-graph/compare/v5.4.0...v5.5.0
[5.4.0]: https://github.com/tiennood/tool-graph/compare/v5.3.0...v5.4.0
[5.3.0]: https://github.com/tiennood/tool-graph/compare/v5.2.0...v5.3.0
[5.2.0]: https://github.com/tiennood/tool-graph/compare/v5.1.0...v5.2.0
[5.1.0]: https://github.com/tiennood/tool-graph/compare/v5.0.0...v5.1.0
[5.0.0]: https://github.com/tiennood/tool-graph/compare/v4.4.0...v5.0.0
[4.4.0]: https://github.com/tiennood/tool-graph/compare/v4.3.0...v4.4.0
[4.3.0]: https://github.com/tiennood/tool-graph/compare/v4.2.0...v4.3.0
[4.2.0]: https://github.com/tiennood/tool-graph/compare/v4.1.0...v4.2.0
[4.1.0]: https://github.com/tiennood/tool-graph/compare/v4.0.0...v4.1.0
[4.0.0]: https://github.com/tiennood/tool-graph/compare/v3.7.0...v4.0.0
[3.7.0]: https://github.com/tiennood/tool-graph/compare/v3.6.0...v3.7.0
[3.6.0]: https://github.com/tiennood/tool-graph/compare/v3.5.0...v3.6.0
[3.5.0]: https://github.com/tiennood/tool-graph/compare/v3.4.0...v3.5.0
[3.4.0]: https://github.com/tiennood/tool-graph/compare/v3.3.0...v3.4.0
[3.3.0]: https://github.com/tiennood/tool-graph/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/tiennood/tool-graph/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/tiennood/tool-graph/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/tiennood/tool-graph/compare/v2.9.0...v3.0.0
[2.9.0]: https://github.com/tiennood/tool-graph/compare/v2.8.0...v2.9.0
[2.8.0]: https://github.com/tiennood/tool-graph/compare/v2.7.0...v2.8.0
[2.7.0]: https://github.com/tiennood/tool-graph/compare/v2.6.0...v2.7.0
[2.6.0]: https://github.com/tiennood/tool-graph/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/tiennood/tool-graph/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/tiennood/tool-graph/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/tiennood/tool-graph/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/tiennood/tool-graph/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/tiennood/tool-graph/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/tiennood/tool-graph/compare/v1.9.0...v2.0.0
[1.9.0]: https://github.com/tiennood/tool-graph/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/tiennood/tool-graph/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/tiennood/tool-graph/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/tiennood/tool-graph/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/tiennood/tool-graph/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/tiennood/tool-graph/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/tiennood/tool-graph/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/tiennood/tool-graph/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/tiennood/tool-graph/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/tiennood/tool-graph/compare/v0.19.0...v1.0.0
[0.19.0]: https://github.com/tiennood/tool-graph/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/tiennood/tool-graph/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/tiennood/tool-graph/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/tiennood/tool-graph/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/tiennood/tool-graph/releases/tag/v0.15.0
