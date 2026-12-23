# tool-graph

**Typed Product-Lattice Reverse-Engineering & Malware Triage Planner with Zero-Weight Empirical Costing, Multi-Branch Convergent Kill-Chain Fusion, and Hardware-Ceiling Execution.**

`tool-graph` replaces brittle `if/else` file-triage scripts and hand-tuned risk scores with a statically typed **product lattice (`Python Type × Artifact Domain`)**, a **64-bit bitmask Steiner hypergraph planner**, and **zero-copy `mmap` + native Rust/C++ analyzers** priced strictly from empirical p90 latency measurements (`log2(1 + p90)`).

---

## ATLAS — offline release inventory (source checkout only)

Run with Node.js 22+ from the repo root. No installation, database, scanner or network service required.

```sh
node scripts/atlas/atlas.mjs scripts/atlas/previous.cdx.json scripts/atlas/current.cdx.json
node scripts/atlas/verify_atlas.mjs
```

Replace the synthetic examples with one current CycloneDX JSON SBOM or two in **previous, current** order (local UTF-8 files, max 16 MiB each). The example has four occurrences but three distinct declarations: `shared` is unchanged and `formats` moves from 1.0 to 2.0. The JSON report links each occurrence to a declaration by `component` → `components[].id`. A version change is a removal plus an addition; repeated rows retain their multiplicity.

Exit 0: current inventory nonempty and versioned. Exit 1: current inventory empty or missing versions (report still emitted). Exit 2: invalid input or operation error. Duplicate occurrences are informational. This is a component projection, not full schema validation, a signature check or evidence of actual deployment. Only supply approved inventories with non-sensitive names, groups and versions. See the [ATLAS plan and acceptance criteria](docs/ATLAS_PLAN.md).

## Why `tool-graph` Is Different

> Timings, speedups and throughput figures throughout this README are historical measurements, not guarantees for the current release.

Existing open-source triage engines (Strelka, Assemblyline, YARA, Capa) excel at running static lists of scanners, but leave three fundamental problems unsolved:

| Capability | Traditional Scanners | `tool-graph` |
|---|---|---|
| **Routing & Soundness** | Hand-written format dispatch & ad-hoc heuristics | **Typed product lattice** (`Type × Domain`) + strict verdict authority isolation (`format` vs `enrichment` vs `signature`) |
| **Planner Pricing** | Static priority numbers that drift from real latency | **Zero hand-tuned weights**: `log2(1 + empirical_p90)` from `latency_ledger.jsonl` for measured tools only |
| **Cross-Branch Reasoning** | Isolated flat list of findings | **v5.0.0 16-Branch / 15-Layer Live `--deep` Convergent DAG (`10.18 s` 160 MB APK)**: pure Boolean set-algebra MITRE ATT&CK corroboration across Static/Native/APK/OCI/Pkg/WASM/FW/ADB-Frida `/proc/maps`/RAM-Unpack/Unicorn-Z3/PCAP-strace/VM-Devirt/Concolic-C2/WL-2 CFG |
| **Verdict Explainability** | Opaque risk score | **Proof-Carrying Counterfactual Verdicts**: minimal winning DAG trace, empirical cost delta vs runner-up plans, and minimal finding-flip set (`block → warn → allow`) |
| **Supply-Chain Detection** | Single-file scan | **Differential Behavioral Graph (`v1` vs `v2`)**: detects stripped X.509 signatures, newly added injection APIs, C2 IOCs, entropy caves, and YARA-Forge hits in `< 10 ms` |
| **Auditability & Attestation** | Ephemeral logs | **10-File Signed Audit Pack (`audit-pack`, `1.59 ms` verify)** + **SLSA v1.0 + DSSE Ed25519** + **6-Standard Exchange (`export-all`)** + **Atomic Rego/Cedar/CEL Bundle** |
| **Formal Guarantees** | Manual spot-checks | **Z3/CaDiCaL Formal Proof (`verify-formal`, `72/72` rules in `16 ms`) + Z3 Datalog Multi-Hop PoC Reasoner (`gen-poc`) + Proof-Carrying Verdicts (`pcv-prove`)**: proves Soundness, Monotonicity, Non-Vacuity, Authority Isolation, exact root-cause dominator cuts, and runnable non-destructive PoCs |
| **Streaming & Threat Graph** | Full-batch RAM buffering / opaque ML vectors | **NDJSON Stream (`stream` / `/scan_stream`)** in `O(workers)` RAM + **64-Bit Bitmask Fusion (`1.84 µs/eval`)** + **Behavioral DNA Index (`index-query`, Jaccard `< 2 ms`)** + **Bipartite Threat Graph & Tarjan Pivots (`threat-graph`)** |
| **Extensibility (`v8.0.2`)** | Edit central `if/elif` routers for each new format | **Declarative Domain Packs (`plugins/packs/<pack>/pack.toml`)** with dynamic `DomainLattice.register_domain()`, lazy port manifests (`REG.register_lazy_tool`, `1,000` tools in `<10 ms`, `0` eager imports), atomic 2-phase load/rollback, and default `compiled_hypergraph` solver (`528/528` graph oracle parity) |
| **Observability & Ecosystem** | Heavy web stacks / manual integrations | **Rust Granian ASGI (`12,000+ RPS`) & `warm_daemon` (`40` routes)** + **5 Inline Capture/Enforce Adapters (`integrations/`)** + **32-Tool MCP (`tool-graph mcp-install`)** + **1-Line GitHub Action (`action.yml`)** |

---

## Architecture

> For the AST-generated module/layer map see [docs/ARCHITECTURE_MAP.md](docs/ARCHITECTURE_MAP.md), for quality & release controls see [docs/MAINTENANCE_PLAN.md](docs/MAINTENANCE_PLAN.md) and [docs/QUALITY_INVENTORY.md](docs/QUALITY_INVENTORY.md), for the cross-surface exposure graph design & code-verified falsification audit see [docs/CROSS_SURFACE_ARCHITECTURE.md](docs/CROSS_SURFACE_ARCHITECTURE.md), for the `v7.0.0` 5-Primitive Universal Decomposition Engine see [docs/V7_FIVE_PRIMITIVES.md](docs/V7_FIVE_PRIMITIVES.md), for formal proofs see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), for `v6.0.0` Omni-Artifact Architecture see [docs/V6_OMNI_ARCHITECTURE.md](docs/V6_OMNI_ARCHITECTURE.md), for `v4.0.0` see [docs/V4_ARCHITECTURE_GUIDE.md](docs/V4_ARCHITECTURE_GUIDE.md), for the `v2.0.0` operator reference see [docs/V2_PLATFORM_GUIDE.md](docs/V2_PLATFORM_GUIDE.md), for obfuscated Unity/Android API work see [docs/UNITY_OBFUSCATED_API_EXTRACTION.md](docs/UNITY_OBFUSCATED_API_EXTRACTION.md), and for runtime-gate/API-exploit lessons see [docs/RUNTIME_GATE_AND_API_EXPLOIT_LESSONS.md](docs/RUNTIME_GATE_AND_API_EXPLOIT_LESSONS.md).

```mermaid
flowchart TD
    IN["Input Artifact / Directory / v1 vs v2"] --> DET["Content-First Magic & Domain Router"]
    DET --> PLAN["64-Bit Bitmask Steiner Hypergraph Planner"]
    LEDGER["Empirical Latency Ledger (log2(1+p90))"] --> PLAN
    PLAN --> WAVE["Wave-Parallel DAG Executor + SIMD Content CAS (xxh3_128 + LZ4)"]

    WAVE --> B1["Binary & Structural Branches (mmap PE/ELF/Mach-O, LIEF, CLR, Toolchain)"]
    WAVE --> B2["Signature & Security Branches (YARA-X / YARA-Forge, X.509 Authenticode, Entropy, SIMD IOCs)"]
    WAVE --> B3["Document, Archive & Forensic Branches (PDF/OOXML/OLE2/RTF/LNK, .deb/.tar.zst, Minidump/SQLite/PCAP)"]
    WAVE --> B4["Stacked Extraction & Dynamic Proof (Overlay/OLE2/Doc Carvers -> Capstone -> Unicorn -> Z3 SMT)"]

    B1 --> FUSE["Multi-Branch Convergent Kill-Chain Fusion (Boolean Set Algebra, MITRE ATT&CK)"]
    B2 --> FUSE
    B3 --> FUSE
    B4 --> FUSE

    FUSE --> VER["Verdict Engine + Proof-Carrying Counterfactual Explainer"]
    VER --> OUT["JSON | OASIS SARIF 2.1.0 | STIX 2.1 | Self-Contained HTML | Signed Evidence Bundle | MCP"]
```

### Design Invariants
1. **Zero Hand-Tuned Weights & Zero Hardcoded `TOOL_P90` Floats**: Every `@REG.tool` initializes `TOOL_P90[name] = None`. The planner refuses unmeasured tools. For priced tools, `derive_cost(p90) = log2(1 + p90)` preserves latency order (**0 Kendall inversions**).
2. **Authority Isolation**: Generic signature scans (`authority="signature"`) and enrichment signals (`authority="enrichment"`) can never forge a format-authoritative `allow` verdict. Convergent multi-branch nodes live in a disjoint `converged:*` lattice lane closing into `evaluate_converged_verdict`, keeping planner RPG truncations at **0/0**.
3. **Zero-Copy & Anti-Bomb Safety**: Binary/container parsers read only required pages via read-only `mmap` (closed in `finally:`), SQLite opens in strict `?mode=ro&immutable=1` mode (never creating `-wal`/`-shm` sidecars), and every archive/overlay extractor enforces a hard `64 MiB` anti-decompression-bomb cap.
4. **Scoped Format Authority & Atomic Domain Packs**: Auto-generated plugins under `plugins/auto/` may never claim `authority="format"`. Reviewed Domain Packs under `plugins/packs/<pack>/pack.toml` may claim `authority="format"` only for a concrete `in_domain` (`not in {"", "any", "artifact"}`), load Python modules lazily under `_LAZY_IMPORT_LOCK` only on execution, and roll back atomically if any domain or tool fails validation.
5. **Deterministic Cross-Backend Merkle Canonical JSON**: `evidence_bundle.canonical_json_bytes()` uses pure deterministic normalization (`-0.0 -> 0.0`, sorted `set`/`frozenset`, strict finite floats, UTF-8 `json.dumps`) so RFC 6962 Merkle roots and Ed25519 signatures match byte-for-byte across `[native]` (`orjson`/`msgspec`) and pure-stdlib installs regardless of `PYTHONHASHSEED`.

---

## Historical Hardware-Ceiling Performance

Measured on a 12C/16T x86_64 Windows workstation (Python 3.12, isolated temp state/ledger) against the cold single-process CLI baseline and the physical OS `stat` + `mmap` + `xxh3_128` + loopback hardware floor:

| Workload | Cold CLI Baseline | `tool-graph` (Warm / Daemon, historical run) | Speedup | Hardware Ceiling |
|---|---:|---:|---:|---:|
| **460.6 MB PE (`POST /scan`, Keep-Alive)** | `4,225.0 ms` | **`1.587 ms`** min (`2.004 ms` med) | **`2,662x`** (`2,108x` med) | **`63.0%`** of `1.00 ms` physical floor |
| **9-File (`1.12 GB`) Multi-Modal Batch (8w)** | `40,866.0 ms` | **`36.95 ms`** (`4.11 ms/file`) | **`1,106x`** | Multi-core GIL-releasing pool |
| **16-File (`1.22 GB`) Multi-Modal Batch (8w)** | — | **`62.53 ms`** (`3.91 ms/file`) | — | Multi-core pool |
| **Keep-Alive Loopback `GET /health` RTT** | — | **`0.249 ms`** (`99.2%` socket reuse) | — | Beats non-KA `0.546 ms` floor |
| **Z3 Formal Kill-Chain Proof (`verify-formal`)** | — | **`73.0 ms`** | — | 4 SMT theorems (`UNSAT`/`SAT`) |
| **Cold Multi-Goal Steiner Hypergraph Plan** | `9.5–13.7 ms` | **`0.13–0.35 ms`** | **`35x–58x`** | 64-bit integer bitmask index |
| **Zero-Copy `mmap` PE Sections (460.6 MB)** | `733.4 ms` (`rz-bin`) | **`0.071 ms`** | **`10,329x`** | Header-page `mmap` only |
| **Zero-Copy `mmap` ELF64 Sections (96.4 MB)** | `820.5 ms` (`rz-bin`) | **`0.137 ms`** | **`5,989x`** | Header-page `mmap` only |
| **Zero-Copy `mmap` Mach-O Sections & Codesign** | `62.2 ms` (`rz-bin`) | **`0.060–0.096 ms`** | **`646x–1,036x`** | Header + `CS_SuperBlob` `mmap` |
| **APK DEX Bytecode Audit (4 DEX, 24.5 MB)** | `~57,000 ms` (`apktool`) | **`38.99 ms`** | **`1,460x`** | `mmap` CD + Rust `ahocorasick_rs` |
| **OASIS SARIF 2.1.0 / STIX 2.1 (16-file export)** | — | **`0.145 ms` / `0.309 ms`** | — | `msgspec` / `orjson` serializer |

---

## Quickstart (30 Seconds)

### 1. Install or Run Immediately

> **Packaging note (`8.0.0` → `8.0.3`):** The earlier `8.0.0` wheel omitted `latency_ledger.jsonl` and `rewb_config.toml`, and the `8.0.2` GHCR Docker image omitted `src/toolgraph_sec/` (PyPI wheel/sdist `8.0.2` were unaffected). `8.0.3` bundles `src/toolgraph_sec/`, `latency_ledger.jsonl`, `rewb_config.toml`, and `plugins/packs/*/*.{toml,py}` across both wheels and Docker images (verified by `scripts/check_wheel.py --installed` and `tool-graph doctor --json` inside the container build).

```bash
# Option A — Docker (GHCR, zero local Python setup)
docker pull ghcr.io/tiennood/tool-graph:latest
docker run --rm -v "$PWD:/samples:ro" ghcr.io/tiennood/tool-graph:latest \
  python entrypoint.py auto-deep /samples/target.apk

# Option B — PyPI (or prebuilt wheel from GitHub Releases)
pip install toolgraph-sec

# Option C — From source (with native Rust/C++/SIMD accelerators)
pip install -e ".[all]"
```

### 2. Instant Real-World Usage (`auto-deep` & GitHub SARIF)

```bash
# Universal auto-deep scan (APK, PE/ELF/Mach-O, PDF/OOXML, .zip/.deb, .sol, .eml, IaC, URL/IP, SQLite/regf)
tool-graph auto-deep ./sample.apk
tool-graph auto-deep ./sample.apk --profile malware-only   # Suppresses hardening advisories
tool-graph gen-poc ./suspicious_bundle.zip --out-dir ./poc # Z3 Datalog multi-hop proof + runnable non-destructive PoC
tool-graph mcp-install --client claude-code                # Auto-wire 32 MCP tools into Claude/Cursor/Windsurf/VS Code
tool-graph granian-daemon --workers 4                      # Launch 12,000+ RPS Rust Granian ASGI decision server

# Export OASIS SARIF 2.1.0 for GitHub Code Scanning (zero host-path PII)
tool-graph auto-deep ./target --json > scan.json
python sarif_stix_exporter.py scan.json --sarif results.sarif
```

Drop into any GitHub Actions workflow in one line to gate PRs and upload SARIF 2.1.0 to **Security → Code scanning**:

```yaml
- uses: tiennood/tool-graph@v8.0.3
  with:
    target: ./dist
    profile: malware-only
    upload-sarif: "true"
```

### Historical External Corpus Evaluation (`f6223ca`)

The [v8 baseline](docs/V8_BASELINE.md) records a Windows run on 2026-12-18. Both profiles used the same 52 unique samples from the local cache, with no cross-bucket SHA-256 duplicates or errors.

| Profile | N | TP | FP | TN | FN | Precision | Recall | F1 | p50 | p90 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `balanced` | 52 | 26 | 0 | 26 | 0 | `1.000` | `1.000` | `1.000` | `46.4 ms` | `1.4431 s` |
| `malware-only` | 52 | 26 | 0 | 26 | 0 | `1.000` | `1.000` | `1.000` | — | — |

The baseline reports latency only for `balanced`. These results describe that commit and corpus, not the published wheel or the current checkout.

### 3. Optional External Engines (`setup-tools`) & Portable Vendor Tools

Install the 12 pinned, SHA-256-verified cross-OS external engines (`rg`, `fd`, `gitleaks`, `trivy`, `syft`, `httpx`, `nuclei`, `subfinder`, `dnsx`, `tlsx`, `katana`, `opengrep`, plus optional `--with-jadx`) into `%LOCALAPPDATA%\tool-graph\bin` (Windows) or `~/.local/share/tool-graph/bin` (Linux/macOS):

```bash
# Check installed vs missing optional engines (offline, zero network I/O)
python entrypoint.py setup-tools --check

# Install all 12 zero-Java engines with strict pre-extract SHA-256 verification (tool_manifest.json)
python entrypoint.py setup-tools

# Or install a subset / include Java-backed jadx
python entrypoint.py setup-tools --only rg,fd,tlsx,katana
python entrypoint.py setup-tools --with-jadx
```

Vendor binaries and large rulesets (DIE 4.0, YARA-Forge Core, Capa Rules) are intentionally excluded from git. Fetch and SHA-256 verify them on demand into `./vendor/`:

```bash
python vendor_bootstrap.py
```

### 4. CLI Usage

```bash
# Single-file verdict scan (JSON 4-key envelope: execution, findings, route, verdict)
python entrypoint.py scan ./sample.exe --ask "is this file safe?"

# Export OASIS SARIF 2.1.0, STIX 2.1, CycloneDX 1.5, SPDX 3.0.1 JSON-LD SBOM+VEX, or HTML report
python entrypoint.py scan ./sample.exe --format sarif     > report.sarif.json
python entrypoint.py scan ./sample.exe --format stix2     > bundle.stix2.json
python entrypoint.py scan ./sample.exe --format cyclonedx > sbom.cdx.json
python entrypoint.py scan ./sample.exe --format spdx3     > sbom.spdx3.json
python entrypoint.py scan ./sample.exe --format html      > triage.html

# Export Stage 1-3 clustered Graphviz DOT / Mermaid DAG (< 0.35 ms) & run fail-closed corpus regression diff
python entrypoint.py export-dag --format dot --out ./tool_graph.dot
python entrypoint.py corpus-diff ./baseline.ndjson ./candidate.ndjson

# Evaluate, formally audit & prove Z3 equivalence of Policy-as-Code rules (TOML/JSON, fail-closed)
python entrypoint.py policy-check ./sample.exe --policy ./policy.toml
python entrypoint.py policy-audit ./policy.toml
python entrypoint.py policy-equiv ./policy_v1.toml ./policy_v2.toml

# Export OpenAPI 3.1.0 schema & generate typed Python / TypeScript SDK clients (< 76 us)
python entrypoint.py openapi > openapi.json
python entrypoint.py generate-sdk --lang python     --out ./tool_graph_client.py
python entrypoint.py generate-sdk --lang typescript --out ./tool_graph_client.ts

# Export MITRE ATT&CK v15 / Navigator v4.5 rule coverage (292 rules, 18 techniques)
python entrypoint.py rule-coverage --format navigator --include-z3 --out ./attack_layer.json

# Build & verify reproducible SHA-256 + BLAKE3 source/proof manifest (rewb.repro.v1)
python entrypoint.py repro-manifest --out ./repro_manifest.json
python entrypoint.py repro-manifest --verify ./repro_manifest.json

# Multi-core batch scan with cross-file campaign correlation
python entrypoint.py scan-batch ./samples/* --autonomous

# Start authenticated 127.0.0.1 Keep-Alive daemon (exposes zero-CDN Explorer at http://127.0.0.1:<port>/ui)
python entrypoint.py daemon start
python entrypoint.py scan ./sample.exe --daemon
python entrypoint.py scan-batch ./samples/* --daemon
python entrypoint.py daemon status
python entrypoint.py daemon stop

# Zero-buffering NDJSON streaming triage (O(workers) RAM for 10,000+ paths)
python entrypoint.py stream ./samples/*

# Index & query persistent zero-weight Behavioral DNA (exact Jaccard & containment in < 2 ms)
python entrypoint.py index-add ./sample.exe --label sample-v1
python entrypoint.py index-query ./candidate.exe --top-k 10

# Formally prove all Stage 1-3 kill-chain & verdict theorems in Z3 (~73 ms)
python entrypoint.py verify-formal

# Generate Ed25519 keypair, sign evidence bundles, in-toto/DSSE v1 statements & Verdict Certificates
python entrypoint.py keygen --out-dir ./keys
python entrypoint.py sign-bundle ./bundle.json --key ./keys/rewb_ed25519_private.pem --out ./signed_bundle.json
python entrypoint.py verify-signed-bundle ./signed_bundle.json --pub ./keys/rewb_ed25519_public.pem --target ./sample.exe
python entrypoint.py intoto-statement ./envelope.json --artifact ./sample.exe --sign-key ./keys/rewb_ed25519_private.pem --out ./statement.dsse.json
python entrypoint.py certify-verdict ./envelope.json --artifact ./sample.exe --out ./verdict_cert.json

# Synthesize compiled YARA-X (33 us) & SigmaHQ v2.0 YAML (26.3 us) detection rules from a scan envelope
python entrypoint.py synth-yara  ./envelope.json --out ./synthesized.yar
python entrypoint.py synth-sigma ./envelope.json --out ./synthesized.yml

# Compute exact rational Shapley (28.4 us) & Penrose-Banzhaf/Veto (49.1 us) attribution & Sigstore Bundle v0.3 (95.7 us)
python entrypoint.py shapley-verdict ./envelope.json
python entrypoint.py banzhaf-verdict ./envelope.json
python entrypoint.py oci-bundle ./envelope.json --sign-key ./keys/rewb_ed25519_private.pem --artifact ./sample.exe --out ./cosign_bundle.json

# Synthesize (5.5 ms) / minimize (217 ms) Z3 policies, compile Rego+Cedar+CEL (126.6 us), export all 6 standards atomically (546.7 us) & SARIF diff gate (6.0 ms / 1k)
python entrypoint.py synth-policy ./examples.json --out ./synthesized_policy.toml
python entrypoint.py policy-minimize ./policy.toml --out ./minimal_policy.toml
python entrypoint.py policy-equiv ./policy_a.toml ./policy_b.toml
python entrypoint.py compile-policy-all ./policy.toml --out-dir ./policy_bundle
python entrypoint.py export-all ./envelope.json --out-dir ./exchange_bundle
python entrypoint.py otel-export ./envelope.json --out ./trace.otlp.json
python entrypoint.py sarif-diff ./baseline.sarif ./candidate.sarif --out ./sarif_diff.json

# v7.0.0 5-Primitive Universal Decomposition Engine (containers, declarative TOML text/markup/logs, live refs, forensic binaries, unknown blobs) + cross-OS setup-tools
python entrypoint.py setup-tools --check
python entrypoint.py auto-deep ./any_artifact_or_ref --budget-s 15 --sign-pack
python entrypoint.py unpack-deep ./app.asar
python entrypoint.py decl-scan ./capture.har
python entrypoint.py resolve-ref pkg:pypi/reqeusts@2.31.0
python entrypoint.py forensic-scan ./NTUSER.DAT
python entrypoint.py iac-scan ./Dockerfile
python entrypoint.py ml-scan ./model.pt
python entrypoint.py evm-scan ./Vault.sol
python entrypoint.py email-scan ./phish.eml
python entrypoint.py web-scan https://example.com
python entrypoint.py net-recon example.com
python entrypoint.py pcv-prove ./deep_report.json --out ./verdict_pcv.json
python entrypoint.py evasion-audit ./deep_report.json
python entrypoint.py diff-binary ./orig.apk ./modded.apk
python entrypoint.py health-audit

# Deep budgeted multi-branch convergent scan (PE/ELF/Mach-O/Doc/APK/OCI/Packages/Workspaces + Magika + Trivy/Syft + APKiD)
python entrypoint.py scan ./sample.apk --deep --budget-s 15
python entrypoint.py apk-core ./sample.apk
python entrypoint.py apk-arm64 ./sample.apk
python entrypoint.py apk-jni ./sample.apk
python entrypoint.py apk-cert-c2 ./sample.apk
python entrypoint.py frida-probe ./sample.apk
python entrypoint.py unpack-ram ./memdump.bin
python entrypoint.py deobf-unicorn --self-check
python entrypoint.py kernel-pcap ./capture.pcap
python entrypoint.py vm-devirt ./sample.so
python entrypoint.py concolic-c2 ./sample.bin
python entrypoint.py cfg-fingerprint ./left.bin ./right.bin
python entrypoint.py apkid-scan ./sample.apk
python entrypoint.py magika-verify ./invoice.pdf
python entrypoint.py sbom-scan ./sample.apk --budget-s 10
python entrypoint.py oci-scan ./image.tar
python entrypoint.py pkg-scan ./extension.crx
python entrypoint.py sast-scan ./src
python entrypoint.py secret-scan ./src
python entrypoint.py apk-sast ./sample.apk
python entrypoint.py cfg-scan ./sample.exe
python entrypoint.py wasm-scan ./module.wasm
python entrypoint.py fw-scan ./firmware.bin
python entrypoint.py doc-deep ./invoice.docm
python entrypoint.py campaign-correlate ./reports.json --min-shared 2
python entrypoint.py explain-deep ./deep_report.json
python entrypoint.py deep-pack ./deep_report.json --out ./signed_deep_pack.json
python entrypoint.py scan-dir ./workspace --budget 30 --sast --secrets --sarif

# Signed 10-file forensics audit pack (1.59 ms verify), Owen/Deegan-Packel/Core attribution, M-of-N Quorum, & DAG Steiner (54.8% savings) / spectral / min-cut
python entrypoint.py audit-pack ./envelope.json --out-dir ./audit_pack --sign-key ./keys/rewb_ed25519_private.pem
python entrypoint.py audit-pack --verify-dir ./audit_pack --verify-pub ./keys/rewb_ed25519_public.pem
python entrypoint.py slsa-provenance ./envelope.json --sign-key ./keys/rewb_ed25519_private.pem --out ./provenance.dsse.json
python entrypoint.py owen-verdict ./envelope.json
python entrypoint.py deegan-packel ./envelope.json
python entrypoint.py coalition-core ./envelope.json
python entrypoint.py quorum-sign ./payload.json --key ./keys/rewb_ed25519_private.pem --threshold 2 --out ./quorum.json
python entrypoint.py quorum-verify ./quorum.json --pub ./keys/signer1.pub --pub ./keys/signer2.pub
python entrypoint.py steiner-plan --domain pe
python entrypoint.py critical-path --domain pe
python entrypoint.py dag-mincut --domain pe
python entrypoint.py dag-dominators --domain pe
python entrypoint.py dag-centrality --domain pe --weighted
python entrypoint.py dag-articulation --domain pe
python entrypoint.py dag-spectral --domain pe
python entrypoint.py generate-k8s-manifests --namespace tool-graph --out ./k8s_manifests.yaml

# Schedule triage queues (SEPT/EDF), verify RFC 6962 & C2SP Ed25519 checkpoints (84.9 us / 180.4 us), K8s AdmissionReview v1 & GitHub PR gate
python entrypoint.py schedule-triage ./samples/* --policy sept --workers 4
python entrypoint.py tlog-append ./verdict_cert.json
python entrypoint.py tlog-verify
python entrypoint.py tlog-consistency --first-size 5 --second-size 12
python entrypoint.py tlog-checkpoint --sign-key ./keys/rewb_ed25519_private.pem --out ./checkpoint.json
python entrypoint.py k8s-admission ./admission_review.json --policy ./policy.toml --verify-pub ./keys/rewb_ed25519_public.pem
python entrypoint.py pr-comment ./envelope.json --diff ./corpus_diff.json --out ./pr_comment.md

# Compute exact non-dominated Budget/Coverage Pareto frontier (< 5 ms, symbolic)
python entrypoint.py pareto ./sample.exe

# Export Bipartite Artifact <-> Behavioral-DNA <-> MITRE Threat Graph + Tarjan articulation pivots
python entrypoint.py threat-graph --format mermaid

# Run non-parametric KS + split-conformal latency drift monitor & surgical recalibration planner (read-only)
python entrypoint.py drift-check
python entrypoint.py recalibrate-drifted

# Run all eight regression gates from a source checkout with CI dependencies
python entrypoint.py bench-gate

# Scaffold & AST-validate a community plugin
python entrypoint.py plugin-init my_analyzer pe --out ./my_plugins
python entrypoint.py plugin-validate ./my_plugins/my_analyzer.py

# Real-time directory watcher with JSONL triage alerts + campaign clustering
python watch_daemon.py --dir ./incoming --once
```

### 5. Algorithmic Breakthroughs (Python API)

```python
from pathlib import Path
import entrypoint
from counterfactual_explainer import explain_verdict_counterfactual
from supply_chain_diff import diff_artifacts
from evidence_bundle import export_evidence_bundle, verify_evidence_bundle

# 1. Analyze + Proof-Carrying Counterfactual Explanation
result = entrypoint.analyze(Path("./sample.exe"), ask="is this file safe?", autonomous=True)
proof = explain_verdict_counterfactual(result)
print(proof["counterfactuals"], proof["dag_proof"]["runner_up_deltas"])

# 2. Supply-Chain Differential Behavioral Graph (v1 vs v2)
delta = diff_artifacts(Path("./app_v1.exe"), Path("./app_v2.exe"))
print(delta["verdict"], delta["findings"])

# 3. Deterministic Offline Evidence Bundle (SHA-256 + BLAKE3 Merkle verification)
bundle = export_evidence_bundle(result, Path("./sample.exe"))
assert verify_evidence_bundle(bundle)["valid"] is True
```

### 6. MCP Server Mode (`2024-11-05` JSON-RPC 2.0)

`tool-graph` exposes both a minimal single-tool MCP server (`tools/list == ["scan"]`) and a full 32-tool zero-dependency MCP `2024-11-05` stdio server (`scan_artifact`, `shapley_verdict`, `banzhaf_verdict`, `explain_verdict`, `rule_coverage`, `export_dag`, `verify_formal`, `coalition_core`, `policy_equiv`, `synth_policy`, `dag_mincut`, `dag_dominators`, `scan_deep`, `apk_core_inspect`, `apkid_detect`, `magika_verify`, `scan_container_oci`, `scan_package_ecosystem`, `auto_deep_scan`, `prove_verdict_pcv`, `unpack_ram_blobs`, `deobf_unicorn_z3`, `analyze_kernel_pcap`, `devirt_vm_handlers`, `rewb_web_scan`, `rewb_net_recon`, `rewb_iac_scan`, `rewb_ml_scan`, `rewb_evm_scan`, `rewb_auto_deep`, `rewb_email_scan`, `rewb_datalog_poc`):

```bash
python entrypoint.py mcp-stdio
```

### 7. Docker Quickstart (Non-Root, Loopback-Bound)

```bash
# Build & launch hardened non-root warm_daemon bound strictly to 127.0.0.1:8765
docker compose up -d --build

# Check container health (mounts read-only ./samples and persistent rewb_state volume)
docker compose ps
```

---

## Verification & Cost Audit

Run `tool-graph doctor --json` to inspect the installation offline. From a source checkout, `python scripts/quality.py report --samples 20` writes a standalone dashboard to `.quality/index.html`. A report is not authorization: `python scripts/quality.py guard --dist dist` fails closed on missing, partial or mismatched evidence. See the [operator guide](docs/MAINTENANCE_PLAN.md) and [generated registry](docs/QUALITY_INVENTORY.md).

`bench-gate` checks repository files, not the contents of `site-packages`. Run it from a source checkout with the CI dependencies. A wheel installation supports `bench-gate --help` but rejects the source-only check with exit code 2. To verify a wheel instead, use the [artifact checklist](docs/MAINTENANCE_PLAN.md).

**0 Kendall inversions** means the priced tools are in latency order. It says nothing about coverage: an empty ledger can yield zero inversions with no priced tools. Report both the priced and registered counts. The [maintenance plan](docs/MAINTENANCE_PLAN.md) separates local checks, hosted CI and installed-package verification. `--clean-env` masks optional imports; it is not a fresh install.

```bash
# Audit empirical cost model (must report price_vs_latency_inversions == 0)
python cost_model.py

# Run the verification suite (LPT-scheduled + AST import-closure SHA-256 cached; or --xdist via suite_xdist_plugin.py)
python run_suite.py --workers 8

# Run registered CI checks in parallel (GITHUB_STEP_SUMMARY)
python ci_runner.py
```

---

## Security & Privacy

- **Loopback-Only Daemon**: `warm_daemon.py` binds strictly to `127.0.0.1`, refuses non-loopback hosts, and enforces per-launch `secrets.token_hex(32)` Bearer authentication (`0o600` `daemon.json`, constant-time `secrets.compare_digest`).
- **Safe Static Analysis**: Unpacking and emulation run under strict memory/instruction/decompression caps (10,000-instruction Unicorn cap with zero real OS syscalls, 64 MiB anti-bomb stream cap, DTD/XXE rejection in XML parsers, path-traversal guards on all archives).
- See [SECURITY.md](SECURITY.md) for vulnerability reporting, [CONTRIBUTING.md](CONTRIBUTING.md) for development guidelines, and [CHANGELOG.md](CHANGELOG.md) for release history.

## License

MIT — see [LICENSE](LICENSE).
