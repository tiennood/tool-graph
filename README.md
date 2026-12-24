# tool-graph

**Cross-Surface Security & Exposure Graph + Empirical Multi-Domain Triage Engine (`toolgraph-sec`).**

`tool-graph` correlates secrets, hidden API/GraphQL endpoints, cloud infrastructure references, and binary/package threats across **Mobile (APK/IPA, Flutter, React Native, DEX)**, **Web (JS bundles, `.js.map`, DOM/WebView sinks)**, **Repo / Git History / IaC / Docker**, and **Native Binaries (PE/ELF/Mach-O/WASM/PDF/Office/Email/ML/EVM)** — backed by a typed product-lattice hypergraph planner (`log2(1 + empirical_p90)` costing, **0 Kendall inversions**), **Z3 Datalog** multi-hop proofs, and **RFC 6962 Merkle + Ed25519** evidence bundles.

---

## Architecture

> Generated & design docs: [docs/CROSS_SURFACE_ARCHITECTURE.md](docs/CROSS_SURFACE_ARCHITECTURE.md) · [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/ARCHITECTURE_MAP.md](docs/ARCHITECTURE_MAP.md) · [docs/MAINTENANCE_PLAN.md](docs/MAINTENANCE_PLAN.md) · [docs/QUALITY_INVENTORY.md](docs/QUALITY_INVENTORY.md) · [VMOSCloud ARM64 Cloud Phone Workflow](docs/VMOSCLOUD_CLOUDPHONE_WORKFLOW.md) · [RE Agent Workflow Standard](docs/RE_AGENT_WORKFLOW_STANDARD.md) · [Dynamic Android RE Workflow](docs/DYNAMIC_ANDROID_RE_WORKFLOW.md) · [Delta 2.750 E2E report](docs/reports/DELTA_2_750_EXECUTOR_E2E_REPORT.md) · [Delta 2.750 gate Luau notes](docs/reports/DELTA_2_750_GATE_LUA_DISASM_NOTES.md) · [Delta 2.750 standalone engine + rounds log](docs/reports/DELTA_2_750_STANDALONE_ENGINE_AND_ROUNDS_NOTES.md) · [Delta 2.750 keysystem getkey API workflow](docs/DELTA_GETKEY_API_WORKFLOW.md)

```mermaid
flowchart TD
    S1["Mobile APK / IPA<br/>(DEX, strings.xml, Flutter libapp.so, RN/Hermes, WebView)"] --> EX["Deep Secret + Surface Entity Extractors<br/>(Shannon entropy, placeholder filter, zero cleartext)"]
    S2["Web / JS Bundle / .js.map<br/>(Webpack/Next chunks, sourcesContent, GraphQL, DOM sinks)"] --> EX
    S3["Repo / Git History / IaC / Docker<br/>(deleted commit blobs, .env, Dockerfile, K8s, Terraform, .asar)"] --> EX
    S4["Binaries, Docs & Live Refs<br/>(mmap PE/ELF/Mach-O, YARA-X, PDF/OOXML, Email, ML, EVM)"] --> PLAN["Typed Product-Lattice Hypergraph Planner<br/>(log2(1 + p90) Empirical Ledger, 0 Inversions)"]

    EX --> CORR["Cross-Surface Graph + Z3 Datalog Correlator<br/>(multi-hop secret/host/cloud pivots + provenance chain)"]
    PLAN --> CORR
    CORR --> VER["Verdict Engine + Counterfactual Explainer + Z3 Formal Proofs"]
    VER --> OUT["JSON | OASIS SARIF 2.1.0 | OCSF | HTML | Merkle/Ed25519 Bundle | 16-Tool MCP"]
```

### Core Capabilities

| Capability | What `tool-graph` Does |
|---|---|
| **Cross-Surface Exposure Graph (`cross-surface`)** | Links secrets (SHA-256 digests, never cleartext), API/GraphQL routes, Firebase/S3/GCS/Azure/K8s refs, and WebView/DOM sinks across Mobile + Web + Git history + Docker/`.asar` via Z3 Datalog multi-hop chains and RFC 6962 Merkle proofs. |
| **Universal Deep Triage (`auto-deep`)** | Content-first routing and bounded fixpoint unpacking across PE/ELF/Mach-O, APK/IPA, OCI/Docker, `.whl`/`.crx`/`.asar`, PDF/OOXML/OLE2, `.eml`, `.sol`, ML models, IaC, URLs, domains/IPs, and forensic artifacts (`--profile balanced\|strict\|malware-only`). |
| **Empirical Zero-Weight Planning** | Every `@REG.tool` starts unpriced (`TOOL_P90[name] = None`) and is priced strictly by `log2(1 + empirical_p90)` from `latency_ledger.jsonl` (**0 Kendall inversions**). |
| **Formal & Proof-Carrying Output** | Z3/CaDiCaL verification of `72` convergent kill-chain rules (`verify-formal`), Z3 Datalog PoC generation (`gen-poc`), counterfactual verdict explanations, and deterministic cross-backend Merkle + Ed25519 signing. |
| **Supply-Chain & Binary Diff** | Differential behavioral graphs (`v1` vs `v2`) and APK/binary trojanization diffing (`diff-binary`, `corpus-diff`). |
| **Declarative Domain Packs** | Add domains/analyzers via `plugins/packs/<pack>/pack.toml` with lazy port registration, atomic 2-phase load/rollback, and non-hijacking `register_surface_enricher()` hooks. |
| **Runtime, MCP & CI** | 16-tool stdio MCP server (`mcp-install`, includes `rewb_cross_surface` & `rewb_auto_deep`), optional Rust Granian ASGI / `warm_daemon`, 5 capture/enforce adapters (`integrations/`), and 1-line GitHub Action (`action.yml`). |

### Design Invariants
1. **Zero Hand-Tuned Weights**: Planner refuses unmeasured tools; `derive_cost(p90) = log2(1 + p90)` maintains **0 Kendall inversions**.
2. **Authority Isolation**: Generic signature/enrichment signals can never forge a format-authoritative `allow` verdict.
3. **Zero-Copy & Anti-Bomb Safety**: Read-only `mmap` binary parsing, strict `?mode=ro&immutable=1` SQLite inspection, `64 MiB` anti-decompression-bomb cap, zero `pickle` execution, and zero host-path PII (`models.strip_host_path()`).
4. **Deterministic Canonical Merkle JSON**: `evidence_bundle.canonical_json_bytes()` produces byte-identical RFC 6962 roots across `[native]` and stdlib-only installs regardless of `PYTHONHASHSEED`.

---

## Quickstart

### 1. Install

```bash
# PyPI
pip install toolgraph-sec

# From source (with native Rust/C++/SIMD accelerators)
pip install -e ".[all]"

# Docker (GHCR, non-root)
docker pull ghcr.io/tiennood/tool-graph:latest
docker run --rm -v "$PWD:/samples:ro" ghcr.io/tiennood/tool-graph:latest \
  tool-graph auto-deep /samples/target.apk
```

> **Verify installation offline:** `tool-graph doctor --json`

### 2. Core Commands

```bash
# Cross-Surface Exposure Graph across Mobile APK/IPA + Web JS/.js.map + Repo/Git/IaC/Docker
tool-graph cross-surface ./app.apk ./web-dist ./repo --compact

# Universal multi-domain deep triage (add --live for httpx/katana/nuclei/dnsx/tlsx/subfinder on web/domains)
tool-graph auto-deep ./target --profile balanced
tool-graph auto-deep ./sample.apk --profile malware-only
tool-graph auto-deep https://example.com --live

# Z3 Datalog multi-hop PoC proof & formal theorem check
tool-graph gen-poc ./suspicious_bundle.zip --out-dir ./poc
tool-graph verify-formal

# Single-file scan & report export (JSON, OASIS SARIF 2.1.0, OCSF, HTML, Merkle bundle)
tool-graph scan ./sample.exe --format sarif > results.sarif
tool-graph scan ./sample.exe --format html  > triage.html

# Export SARIF 2.1.0 from an auto-deep report for GitHub Code Scanning
tool-graph auto-deep ./target --json > scan.json
python -m toolgraph_sec.exporters.sarif_stix_exporter scan.json --sarif results.sarif

# Diff binaries / releases & correlate multi-artifact campaigns
tool-graph diff-binary ./orig.apk ./modded.apk
tool-graph campaign-correlate ./reports.json --min-shared 2

# Sign & verify deterministic Merkle evidence bundles (Ed25519)
tool-graph keygen --out-dir ./keys
tool-graph sign-bundle ./bundle.json --key ./keys/rewb_ed25519_private.pem --out ./signed_bundle.json
tool-graph verify-signed-bundle ./signed_bundle.json --pub ./keys/rewb_ed25519_public.pem --target ./sample.exe
```

### 3. Domain-Specific Analyzers

```bash
# Mobile, Web, IaC, Supply-Chain, Email, ML, EVM & Forensics
tool-graph apk-core ./sample.apk          # Native .so, DEX, YARA-X
tool-graph web-scan https://example.com   # Lexical + optional read-only HTTP/TLS
tool-graph net-recon example.com          # DNS/DGA/fast-flux/C2 classification
tool-graph iac-scan ./Dockerfile          # Dockerfile, K8s, Terraform, GitHub Actions
tool-graph oci-scan ./image.tar           # Docker/OCI tar layers
tool-graph pkg-scan ./extension.crx       # .whl, .nupkg, .vsix, .crx, .jar
tool-graph email-scan ./phish.eml         # Phishing/auth/attachment forensics
tool-graph ml-scan ./model.pt             # Zero-execution pickle/safetensors/GGUF audit
tool-graph evm-scan ./Vault.sol           # Solidity/Vyper/EVM bytecode audit
tool-graph forensic-scan ./NTUSER.DAT     # Registry, SQLite, minidump, PCAP
```

### 4. GitHub Actions (1-Line SARIF Gate)

```yaml
- uses: tiennood/tool-graph@v8.0.3
  with:
    target: ./dist
    profile: malware-only
    upload-sarif: "true"
```

### 5. MCP Server (16 Tools) & Local Daemon

```bash
# Wire 16 stdio MCP tools (JSON-RPC 2.0, 2024-11-05) into Antigravity/Claude/Cursor/Generic
tool-graph mcp-install --client antigravity   # or: claude | cursor | generic
tool-graph mcp-stdio

# Optional loopback-only authenticated daemon (127.0.0.1, 256-bit Bearer token)
tool-graph daemon start
tool-graph granian-daemon --workers 4

# Optional SHA-256-verified external engines (19 tools: rg, fd, gitleaks, trivy, syft, grype, opengrep, osv-scanner, zizmor, nuclei, httpx, katana, subfinder, dnsx, tlsx, capa, floss, qpdf, jadx)
tool-graph setup-tools --check
tool-graph setup-tools --only rg,fd,tlsx,katana
python vendor_bootstrap.py
```

### 6. Python API

```python
from pathlib import Path
from toolgraph_sec.servers import entrypoint
from toolgraph_sec.fusion.cross_surface_graph import correlate_cross_surface
from toolgraph_sec.core.evidence_bundle import export_evidence_bundle, verify_evidence_bundle

# 1. Cross-Surface Attack & Exposure Graph
cs = correlate_cross_surface([Path("./app.apk"), Path("./web-dist"), Path("./repo")])
print(cs["summary"], cs["cross_surface_links"])

# 2. Single-artifact verdict + deterministic Merkle bundle
result = entrypoint.analyze(Path("./sample.exe"), ask="is this file safe?", autonomous=True)
bundle = export_evidence_bundle(result, Path("./sample.exe"))
assert verify_evidence_bundle(bundle)["valid"] is True
```

---

## Verification & Quality Gates

From a source checkout:

```bash
python -m ruff check . --no-cache      # Lint hygiene (0 errors)
python ci_runner.py                    # 11 portable CI checks (FULL-ENV)
python ci_runner.py --clean-env        # Same 11 checks with optional deps masked
python benchmark_gate.py               # 8 regression gates (cost, Z3, PII, hotpath, parity, schema, arch)
python -m toolgraph_sec.core.cost_model  # Empirical cost monotonicity audit (0 Kendall inversions)
python scripts/quality.py check-docs   # Generated docs & release contract check
```

See [docs/MAINTENANCE_PLAN.md](docs/MAINTENANCE_PLAN.md) and [docs/QUALITY_INVENTORY.md](docs/QUALITY_INVENTORY.md) for the release contract and wheel verification checklist.

---

## Security & License

- **Loopback-Only Daemon**: `warm_daemon` binds strictly to `127.0.0.1` with per-launch `secrets.token_hex(32)` Bearer authentication (`0o600` `daemon.json`, constant-time `secrets.compare_digest`).
- **Safe Static Analysis**: Strict memory/instruction/decompression caps, DTD/XXE rejection, path-traversal guards, and zero execution of untrusted payloads.
- See [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE) (MIT).
