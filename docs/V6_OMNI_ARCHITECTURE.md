# `tool-graph` v6.0.0 — Omni-Artifact Security Engine Architecture

> Historical v6.0.0 snapshot, not a current pricing or CI inventory. **66/66** proved kill-chain rules in this release. See the [v8 baseline](V8_BASELINE.md) for the current runner, measured-tool/registry counts and priceability scope.

---

## 1. Omni-Artifact Surface Overview

`tool-graph` v6.0.0 unifies **every major software, cloud, AI, Web3, and network security surface** behind one zero-config dispatcher (`entrypoint.py auto-deep` / `POST /auto-deep` / MCP `rewb_auto_deep`):

```mermaid
flowchart TD
    IN["Any Target: File | Directory | URL | Domain | IPv4/IPv6"] --> NET["Network Classifier (ip_domain_recon_analyzer)"]
    NET -->|URL| WEB["Web/URL Surface (web-scan + httpx + nuclei + katana)"]
    NET -->|Domain / IP| RECON["Domain/IP Recon (net-recon + subfinder + dnsx + tlsx)"]
    NET -->|Directory| WS["SEPT Workspace Scanner (scan-dir + ripgrep AVX2 + fd)"]
    NET -->|Local File| CLS["Content-First Magic + Magika Classifier"]

    CLS -->|PE / ELF / Mach-O| BIN["Binary & Native 15-Layer Stack (mmap, LIEF, Capstone, Unicorn, Z3, CFG, WL-2)"]
    CLS -->|APK| APK["16-Branch / 15-Layer APK Stack (Manifest, DEX, .so, ARM64 .init_array, JNI, Cert/C2, APKiD, 37.8x JADX, ADB/Frida)"]
    CLS -->|OCI .tar / .whl / .crx / .vsix / .jar| PKG["Container & Package Supply-Chain (oci-scan, pkg-scan, Trivy, Syft)"]
    CLS -->|PDF / OOXML / WASM / Firmware| DOC["Document / WASM / IoT Firmware (doc-deep, wasm-scan, fw-scan)"]
    CLS -->|Dockerfile / K8s / Terraform / GHA| IAC["IaC & CI/CD Supply-Chain (iac-scan)"]
    CLS -->|PyTorch / Pickle / GGUF / ONNX / SafeTensors| ML["Zero-Execution AI/ML Models (ml-scan, pickletools ONLY)"]
    CLS -->|Solidity / Vyper / EVM| EVM["Smart Contract / EVM (evm-scan)"]

    WEB --> FUSE["66/66 Z3-Proved Convergent Kill-Chain Fusion (Boolean Set Algebra)"]
    RECON --> FUSE
    WS --> FUSE
    BIN --> FUSE
    APK --> FUSE
    PKG --> FUSE
    DOC --> FUSE
    IAC --> FUSE
    ML --> FUSE
    EVM --> FUSE

    FUSE --> VER["Verdict Engine + Layer Shapley/Banzhaf + Counterfactual evasion_k"]
    VER --> ATT["Proof-Carrying Verdict (Z3 + Ed25519) | SLSA v1.0 | 6-Standard Exchange"]
```

---

## 2. The 15-Layer Exhaustive Binary & APK Stack

| Layer | Capability | Primary Module |
|---|---|---|
| **L1** | Content-first magic + Google Magika neural type verification | `router.py`, `magika_content_verifier.py` |
| **L2** | Zero-copy `mmap` PE / ELF / Mach-O / Manifest structural parsing | `fast_elf_macho_mmap.py`, `apk_native_so_analyzer.py` |
| **L3** | Compiled YARA-X / YARA-Forge + APKiD packer/protector detection | `yarax_forge_scanner.py`, `apkid_layer_adapter.py` |
| **L4** | Supply-chain SBOM & secrets (`trivy`, `syft`, `gitleaks`, `opengrep`) | `supply_chain_trivy_syft.py`, `opengrep_ast_scanner.py`, `gitleaks_secret_scanner.py` |
| **L5** | Unconditional ARM64/ARM `.so` `.init_array` + `SHT_DYNSYM` disassembly | `apk_arm64_so_disasm.py` |
| **L6** | Pure-Python DEX `ACC_NATIVE` <-> ELF `SHT_DYNSYM` JNI bridge tracing | `apk_jni_bridge_tracer.py` |
| **L7** | APK X.509 PKCS#7 / Sig Block 42 vendor mismatch & C2/webhook extraction | `apk_cert_c2_extractor.py` |
| **L8** | Targeted multi-DEX JADX (37.8× speedup) -> Opengrep Java AST SAST | `apk_jadx_sast_bridge.py` |
| **L9** | ADB / Frida read-only runtime hooks + `/proc/<pid>/maps` RWX snapshot | `adb_frida_dynamic_bridge.py` |
| **L10** | In-memory RAM DEX/ELF carver with feedback re-disassembly | `runtime_memory_unpacker.py` |
| **L11** | Unicorn CPU micro-emulation + Z3 `BitVec` opaque-predicate proof | `native_unicorn_z3_deobf.py` |
| **L12** | Pure-Python PCAP (TLS SNI/DNS/HTTP) & kernel `strace` analyzer | `kernel_pcap_trace_analyzer.py` |
| **L13** | VM handler dispatch-loop detection & Z3 `BitVec` devirtualizer | `vm_handler_devirt_analyzer.py` |
| **L14** | Z3 concolic trigger solver & zero-network `OfflineMockC2Responder` | `concolic_c2_protocol_fuzzer.py` |
| **L15** | Register/address-agnostic Weisfeiler-Lehman (WL-2) CFG attribution | `cross_binary_cfg_fingerprint.py` |

---

## 3. Extended Omni-Surfaces

- **Web / URL / Domain / IP (`web-scan`, `net-recon`)**: Offline-safe lexical/HTML/TLS/DNS/IP analysis with opt-in `httpx`, `nuclei`, `katana`, `subfinder`, `dnsx`, and `tlsx`.
- **IaC & CI/CD (`iac-scan`)**: `Dockerfile`, Kubernetes YAML, Terraform (`.tf`), and GitHub Actions workflow supply-chain checks.
- **AI/ML Models (`ml-scan`)**: Zero-execution `pickletools.genops` (never imports `pickle`) for PyTorch ZIP, Pickle, GGUF Jinja SSTI, ONNX external-data traversal, and SafeTensors polyglots.
- **Smart Contracts / EVM (`evm-scan`)**: Solidity, Vyper, and EVM bytecode reentrancy, untrusted `delegatecall`, `tx.origin`, `selfdestruct`, and hidden mint/drain detection.
- **Workspaces (`scan-dir`)**: Smith's Rule SEPT scheduling accelerated by Rust `ripgrep` (AVX2) and `fd` with automatic pure-Python fallbacks.

---

## 4. Formal Verification & Cooperative Game Theory

- **66/66 Z3 4.13.0 Proved Rules (`convergence_formal_verifier.py`)**: Every cross-branch kill-chain rule is mathematically proved for **Soundness (`UNSAT`)**, **Monotonicity (`UNSAT`)**, **Non-Vacuity (`SAT` minimal witnesses)**, and **Authority & Lattice Isolation**.
- **Exact Rational Attribution (`fractions.Fraction`)**: Shapley, Penrose-Banzhaf, Owen coalition-union, Deegan-Packel, Bondareva-Shapley Core, and Counterfactual simultaneous-evasion resilience (`evasion_k`).
- **Proof-Carrying Verdicts (`pcv-prove`)**: Bundles findings + 3-part Z3 SMT witness + Ed25519 signature for offline tamper-evident verification.

---

## 5. Operator & Integration Surfaces

| Surface | Count / Version | Entry Point |
|---|---|---|
| **CLI Subcommands** | Full omni-surface | `python entrypoint.py <subcommand>` |
| **MCP `2024-11-05` Stdio Server** | **30** native tools (`v6.0.0`) | `python entrypoint.py mcp-stdio` |
| **`warm_daemon` + OpenAPI 3.1.0** | **34** Bearer-protected routes (`127.0.0.1`) | `python entrypoint.py daemon start` |
| **Python & TypeScript SDKs** | **34/34** route parity (`sdk_client_generator` v3) | `python entrypoint.py generate-sdk` |
| **Live Explorer UI** | **12** pure-DOM tabs (`v8`, `0` `innerHTML`, `0` CDN) | `GET /ui` |
| **Security Exchange Matrix** | 6 standards atomically (SARIF/CDX/STIX/SPDX/CSAF/OCSF) | `python entrypoint.py export-all` |
| **Policy Compilers** | Atomic OPA Rego v1 + AWS Cedar v4 + K8s CEL v1 | `python entrypoint.py compile-policy-all` |
| **Verification Suite** | **90/90** checks, LPT + AST-cached (`< 1 s` warm) | `python run_suite.py --workers 8` |
