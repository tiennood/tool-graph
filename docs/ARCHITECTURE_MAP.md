# toolgraph-sec Architecture Map (AST-Generated)

> Auto-generated from real Python AST (`python generate_arch_map.py --write`). **341** top-level `.py` modules · **1593** local import edges · **76** CI checks (`ci_runner.py`).

## 1. Layer Architecture (Derived from Real AST Imports)

```mermaid
flowchart TD
    L0["L0: Entrypoints & Servers (7)<br/>entrypoint, warm_daemon, mcp_server_stdio"]
    L5["L5: Exporters & Enforcement (13)<br/>enforcement_adapters, SARIF/STIX, OCSF, SLSA"]
    L1["L1: Core Router & Planner (20)<br/>universal_artifact_router, typed_graph, planner_runtime, models"]
    L2["L2: 5 Universal Primitives (5)<br/>unpacker, declarative_text, live_resolver, forensic_binary"]
    L3["L3: Vertical & Deep Analyzers (54)<br/>PE/ELF/Mach-O, APK/DEX, PDF/OOXML, Sol, Email, ML, IaC, Web"]
    L4["L4: Convergence & Z3 Proofs (14)<br/>convergent_apk_fusion, convergence_formal_verifier (72 rules)"]
    L6["L6: Tooling, Gates & Eval (14)<br/>benchmark_gate (8/8), ci_runner (76/76), corpus_eval, setup_tools"]
    L0 --> L1
    L0 --> L5
    L5 --> L1
    L1 --> L2
    L1 --> L3
    L1 --> L4
    L2 --> L1
    L3 --> L1
    L4 --> L1
    L6 --> L1
```

## 2. Core Hub Modules (Highest In-Degree)

| Module | Imported By (Modules) | Layer | Role |
|---|---:|---|---|
| `typed_graph.py` | 144 | `L1_Core_Planner` | Product lattice (`Type x Domain`), memoized `is_subtype`/`supertypes` |
| `models.py` | 131 | `L1_Core_Planner` | Pydantic schemas, `normalize_finding()`, `strip_host_path()`, 4-key envelope |
| `tools_re.py` | 117 | `L1_Core_Planner` | Tool registry (`@REG.tool`, `TOOL_P90` empirical pricing) |
| `consumers.py` | 77 | `L1_Core_Planner` | Downstream verdict & consumer contracts |
| `planner_runtime.py` | 68 | `L1_Core_Planner` | 64-bit Steiner/RPG hypergraph planner (`plan`, `_rpg`) |
| `cost_model.py` | 51 | `L1_Core_Planner` | Zero-weight `log2(1 + empirical_p90)` costing + Kendall audit |
| `convergence_formal_verifier.py` | 34 | `L4_Fusion_Z3` | Z3 SMT formal verification of 72 kill-chain rules |
| `config.py` | 30 | `L1_Core_Planner` | TOML runtime configuration & policy thresholds |
| `convergent_apk_fusion.py` | 29 | `L4_Fusion_Z3` | Multi-branch Boolean MITRE ATT&CK kill-chain fusion |
| `verdict.py` | 27 | `L1_Core_Planner` | Deterministic count-based verdict engine (`high>=1 -> block`, `med>=2 -> warn`) |
| `router.py` | 26 | `L1_Core_Planner` | Core hypergraph routing & guard checks |
| `universal_artifact_router.py` | 21 | `L1_Core_Planner` | Core subsystem |
| `warm_daemon.py` | 21 | `L0_Entrypoints` | Core subsystem |
| `hashing.py` | 20 | `L1_Core_Planner` | Core subsystem |
| `ed25519_signer.py` | 19 | `L5_Exporters_Enforce` | Ed25519 DSSE signing for audit packs & proof-carrying verdicts |

## 3. Hidden Architectural Issues Detected by AST Audit

Any agent editing this repository MUST read these before refactoring:

### A. Syntax / Encoding Defects (0)
- None (`0` syntax or BOM defects).

### B. Circular Import SCCs (0)
These cycles currently survive only via **lazy in-function imports** (`# noqa: PLC0415`). Do NOT hoist them to top-level imports:

### C. Zero-Indegree Scratch / Orphan Scripts (0)
Unreferenced by any production module (candidates for archival/cleanup in `v8.0`):
- None.

### D. Verification Coverage Split (`76` CI + `33` Local-Hardware = 100% Accounted, `0` Unaccounted)
- **`ci_runner.CI_CHECKS` (`76` checks)**: Portable clean-machine checks executed on every GitHub Actions push (`ubuntu-latest` + `windows-latest`).
- **`ci_runner.LOCAL_HARDWARE_ONLY_CHECKS` (`33` checks)**: Explicitly cataloged hardware/fixture checks (Ghidra/WSL/workstation samples) run via `run_suite.py`.
- **Unaccounted `verify_*.py`**: `0` (`[]`).
