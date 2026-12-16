# toolgraph-sec Architecture Map (AST-Generated)

> Auto-generated from real Python AST (`python generate_arch_map.py --write`). **317** top-level `.py` modules · **1408** local import edges · **59** CI checks (`ci_runner.py`).

## 1. Layer Architecture (Derived from Real AST Imports)

```mermaid
flowchart TD
    L0["L0: Entrypoints & Servers (7)<br/>entrypoint, warm_daemon, mcp_server_stdio"]
    L5["L5: Exporters & Enforcement (13)<br/>enforcement_adapters, SARIF/STIX, OCSF, SLSA"]
    L1["L1: Core Router & Planner (18)<br/>universal_artifact_router, typed_graph, planner_runtime, models"]
    L2["L2: 5 Universal Primitives (4)<br/>unpacker, declarative_text, live_resolver, forensic_binary"]
    L3["L3: Vertical & Deep Analyzers (51)<br/>PE/ELF/Mach-O, APK/DEX, PDF/OOXML, Sol, Email, ML, IaC, Web"]
    L4["L4: Convergence & Z3 Proofs (11)<br/>convergent_apk_fusion, convergence_formal_verifier (72 rules)"]
    L6["L6: Tooling, Gates & Eval (8)<br/>benchmark_gate (7/7), ci_runner (59/59), corpus_eval, setup_tools"]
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
| `typed_graph.py` | 128 | `L1_Core_Planner` | Product lattice (`Type x Domain`), memoized `is_subtype`/`supertypes` |
| `tools_re.py` | 102 | `L1_Core_Planner` | Tool registry (`@REG.tool`, `TOOL_P90` empirical pricing) |
| `models.py` | 97 | `L1_Core_Planner` | Pydantic schemas, `normalize_finding()`, `strip_host_path()`, 4-key envelope |
| `consumers.py` | 76 | `L1_Core_Planner` | Downstream verdict & consumer contracts |
| `planner_runtime.py` | 69 | `L1_Core_Planner` | 64-bit Steiner/RPG hypergraph planner (`plan`, `_rpg`) |
| `cost_model.py` | 48 | `L1_Core_Planner` | Zero-weight `log2(1 + empirical_p90)` costing + Kendall audit |
| `convergence_formal_verifier.py` | 31 | `L4_Fusion_Z3` | Z3 SMT formal verification of 72 kill-chain rules |
| `config.py` | 30 | `L1_Core_Planner` | TOML runtime configuration & policy thresholds |
| `convergent_apk_fusion.py` | 28 | `L4_Fusion_Z3` | Multi-branch Boolean MITRE ATT&CK kill-chain fusion |
| `router.py` | 27 | `L1_Core_Planner` | Core hypergraph routing & guard checks |
| `verdict.py` | 27 | `L1_Core_Planner` | Deterministic count-based verdict engine (`high>=1 -> block`, `med>=2 -> warn`) |
| `ed25519_signer.py` | 19 | `L5_Exporters_Enforce` | Ed25519 DSSE signing for audit packs & proof-carrying verdicts |
| `hashing.py` | 19 | `L1_Core_Planner` | Core subsystem |
| `warm_daemon.py` | 18 | `L0_Entrypoints` | Core subsystem |
| `latency_ledger.py` | 16 | `L6_Aux` | Core subsystem |

## 3. Hidden Architectural Issues Detected by AST Audit

Any agent editing this repository MUST read these before refactoring:

### A. Syntax / Encoding Defects (0)
- None (`0` syntax or BOM defects).

### B. Circular Import SCCs (3)
These cycles currently survive only via **lazy in-function imports** (`# noqa: PLC0415`). Do NOT hoist them to top-level imports:
1. **Cycle (2 modules)**: `yara_builtin_rules`, `yara_rule_compiler_cache`
2. **Cycle (10 modules)**: `advanced_planner`, `cold_probe`, `compiled_hypergraph`, `cost_model`, `online_adaptation`, `planner_runtime`, `plugin_loader`, `retrieval_scaling`, `router`, `runtime_healing`
3. **Cycle (11 modules)**: `benchmark_gate`, `community_health_audit`, `deep_budget_orchestrator`, `enforcement_adapters`, `entrypoint`, `mcp_server_stdio`, `streaming_pipeline`, `universal_artifact_router`, `verify_schema_contract`, `warm_daemon`, `watch_daemon`

### C. Zero-Indegree Scratch / Orphan Scripts (14)
Unreferenced by any production module (candidates for archival/cleanup in `v8.0`):
- `_probe`, `ban_probe`, `bench_heuristic`, `bench_limits`, `bench_tools`, `diag_androguard`, `elite_blowup`, `elite_profile`, `gen_domains`, `measure_unseen`, `memo_probe`, `mime_spine`, `scan_tools`, `timing_probe`

### D. Verification Coverage Split (`59` CI vs `38` Local-Only)
- **`ci_runner.py` (`59` checks)**: Runs on every GitHub Actions push (`ubuntu-latest` + `windows-latest`).
- **Local-only `verify_*.py` (`38` scripts)**: Legacy/hardware-dependent checks (e.g. Ghidra/WSL/local fixtures) run via `run_suite.py` but excluded from clean-machine CI.
