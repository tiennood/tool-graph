# toolgraph-sec Architecture Map (AST-Generated)

> Auto-generated from real Python AST (`python generate_arch_map.py --write`). **361** canonical `.py` modules · **1680** local import edges · **89** registered CI checks (`ci_runner.py`).

## 1. Layer Architecture (Conceptual Arrows, Measured Module Counts)

```mermaid
flowchart TD
    L0["L0: Entrypoints & Servers (12)<br/>entrypoint, warm_daemon, mcp_server_stdio"]
    L5["L5: Exporters & Enforcement (23)<br/>enforcement_adapters, SARIF/STIX, OCSF, SLSA"]
    L1["L1: Core Router & Planner (52)<br/>universal_artifact_router, typed_graph, planner_runtime, models"]
    L2["L2: 5 Universal Primitives (4)<br/>unpacker, declarative_text, live_resolver, forensic_binary"]
    L3["L3: Vertical & Deep Analyzers (70)<br/>PE/ELF/Mach-O, APK/DEX, PDF/OOXML, Sol, Email, ML, IaC, Web"]
    L4["L4: Convergence & Z3 Proofs (37)<br/>convergent_apk_fusion, convergence_formal_verifier (72 rules)"]
    L6["L6: Tooling, Gates & Eval (32)<br/>benchmark_gate, ci_runner, corpus_eval, setup_tools"]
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
| `typed_graph.py` | 142 | `L1_Core_Planner` | Product lattice (`Type x Domain`), memoized `is_subtype`/`supertypes` |
| `models.py` | 141 | `L1_Core_Planner` | Pydantic schemas, `normalize_finding()`, `strip_host_path()`, 4-key envelope |
| `tools_re.py` | 120 | `L1_Core_Planner` | Tool registry (`@REG.tool`, `TOOL_P90` empirical pricing) |
| `consumers.py` | 77 | `L1_Core_Planner` | Downstream verdict & consumer contracts |
| `planner_runtime.py` | 65 | `L1_Core_Planner` | 64-bit Steiner/RPG hypergraph planner (`plan`, `_rpg`) |
| `cost_model.py` | 52 | `L1_Core_Planner` | Zero-weight `log2(1 + empirical_p90)` costing + Kendall audit |
| `convergence_formal_verifier.py` | 34 | `L4_Fusion_Z3` | Z3 SMT formal verification of 72 kill-chain rules |
| `config.py` | 30 | `L1_Core_Planner` | TOML runtime configuration & policy thresholds |
| `convergent_apk_fusion.py` | 29 | `L4_Fusion_Z3` | Multi-branch Boolean MITRE ATT&CK kill-chain fusion |
| `verdict.py` | 28 | `L4_Fusion_Z3` | Deterministic count-based verdict engine (`high>=1 -> block`, `med>=2 -> warn`) |
| `_paths.py` | 27 | `L1_Core_Planner` | Core subsystem |
| `universal_artifact_router.py` | 27 | `L1_Core_Planner` | Core subsystem |
| `router.py` | 23 | `L1_Core_Planner` | Core hypergraph routing & guard checks |
| `warm_daemon.py` | 21 | `L0_Entrypoints` | Core subsystem |
| `hashing.py` | 20 | `L1_Core_Planner` | Core subsystem |

## 3. Hidden Architectural Issues Detected by AST Audit

Any agent editing this repository MUST read these before refactoring:

### A. Syntax / Encoding Defects (0)
Checked 585 Python files (canonical=361, integrations=1, package_inits=9, promote=5, root_shims=201, scripts=8).
- None (`0` syntax or BOM defects).

### B. Circular Import SCCs (Static: 0, With Dynamic Literals: 2)
Inspect lazy imports before moving them to module scope.
1. **Dynamic-Import Cycle (8 modules)**: `advanced_planner`, `cold_probe`, `compiled_hypergraph`, `cost_model`, `online_adaptation`, `planner_runtime`, `plugin_loader`, `runtime_healing`
2. **Dynamic-Import Cycle (3 modules)**: `deep_budget_orchestrator`, `scan_driver`, `universal_artifact_router`
- Dynamic import coverage: `6` internal static-literal edges across `5` modules; `6` modules with variable `import_module`/`__import__`.

### C. Zero-Indegree & Orphan Audit (Unexplained Orphans: 0)
- **Zero-indegree total**: `135` (`122` verify, `9` known CLI, `4` text-ref-only, `0` unexplained).
- **Text-reference-only modules**: `bench_limits`, `bench_tools`, `gen_domains`, `scan_tools`
- **Unexplained orphans**: None.

### D. Verification Registry (Not Execution Results)
- **`ci_runner.CI_CHECKS`**: `89` registered portable checks.
- **`ci_runner.LOCAL_HARDWARE_ONLY_CHECKS`**: `34` registered hardware/fixture checks.
- **Unaccounted `verify_*.py`**: `0` (`[]`).

### E. Physical Subpackage Boundaries & Shim Audit (Shim Issues: 0, Upward Violations: 33)
- **Compatibility shims audited**: `201` (`0` drift/logic issues).
- **Subpackage upward edges**: `analyzers->fusion` (7), `analyzers->exporters` (6), `core->routing` (6), `analyzers->routing` (5), `core->fusion` (3), `tools->routing` (2), `core->exporters` (1), `fusion->servers` (1), `primitives->analyzers` (1), `tools->fusion` (1).
