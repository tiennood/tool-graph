# toolgraph-sec Architecture Map (AST-Generated)

> Auto-generated from real Python AST (`python generate_arch_map.py --write`). **189** canonical `.py` modules · **872** local import edges · **11** registered CI checks (`ci_runner.py`).

## 1. Layer Architecture (Conceptual Arrows, Measured Module Counts)

```mermaid
flowchart TD
    L0["L0: Entrypoints & Servers (8)<br/>entrypoint, warm_daemon, mcp_server_stdio"]
    L5["L5: Exporters & Enforcement (8)<br/>enforcement_adapters, SARIF/STIX, OCSF, SLSA"]
    L1["L1: Core Router & Planner (35)<br/>universal_artifact_router, typed_graph, planner_runtime, models"]
    L2["L2: 5 Universal Primitives (4)<br/>unpacker, declarative_text, live_resolver, forensic_binary"]
    L3["L3: Vertical & Deep Analyzers (69)<br/>PE/ELF/Mach-O, APK/DEX, PDF/OOXML, Sol, Email, ML, IaC, Web"]
    L4["L4: Convergence & Z3 Proofs (20)<br/>convergent_apk_fusion, convergence_formal_verifier (72 rules)"]
    L6["L6: Tooling, Gates & Eval (24)<br/>benchmark_gate, ci_runner, corpus_eval, setup_tools"]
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
| `models.py` | 101 | `L1_Core_Planner` | Pydantic schemas, `normalize_finding()`, `strip_host_path()`, 4-key envelope |
| `typed_graph.py` | 95 | `L1_Core_Planner` | Product lattice (`Type x Domain`), memoized `is_subtype`/`supertypes` |
| `tools_re.py` | 87 | `L1_Core_Planner` | Tool registry (`@REG.tool`, `TOOL_P90` empirical pricing) |
| `cost_model.py` | 24 | `L1_Core_Planner` | Zero-weight `log2(1 + empirical_p90)` costing + Kendall audit |
| `config.py` | 23 | `L1_Core_Planner` | TOML runtime configuration & policy thresholds |
| `planner_runtime.py` | 23 | `L1_Core_Planner` | 64-bit Steiner/RPG hypergraph planner (`plan`, `_rpg`) |
| `_paths.py` | 22 | `L1_Core_Planner` | Core subsystem |
| `verdict.py` | 18 | `L4_Fusion_Z3` | Deterministic count-based verdict engine (`high>=1 -> block`, `med>=2 -> warn`) |
| `hashing.py` | 17 | `L1_Core_Planner` | Core subsystem |
| `universal_artifact_router.py` | 13 | `L1_Core_Planner` | Core subsystem |
| `consumers.py` | 11 | `L1_Core_Planner` | Downstream verdict & consumer contracts |
| `router.py` | 11 | `L1_Core_Planner` | Core hypergraph routing & guard checks |
| `setup_tools.py` | 10 | `L6_Tooling_CI` | Core subsystem |
| `evidence_bundle.py` | 9 | `L1_Core_Planner` | Core subsystem |
| `native_accelerators.py` | 9 | `L6_Tooling_CI` | Core subsystem |

## 3. Hidden Architectural Issues Detected by AST Audit

Any agent editing this repository MUST read these before refactoring:

### A. Syntax / Encoding Defects (0)
Checked 208 Python files (canonical=189, integrations=1, package_inits=9, root_shims=1, scripts=8).
- None (`0` syntax or BOM defects).

### B. Circular Import SCCs (Static: 0, With Dynamic Literals: 2)
Inspect lazy imports before moving them to module scope.
1. **Dynamic-Import Cycle (8 modules)**: `advanced_planner`, `cold_probe`, `compiled_hypergraph`, `cost_model`, `online_adaptation`, `planner_runtime`, `plugin_loader`, `runtime_healing`
2. **Dynamic-Import Cycle (3 modules)**: `deep_budget_orchestrator`, `scan_driver`, `universal_artifact_router`
- Dynamic import coverage: `5` internal static-literal edges across `4` modules; `7` modules with variable `import_module`/`__import__`.

### C. Zero-Indegree & Orphan Audit (Unexplained Orphans: 0)
- **Zero-indegree total**: `21` (`15` verify, `5` known CLI, `1` text-ref-only, `0` unexplained).
- **Text-reference-only modules**: `bench_tools`
- **Unexplained orphans**: None.

### D. Verification Registry (Not Execution Results)
- **`ci_runner.CI_CHECKS`**: `11` registered portable checks.
- **`ci_runner.LOCAL_HARDWARE_ONLY_CHECKS`**: `4` registered hardware/fixture checks.
- **Unaccounted `verify_*.py`**: `0` (`[]`).

### E. Physical Subpackage Boundaries & Shim Audit (Shim Issues: 0, Upward Violations: 24)
- **Compatibility shims audited**: `1` (`0` drift/logic issues).
- **Subpackage upward edges**: `analyzers->fusion` (7), `core->routing` (6), `analyzers->routing` (5), `core->fusion` (3), `core->exporters` (1), `primitives->analyzers` (1), `tools->fusion` (1).
