# Contributing to `tool-graph`

Thank you for contributing to `tool-graph`! This project is built around a small set of non-negotiable engineering invariants that keep planning deterministic, auditable, and fast.

## Core Architectural Invariants

1. **Zero hand-tuned weights, scores, or EMA**:
   - Verdicts and convergent kill-chain rules use **exact Boolean / set-algebra rules** naming the triggering rule IDs and corroborated branches — never opaque numeric risk scores.
   - Routing costs derive strictly from empirical latency measurements: `derive_cost(p90) = log2(1 + p90)`.
2. **Zero hardcoded `TOOL_P90` floats**:
   - Every `@REG.tool` MUST initialize `tools_re.TOOL_P90[name] = None`.
   - Cold latency measurements are recorded empirically into `latency_ledger.jsonl` via `bench_tools.py --record` (`REWB_CAS_ENABLED=0`). `python cost_model.py` must always report **`price_vs_latency_inversions == 0`**.
3. **Verdict authority isolation & Domain Packs**:
   - Edit canonical production modules under `src/toolgraph_sec/` (never add logic to root compatibility shims).
   - New exclusive formats should be declared as atomic Domain Packs under `plugins/packs/<pack>/pack.toml` (`DomainLattice.register_domain`, `REG.register_lazy_tool`) rather than adding `if/elif` branches to core routers.
   - Auto-generated plugins under `plugins/auto/` may never claim `authority="format"`; reviewed packs under `plugins/packs/` may claim `authority="format"` only for a concrete `in_domain` (`not in {"", "any", "artifact"}`).
   - Enrichment scanners emit `FindingsDoc@enrich:findings:<lane>` (`authority="enrichment"`). Only format-authoritative analyzers (`authority="format"`, `Domain("findings:*")`) or multi-branch convergent nodes (`Domain("converged:*")`) may ground verdicts.
   - All new tools must preserve **`verify_truncation.py` = `0/0` RPG truncations**.
4. **Untrusted-input & cross-platform safety**:
   - Enforce `<= 64 MiB` anti-bomb caps on `mmap`/decompression/carving.
   - Lazy-import heavy optional dependencies (`lief`, `yara_x`, `z3`, `dnfile`, `pymupdf`, `unicorn`, `cryptography`, `olefile`) behind a `threading.Lock` so cold CLI import remains fast.
   - Close all `mmap`, `memoryview`, file descriptors, and native handles in `finally:` blocks so immediate `unlink()` works on Windows and POSIX.
   - All tools must be thread-safe under `wave_executor` and `parallel_batch`.
5. **Verification naming convention**:
   - Register each root `verify_<feature>.py` in exactly one `ci_runner.py` registry. `run_suite.py` is a separate local selection, not a mirror of the portable CI list. Do not create files with `test` in their name.
   - Every verification run MUST isolate `REWB_LATENCY_LEDGER` and `REWB_STATE_DIR` into temporary directories so committed live state is never mutated.

## Development Workflow

Follow the [maintenance and release checklist](docs/MAINTENANCE_PLAN.md) when
moving modules, changing verification coverage or preparing a distribution.
Regenerate the architecture map after import changes. For a release, run
`python scripts/check_wheel.py dist` from the same checkout used for the build.

```bash
# 1. Install core + optional native engines + linter
pip install -e ".[all,dev]"

# 2. Download optional portable vendor binaries & rulesets (DIE, YARA-Forge, capa-rules)
python vendor_bootstrap.py

# 3. Lint & format check
ruff check . --no-cache

# 4. Run cost-model monotonicity audit (must be 0 inversions)
python cost_model.py

# 5. Check maintenance/quality contracts, generated docs, and 8-gate benchmark
python scripts/check_maintenance.py
python scripts/check_quality.py
python scripts/quality.py check-docs
python benchmark_gate.py

# 6. Run portable CI checks (FULL-ENV and masked CLEAN-ENV)
python ci_runner.py
python ci_runner.py --clean-env
```

## Pull Request Checklist

- [ ] `ruff check . --no-cache` passes cleanly
- [ ] `python cost_model.py` reports `price_vs_latency_inversions == 0`
- [ ] `python verify_truncation.py` reports `0/0` RPG truncations
- [ ] `python scripts/check_maintenance.py`, `python scripts/check_quality.py`, `python scripts/quality.py check-docs`, and `python benchmark_gate.py` all pass
- [ ] Record PASS, FAIL and SKIP separately for each environment; verify that the committed `latency_ledger.jsonl` and local state were not changed.
- [ ] Zero local paths, personal filenames, secrets, or binary samples committed
