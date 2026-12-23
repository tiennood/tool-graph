# Growing tool-graph without release drift

Scope: maintenance of the Python distribution, verification and documentation.
This is a plan and a release checklist, not evidence that a release has passed.
Development builds use a `.devN` suffix. Remove it only in the reviewed release
change, then tag the exact verified commit. A development wheel is not a release.

## What changes together

| Change | Source of truth | Update and verify in the same PR |
| --- | --- | --- |
| Move or add Python code | `src/toolgraph_sec/` and supported entry points | Keep existing imports working. Check reverse imports, regenerate [the map](ARCHITECTURE_MAP.md), compare a clean checkout with the working tree. |
| Add a check | `CI_CHECKS` or `LOCAL_HARDWARE_ONLY_CHECKS` in `ci_runner.py` | Pick one registry. Record required fixtures. Never count missing scripts or skipped fixtures as successful executions. |
| Change packaged resources | `setup.py` and `MANIFEST.in` | Verify both the source archive and the wheel built from it. Check the installed package outside the repository, without a developer ledger override. |
| Change release version | `project.version` in `pyproject.toml` | Compare tag, installed metadata, CLI, Python, MCP server and OpenAPI defaults. Protocol versions are independent. Do not reuse a published version. |
| Update a benchmark | A single recorded run | Include commit, platform, profile, dataset size, cache state and failures. Keep historical runs separate; totals must equal the sum of comparable rows. |

## Operating the quality controls

`tool-graph doctor` (or `--json`) checks Python, required distribution versions and bundled assets without a network connection. Run `python scripts/check_quality.py` for synthetic positive/negative guard tests, reproducible fixture isolation, performance comparisons and doctor contract drift. `python scripts/check_maintenance.py` also exercises real cache logic with a mock child process. Synthetic files never satisfy real sample requirements.

The [generated inventory](QUALITY_INVENTORY.md) reads version, gates, platform policy and registrations from code. After editing the registries or imports run `python generate_arch_map.py --write` and `python scripts/quality.py docs`; CI checks both for drift. The source control center does not ship as a wheel command.

### Dashboard and regression history

Run `python scripts/quality.py report --samples 20`. Open `.quality/index.html` locally. No server or network needed. `report.json` carries the same snapshot. `history.json` retains 30 observations per output directory. `--out DIR` selects a separate history. Re-run to refresh. The check filter uses Git impact selection, not test execution; an unavailable comparison selects the entire CI registry. A report can succeed while its release decision is BLOCKED.

`python scripts/quality_perf.py --samples 100 > baseline.json` measures fresh Python processes importing the package. Keep baselines outside the checkout. Compare on the same machine and interpreter using `--samples 100 --baseline PATH --max-regression-pct 15` or explicit `--max-p95-ms`, `--max-cpu-ms`, `--max-peak-bytes` budgets. These are operator limits, not tool prices. CPU is child CPU time; peak is traced Python allocation, not RSS. A short run is not a leak test or a throughput benchmark. Exit codes: 0 within budget, 1 violation, 2 bad inputs.

### Release decision and evidence provenance

Use a new evidence directory per candidate (default `.quality/evidence`, override `--evidence DIR`). Never collect into tracked files. `--evidence FILE` on the CI runner instead selects a single output file. Each `*.ci.json` contains status, exit, timing, mode, OS, Python, version and a clean commit, not captured log tails. A subset is useful for diagnosis, never sufficient to release. A dirty checkout or archive has an empty commit. `python scripts/quality.py benchmark` records the local source gates in `<system>.bench.json`.

Use `python scripts/quality.py package --dist dist --installed-python PATH` after installing the local wheel with pip into an empty venv. The calling interpreter needs Twine. The check compares SHA-256 against pip's direct installation record, runs dependency and installation checks, and records both package digests in `package.json`. Do not mix distributions from different builds. Setting `SOURCE_DATE_EPOCH` helps control timestamps but does not guarantee identical archives across builders.

`python scripts/quality.py guard --dist dist` returns 0 only for a clean reviewed candidate with complete matching evidence; 1 indicates blockers, 2 indicates an input/operation error. Check the exit code of this invocation, not an old report. Neither `guard` nor `report` publishes. The release workflow checks the tag and builds once. It combines both normal runner artifacts and both benchmark records with **maintainer-reviewed** masked results provided as the complete JSON objects in repository variables `TG_WINDOWS_MASKED_CI` and `TG_LINUX_MASKED_CI`. Require trustworthy provenance for these inputs: the evaluator validates contents, not signatures. Never grant variable write access to untrusted contributors. Missing variables, skipped checks (even optional ones), missing fixtures, stale commits or changed distributions block all publishers. A default checkout without the optional APK is therefore not release-ready. Do not bypass this by fabricating PASS evidence. Use separate release review for local-only checks and unresolved cases.

The compatibility job exercises the base installation on Windows and Linux across Python 3.11–3.13. It is independent of the full release matrix. Hosted jobs are not deemed successful until their actual results are available.

## Now — stabilize before extending

1. Fail at the first build error with its diagnostic. Verify installed artifacts, not just an editable checkout. Report registered and priced counts beside inversions. Check a negative case with a missing asset.
2. Use the same source inventory and import resolution for the map and change impact. Check `_paths` has real importers, is not marked safe to delete, and selects the architecture verifier. Ignore developer scratch files. Regeneration must be deterministic.
3. Distinguish missing checks, optional fixtures and real passes. Run the runner self-check, lint, targeted checks and the same checks on a clean snapshot. Record omissions rather than extrapolating to the whole suite.
4. Separate published versions from development results. Review the integrated diff independently for packaging and dependency analysis. No automatic tagging, pushing or publishing from a local verification run.

## Next release — maintainer gate

- From the checkout, run `python scripts/check_maintenance.py` and `python benchmark_gate.py` with the CI dependencies. The eight source gates require the project tree. Do not lint or inventory an installation directory as if it were a checkout.
- Run `python scripts/check_wheel.py dist` against the checkout that built the sdist. Install the wheel in an empty venv, then use that venv's Python with `-I <checkout>/scripts/check_wheel.py --installed` from outside the checkout. A wheel must report a clear source-checkout requirement for `bench-gate`, not a traceback or a successful partial benchmark.
- Reject empty pricing or an unpriced registered node other than the documented `binwalk_extract` exception. A missing optional binary is not a measurement. Never insert synthetic samples to satisfy a gate.
- Start from a reviewed commit. Run the full portable suite on Windows and Linux, the masked-dependency suite, the regression gate and the artifact checks. Do not release on missing evidence. A masked run is not an isolated installation.
- Build the sdist once and build the wheel from it. Use the same checked files for GitHub and PyPI. Record SHA-256, version, commit, CI URLs and any skipped local fixtures. Compare published digests with the recorded ones before announcing success.
- For a failed build, retain the first error and fix forward. For an already published defect, document the affected version and issue a new version after review; do not silently replace artifacts or move tags.

## Later — expand by small, reversible changes

Migrate one internal import family per PR. Keep public shims until a documented deprecation window has passed and both old and canonical imports are covered. Review the impact report before removal; it cannot prove the absence of dynamic callers. Treat unknown changes as requiring the full suite. Add supported Python versions to the CI matrix only with reproducible dependency and installation checks.

On each release, review skipped fixtures, stale documentation, extra local files and the delta in package contents. Publish benchmarks only for the exact revision measured. Keep changes to functionality separate from mechanical moves, so a regression can be reverted without reverting unrelated work.
