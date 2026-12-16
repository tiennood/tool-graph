# tool-graph v4.0.0 Architecture Guide

`tool-graph` is a zero-weight, formally verified, multi-branch static and dynamic binary/artifact triage engine built around a typed product-lattice planning graph (`L = L_py x L_domain`).

## Core Design Principles

1. **Zero Hand-Tuned Weights**: Every tool cost is derived strictly from empirical cold latency measurements via `cost = log2(1 + p90)` stored in `latency_ledger.jsonl` (`0` Kendall ranking inversions). Unmeasured tools (`p90 = None`) are refused rather than guessed.
2. **Formal Verification Over Heuristics**: Convergent multi-branch kill-chain rules are pure Boolean set-algebra formulas proved in Z3 (`Soundness`, `Monotonicity`, `Non-Vacuity`, and `Authority & Lattice Isolation`).
3. **Proof-Carrying & Tamper-Evident Outputs**: Verdicts carry exact rational game-theoretic attribution (Shapley, Banzhaf, Owen, Deegan-Packel, Coalition Core), minimal counterfactual evasion sets (`evasion_k`), RFC 6962 Merkle proofs, and Ed25519 cryptographic signatures.
4. **Hardware-Ceiling Execution**: Zero-copy `mmap` parsers, SIMD `xxh3_128`/`blake3` content-addressed memoization (`content_cas.py`), topological wave-parallel execution, persistent HTTP/1.1 Keep-Alive `warm_daemon`, and `O(E log V)` 64-bit bitmask Steiner hypergraph planning.

## v4.0.0 System Architecture

```mermaid
flowchart TD
    IN["Artifact or Directory Input"] --> ROUTE["Universal Artifact Router (auto-deep)"]
    ROUTE --> PLAN["64-bit Bitmask Steiner Hypergraph Planner"]
    LEDGER["Empirical Latency Ledger (log2(1+p90))"] --> PLAN
    PLAN --> EXEC["Wave-Parallel Executor + SIMD Content CAS"]
    EXEC --> B1["Native PE / ELF / Mach-O / CFG / WASM"]
    EXEC --> B2["Mobile APK / DEX / JADX SAST / Native JNI"]
    EXEC --> B3["Containers / Packages / Documents / Firmware"]
    B1 --> FUSE["Stage 1-3 Convergent Kill-Chain Fusion (Z3-Proved)"]
    B2 --> FUSE
    B3 --> FUSE
    FUSE --> VERDICT["Rule-Based Verdict + Deep Explainer (Shapley / Banzhaf / evasion_k)"]
    VERDICT --> PCV["Proof-Carrying Verdict + Signed Deep Pack (RFC 6962 + Ed25519)"]
    PCV --> OUT["CLI / Warm Daemon (OpenAPI 3.1) / MCP stdio / Explorer UI / SARIF / STIX / CycloneDX / SLSA"]
```

## Key Subsystems in v4.0.0

| Layer | Modules | Guarantees |
|---|---|---|
| **Planning & Costing** | `compiled_hypergraph.py`, `cost_model.py`, `pareto_frontier.py`, `dag_steiner_plan.py` | `0` Kendall inversions, `0/0` RPG truncations, exact Pareto & Dreyfus-Wagner optima |
| **Execution & Caching** | `wave_executor.py`, `parallel_batch.py`, `content_cas.py`, `fast_serializer.py` | Bounded thread-safe LRU, `REWB_CAS_ENABLED=0` cold isolation, sub-ms warm scans |
| **Universal Deep Routing** | `universal_artifact_router.py`, `workspace_sept_deep_scanner.py`, `triage_queue_scheduler.py` | Single-entry `auto-deep` dispatch across binaries, APKs, containers, packages, docs, WASM, firmware, and workspaces |
| **Convergent Fusion & Z3** | `convergent_*_fusion.py`, `convergence_formal_verifier.py`, `policy_proof_carrying_verdict.py` | `>= 36` Z3-proved kill-chain rules + offline Proof-Carrying Verdicts (`PCV`) |
| **Attribution & Counterfactuals** | `deep_verdict_explainer.py`, `shapley_rule_attribution.py`, `banzhaf_power_index.py`, `verdict_deegan_packel.py`, `counterfactual_explainer.py` | Exact `fractions.Fraction` efficiency (`0` rounding drift) & minimal flip sets |
| **Attestation & Transparency** | `evidence_bundle.py`, `ed25519_signer.py`, `signed_deep_verdict_pack.py`, `evidence_transparency_log.py`, `merkle_log_consistency.py`, `tlog_signed_checkpoint.py`, `k_of_n_threshold_signer.py`, `verifiable_audit_pack.py` | RFC 6962 inclusion/consistency proofs, C2SP signed checkpoints, M-of-N Ed25519 quorums, offline-verifiable audit packs |
| **Interfaces & Governance** | `entrypoint.py`, `warm_daemon.py`, `mcp_server_stdio.py`, `live_explorer_ui.py`, `openapi_spec.py`, `community_health_audit.py` | `127.0.0.1`-only Bearer auth, `0` `innerHTML` zero-CDN UI, `>= 25` OpenAPI routes, `>= 18` MCP tools |

## Quick Verification Commands

```bash
# 1. Full community health & mathematical invariant audit
python community_health_audit.py --self-check

# 2. Cost monotonicity audit (0 Kendall inversions)
python cost_model.py

# 3. Formal Z3 4-theorem verification
python convergence_formal_verifier.py

# 4. Unified CI/PR regression gate
python benchmark_gate.py
```
