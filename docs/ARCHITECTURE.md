# tool-graph Architecture & Formal Foundations (historical `v1.0.0` design)

`tool-graph` is a statically typed, empirically priced, formally verified reverse-engineering and malware triage engine. Rather than executing fixed scanner checklists or assigning ad-hoc risk weights, it derives an executable planning graph directly from Python type annotations, prices every tool from measured empirical latency, fuses independent branches through pure Boolean kill-chain algebra, and verifies its own decision invariants with an SMT solver.

---

## 1. Typed Product Lattice (`L_py × L_domain`)

Every tool input and output port is a pair `(T_py, D_dom)`:

- **`T_py` (Structure Axis)**: Python types, `NewType` chains, and Pydantic `BaseModel` MRO (`ImportsDoc ⊑ JsonDoc`, `SectionsDoc ⊑ JsonDoc`).
- **`D_dom` (Domain Axis)**: Content-first artifact and semantic taxonomy (`pe:imports ⊑ pe ⊑ family:executable ⊑ artifact`, `elf:sections ⊑ elf ⊑ family:executable ⊑ artifact`).
- **Product Subtyping**:
  $$(T_1, D_1) \sqsubseteq (T_2, D_2) \iff (T_1 \sqsubseteq_{\text{py}} T_2) \land (D_1 \sqsubseteq_{\text{dom}} D_2)$$
- **Dependent Output Domains (`OutDomain`)**: Multi-format tools (e.g., `rz_bin_sections`) declare `OutDomain("{in0}:sections", allowed=...)`, resolving dynamically against the bound input domain so a PE report never binds to an ELF consumer.
- **Verdict Authority Isolation**: Every `FindingsDoc` carries an explicit authority (`"format"`, `"enrichment"`, or `"signature"`). `evaluate_verdict` requires `Domain("findings")` and enforces `authority == "format"`, making it structurally impossible for a generic signature scan or enrichment heuristic to forge a format-authoritative `allow` verdict.

---

## 2. Zero-Weight Empirical Costing & Zero-Inversion Proof

Two separate tables exist in the planner: empirical wall-clock latency `TOOL_P90[t]` (populated exclusively from cold runs in `latency_ledger.jsonl`) and routing price `TOOL_COST[t]`.

1. **Strict Unmeasured Refusal**: Every `@REG.tool` initializes `TOOL_P90[t] = None`. Any tool with `p90 is None` is excluded from planning until measured empirically.
2. **Exact Empirical p90**: For $n$ cold, successful observations sorted $x_{(1)} \le \dots \le x_{(n)}$:
   $$\widehat{p}_{90}(t) = x_{(\lceil 0.9 \cdot n \rceil)}$$
3. **Monotone Log-Cost Derivation**:
   $$\text{cost}(t) = \log_2\bigl(1 + \widehat{p}_{90}(t)\bigr)$$

**Theorem (Zero Kendall Inversions)**: Because $f(x) = \log_2(1 + x)$ is strictly increasing on $(0, \infty)$, for any two measured tools $t_1, t_2$:
$$\widehat{p}_{90}(t_1) < \widehat{p}_{90}(t_2) \iff \text{cost}(t_1) < \text{cost}(t_2)$$
Hence the Kendall discordant-pair count between routing price and empirical latency is identically **0** by construction.

---

## 3. 64-Bit Bitmask Steiner Hypergraph Planner & Wave-Parallel Execution

Planning over $N = |REG.nodes|$ registered tools (126 in this v1 historical baseline; use the live registry for current runs) with multi-goal targets reduces to **Directed And-Or Hypergraph Shortest-Path + Backward Steiner DAG Extraction**:

- **Pre-Compilation (`compiled_hypergraph.py`)**: Per `graph_fingerprint()`, all ports are interned to dense integers $0 \dots |V|-1$, and subtype closures are pre-computed as Python arbitrary-precision bitmasks (`port_subtypes_mask[p]`).
- **Complexity**: Dijkstra relaxation over the compiled adjacency index runs in $O((|H| + |V|) \log |V|)$, solving multi-goal 5-layer plans in **`0.13–0.35 ms`** cold (35x–58x faster than uncompiled search).
- **Wave-Parallel Execution (`wave_executor.py`)**: Extracted plans are partitioned into topological dependency waves (`wave(step) = 1 + max(wave(dep))`), enforcing `<= 1` disk-mutating tool per wave. Independent branches execute concurrently across a warm thread pool while commits (`post_assert`, `metrics`, `latency_ledger`) serialize in exact plan index order.
- **SIMD Content-Addressed Store (`content_cas.py`)**: Non-mutating tool results are memoized by `(tool, arg_signature)` using `(size, mtime_ns)`-cached `xxh3_128` (`blake3`/`blake2b` fallback) over `(size_8B || head_64KB || mid_64KB || tail_64KB)` with LZ4+msgpack atomic disk persistence (`content_cas.bin`).

```mermaid
flowchart LR
    SEED["Artifact Seed (content magic)"] --> HG["Compiled Bitmask Hypergraph (<0.35 ms)"]
    LEDGER["latency_ledger.jsonl (log2(1+p90))"] --> HG
    HG --> W1["Wave 1: Parallel Static / mmap / Native Branches"]
    W1 --> CAS["SIMD Content CAS (xxh3_128 + LZ4)"]
    CAS --> W2["Wave 2: Stage 1 Convergent Fusion"]
    W2 --> W3["Wave 3: Stage 2/3 Supreme Convergence"]
    W3 --> VER["evaluate_converged_verdict + Counterfactual Proof"]
```

---

## 4. Stage 1–3 Multi-Branch Convergent Kill-Chain Lattice & `0/0` RPG Truncation Proof

To collapse isolated dead-end enrichment leaves into cross-branch threat intelligence without triggering Relaxed Planning Graph (RPG) candidate truncation (`RPG_CANDIDATES = 4`):

1. **Disjoint `converged:*` Lane**: All convergent fusion nodes (`converge_pe_threat`, `converge_pe_attribution`, `converge_pe_supreme`, `converge_elf_threat`, `converge_macho_threat`, `converge_pdf_threat`, `converge_office_threat`, `converge_rtf_eml_threat`, `converge_dynamic_proof`, `converge_blob_shellcode`) emit `FindingsDoc@converged:<branch>` rather than `FindingsDoc@findings:*`.
2. **Bounded Fan-In**: A single terminal `evaluate_converged_verdict(FindingsDoc@converged, ExecutionContext@artifact) -> VerdictDoc@converged:verdict` closes every `converged:*` lane. Consequently, `evaluate_verdict` sees **0** new subtypes and `evaluate_converged_verdict` sees $\le 2$ subtypes per artifact domain ($\ll 4$), guaranteeing **0/0 RPG truncations**.
3. **Acyclic Stacked Extraction Stratification**: Overlay/document/OLE2 carvers emit `ArtifactPath@blob:<kind>` (disjoint from `pe`/`elf`) and `carve_embedded_pe` emits `ArtifactPath@pe:carved` strictly at `offset > 0` with a `64 MiB` anti-bomb cap, enabling 6–8 layer recursive descent with zero `pe -> pe` cycles.
4. **Pure Boolean Set Algebra**: Kill-chain findings fire strictly on exact set conjunctions across $\ge 2$ independent branches (zero magic weights), recording `corroborated_branches`, `trigger_rules`, and `mitre` technique IDs.

```mermaid
flowchart TD
    S1["Stage 1: PE Imports + Authenticode + Overlay + Entropy"] --> C1["converge_pe_threat (converged:pe)"]
    C1 --> C2["Stage 2: converge_pe_attribution (+ Toolchain + IOCs + YARA-X)"]
    E1["Stage 1: Dynamic Proof (Unicorn + Z3 SMT + IOCs)"] --> CD["converge_dynamic_proof (converged:dynamic)"]
    C2 --> C3["Stage 3: converge_pe_supreme (+ YARA-Forge + Dynamic Proof)"]
    CD --> C3
    C3 --> CV["evaluate_converged_verdict (VerdictDoc@converged:verdict)"]
```

---

## 5. Z3 Formal SMT Verification (`convergence_formal_verifier.py`)

Every release proves 4 mathematical theorems over the Stage 1–3 convergent kill-chain rules and `verdict.decide()` in **`z3 4.13.0`** (~73 ms):

1. **Soundness (`UNSAT`)**: For every convergent node, `(all_branches_clean_or_info_only ∧ any_high_killchain_rule)` is unsatisfiable — clean or info-only inputs can never synthesize a `high` kill-chain alert.
2. **Monotonicity (`UNSAT`)**: Under `plan_status ∈ OK_STATUSES`, incrementing `n_high' = n_high + 1` while keeping other counts constant can never downgrade `block -> warn` or `block -> allow`.
3. **Non-Vacuity (`SAT` Witnesses)**: Every kill-chain rule is satisfiable and produces a minimal concrete witness spanning $\ge 2$ independent branches.
4. **Lattice & Authority Isolation**: Verifies `is_subtype("converged:verdict", "artifact") == False`, `TARGETS["findings"] == PortSpec(FindingsDoc, "findings")`, and 0 `pe -> pe` self-loops in the live `REG` graph.

---

## 6. Proof-Carrying Counterfactuals, Supply-Chain Diff & Policy-as-Code

- **Proof-Carrying Counterfactual Verdicts (`counterfactual_explainer.py`)**:
  - Computes the exact **Minimal Hitting Set** over triggered `verdict.COMPOUND_RULES` unioned with threshold removals (`n_high - (block_high - 1)`, `n_medium - (warn_medium - 1)`) needed to flip `block -> warn -> allow`, and runs `verdict.decide()` on every pruned set (`verified_by_decide: True`).
  - Reports the empirical `log2(1 + p90)` cost margin of the winning DAG against top runner-up plans.
- **Supply-Chain Differential Behavioral Graph (`supply_chain_diff.py`)**:
  - Runs multi-branch analysis concurrently on `v1` and `v2` and computes exact set-algebra deltas (`added = S(v2) \ S(v1)`, `removed = S(v1) \ S(v2)`), flagging stripped/tampered X.509 signatures (`T1553.002`), newly added `high` findings, new C2 IOCs (`T1071`), entropy/overlay regressions (`T1027`), and lost binary hardening.
- **Deterministic Profile Policy (`--profile balanced|strict|malware-only`)**:
  - Fail-closed deterministic precedence: (1) Hard block triggers (tampered digest, `block_rules`, `block_mitre_techniques`, `require_x509_verified_for_pe`) cannot be bypassed by allowlists; (2) `allowlist_signers` applies only when `pe.x509.verified` and 0 hard blocks fired; (3) `warn_rules` and `max_predicted_p90_s`; (4) base verdict preservation (never silently downgrading `inconclusive`).

---

## 7. Cryptographic Attestation Chain & Non-Parametric Drift Monitoring

### Offline Evidence Bundle + Ed25519 Attestation (`evidence_bundle.py`, `ed25519_signer.py`)
1. **Canonical PII-Free Serialization (`rewb.bundle.v1`)**: Strips local parent directories to basenames, captures raw cold ledger samples for executed steps, recomputes exact `empirical_p90` and `derive_cost`, and embeds counterfactual proofs + optional SARIF 2.1.0 / STIX 2.1 / CycloneDX 1.5 payloads.
2. **RFC 6962-Style Merkle Root**: Computes per-section SHA-256 digests (`section_hashes`) and deterministic `merkle_root_sha256` (+ `merkle_root_blake3`).
3. **Ed25519 Signature (`rewb.attestation.v1`)**: Signs `canonical_json_bytes(bundle)` with Ed25519 (`87 µs` sign / `137 µs` verify). Offline verification validates both the Ed25519 signature and the inner Merkle root + optional target file SHA-256.

### Non-Parametric Latency Drift & Split-Conformal Monitor (`conformal_monitor.py`)
For each tool with $N \ge 4$ chronological cold observations split into baseline $X_1 \dots X_m$ and recent $Y_1 \dots Y_n$:
- **Two-Sample Kolmogorov-Smirnov Statistic**:
  $$D_{m,n} = \sup_x \bigl|\hat{F}_m(x) - \hat{G}_n(x)\bigr|$$
  with exact asymptotic Smirnov series p-value against significance level $\alpha = 0.05$.
- **Split-Conformal Coverage**: Computes the exact finite-sample 90% conformal quantile $q_{0.9} = X_{(\lceil (m + 1) \cdot 0.9 \rceil)}$ on baseline samples and measures empirical coverage $\frac{1}{n} \sum_{j=1}^n \mathbb{I}[Y_j \le q_{0.9}]$ on recent samples, plus exact `cost_delta_bits = log2(1 + recent_p90) - log2(1 + baseline_p90)`.

---

## 8. Security & Runtime Boundaries

- **Loopback-Only Daemon (`warm_daemon.py`)**: Refuses non-`127.0.0.1` bindings; generates per-launch `secrets.token_hex(32)` stored atomically (`0o600` `daemon.json`), verified with `secrets.compare_digest` on every API route (`/health`, `/scan`, `/scan_batch`, `/scan_stream`, `/topology`, `/explain`, `/diff`, `/bundle`, `/formal`, `/index/stats`, `/index/query`, `/metrics`, `/shutdown`).
- **Zero-CDN Local Explorer (`live_explorer_ui.py`)**: Static HTML5/CSS/JS shell on `GET /ui` with strict `Content-Security-Policy` (`default-src 'none'; connect-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, pure DOM `textContent` rendering (0 `innerHTML`), and session-memory-only Bearer tokens.
- **Anti-Bomb & Isolation Caps**: `64 MiB` cumulative decompression/carve cap across all archives/overlays, `10,000`-instruction Unicorn CPU emulation cap with zero real OS syscalls, read-only SQLite `?mode=ro&immutable=1` URI mode, and `finally:` cleanup of all `mmap`/file handles.
