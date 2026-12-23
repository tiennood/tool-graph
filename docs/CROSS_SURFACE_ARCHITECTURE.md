# Cross-Surface Attack & Exposure Graph — Design Record & Falsification Audit

> **Status:** Architectural decision & code-verified falsification record against `tool-graph` `v8.0.2` (`7c5d487`).
> **Purpose:** Persist the agreed cross-surface product direction and explicitly document every initial assumption that the live `v8.0.2` codebase disproved before writing implementation code.

---

## 1. Core Architectural Principle (Agreed Direction)

Do **not** build 4 isolated scanners (Secrets, Web/JS, Commercial Mobile, Cloud/Repo/CI) that duplicate parsers and emit disconnected alerts. In real engagements, all four surfaces belong to **one connected exposure graph** linked by three shared pivot entities:

1. **`SecretEntity`** — high-signal credentials/tokens (cloud access keys, API keys, private keys, DB connection URIs, JWT signing secrets) filtered by entropy and placeholder/example rejection, represented by irreversible digests (`sha256_prefix`) for safe correlation.
2. **`EndpointEntity`** — REST/GraphQL/Admin API routes, WebSocket/RPC URLs, internal hosts, and client-side sinks (`postMessage`, DOM XSS, WebView JS bridges, exported Android DeepLinks).
3. **`CloudInfraEntity`** — cloud storage buckets, Firebase/Firestore/RTDB projects, Cognito pools, container registries, K8s/Terraform/CI workflow resources, and Git remotes.

```text
  [Mobile APK/IPA]                 [Web / JS / .js.map]             [Repo / Git History / CI / OCI]
  DEX, resources.arsc,             Webpack/Next.js chunks,          deleted git blobs/commits,
  Flutter libapp.so,               source maps, HTML,               .env, Dockerfile, K8s, TF,
  RN/Hermes, WebView               GraphQL, DOM sinks               OCI layers, .asar
          │                                 │                                    │
          └────────────────┬────────────────┴──────────────────┬─────────────────┘
                           ▼                                   ▼
                [High-Signal Secret Extractor]     [Surface Entity Extractor]
                (entropy + placeholder filter)     (endpoints, cloud refs, sinks)
                           └────────────────┬──────────────────┘
                                            ▼
                     [Cross-Surface Correlator + Z3 Datalog / Merkle Proof]
                     • Correlates shared host/project/credential digests across surfaces
                     • Escalates isolated low/medium findings into proven cross-surface chains
```

---

## 2. Falsification Audit Against Live `v8.0.2` Code (What Was Disproved)

Direct source inspection of `v8.0.2` **disproved 6 assumptions** from the initial high-level pitch. Any future implementation **must** address these concrete constraints rather than assuming `"0 core edits"`.

| # | Initial Claim | Code Reality in `v8.0.2` (Disproof) | Exact Source Evidence |
|---|---|---|---|
| **1** | `"0 lines edited in Core/Router"` covers Git repos & multi-file workspaces | **FALSE.** `classify_artifact()` returns `"workspace"` for directories **before** `_sync_deep_routes()` runs, so no `plugins/packs/` route can intercept directories. `SKIP_DIRS` explicitly excludes `.git`, blinding workspace scans to Git history. `router.detect_domain()` calls `file.open("rb")`, which fails on directories. | `src/toolgraph_sec/routing/universal_artifact_router.py:610-658`, `src/toolgraph_sec/analyzers/workspace_sept_deep_scanner.py:55`, `src/toolgraph_sec/routing/router.py:420` |
| **2** | A single Domain Pack can enrich `.apk`, `.js`, and `.tar` alongside existing scanners | **FALSE.** `classify_artifact()` performs **exclusive single-family dispatch** (`if pack_magic_hit is not None:`). Registering `.apk` or `.js` in `[[deep_routes]]` **hijacks** and disables existing `apk` / `source_code` stacks; not registering them means the pack is never invoked on those files. `v8.0.2` has exclusive domain packs, **not** parallel enrichment hooks. | `src/toolgraph_sec/routing/universal_artifact_router.py:653-658` |
| **3** | Reuse `ioc_extractor_simd` directly for API routes, secrets, and cloud refs | **PARTIALLY FALSE.** `_ANCHOR_SPEC` is specialized for malware C2/persistence (exfil webhooks, `.onion`, `http(s)://`, crypto wallets, Windows registry Run keys, common C2 ports). It has **no** anchors for relative JS API paths, cloud credentials, Firebase/S3 refs, or WebView/DOM sinks. Only the `ahocorasick_rs` + `mmap` pattern can be reused. | `src/toolgraph_sec/analyzers/ioc_extractor_simd.py:29-88` |
| **4** | Reuse `fixpoint_decomposer` to unpack all nested surfaces automatically | **FALSE.** `fixpoint_decomposer` does **not** unpack `.js.map` `sourcesContent`, `.git/objects` packfiles, Flutter `libapp.so`, React Native Hermes bundles, or Android `resources.arsc`. Moreover, `auto_deep_scan()` explicitly **disables** `fixpoint_decomposer` when `route_family` is `"apk"`, `"package"`, `"oci_container"`, `"native_binary"`, `"wasm"`, `"firmware"`, or `"forensic_binary"`. | `src/toolgraph_sec/routing/fixpoint_decomposer.py:61-97`, `src/toolgraph_sec/routing/universal_artifact_router.py:1872-1880` |
| **5** | One `pack.toml` tool on `REG` can correlate Mobile + Web + Repo together | **FALSE.** `plugin_loader._register_tool_spec()` binds every tool node to a **single** input port `ins=(in_ann,)` (`ArtifactPath`). Cross-surface correlation requires a **multi-artifact / campaign input** (a list of target paths or scan reports), matching `campaign_correlator_graph.correlate_campaign_graph(reports)`. | `src/toolgraph_sec/tools/plugin_loader.py:725-735`, `src/toolgraph_sec/fusion/campaign_correlator_graph.py:66-79` |
| **6** | `datalog_poc_reasoner` & `campaign_correlator_graph` already correlate Secrets, API Endpoints, and Cloud Refs | **FALSE.** `campaign_correlator_graph` pivots only on finding `rule`, MITRE `T1xxx` IDs, and `.so` names. `datalog_poc_reasoner` has generic `dataflow_edge(src, dst, kind)` support, but its `extract_relational_facts()` does not yet emit `(artifact -> secret_digest / api_host / cloud_project)` pivot edges. | `src/toolgraph_sec/fusion/campaign_correlator_graph.py:35-80`, `src/toolgraph_sec/fusion/datalog_poc_reasoner.py:5-20` |

---

## 3. Corrected Minimal Architecture (When Implementing)

Because the 6 falsifications above are proven in code, a real Cross-Surface Hunter requires **3 small, surgical Core extensions** plus **1 unified Pack** — not 4 siloed tools:

1. **Non-hijacking Enrichment Hook in `universal_artifact_router.py`:** Add `register_surface_enricher(families, fn)` so a Pack can run **in parallel** on existing families (`apk`, `source_code`, `workspace`, `oci_container`, `package`, `web_url`) without hijacking primary scanners.
2. **Bounded Opt-In Git History Walker (in Pack or `workspace` enricher):** Read historical blobs via `git rev-list` / `git cat-file --batch` with strict size/commit budgets instead of blindly walking `.git/` raw files, without weakening `SKIP_DIRS` safety for unrelated scans.
3. **Pivot-Entity Correlation Layer:** Emit normalized `surface_entities` (`secret_digests`, `api_hosts`, `api_routes`, `cloud_refs`, `sinks`) from every scanned artifact and extend `campaign_correlator_graph` + `datalog_poc_reasoner` `dataflow_edge` ingestion to link identical pivots across Mobile, Web/JS, Repo/Git, and Cloud/IaC into verifiable Merkle/Datalog chains.
