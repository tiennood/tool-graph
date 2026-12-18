# `tool-graph` v7.0.0 — The 5-Primitive Universal Decomposition Engine

> Historical v7.0.0 snapshot: no fixed tool count here. Use the live registry and ledger for current pricing; Gate #8 covers acyclic imports and verify accounting, while the [current baseline](V8_BASELINE.md) records the actual proof/gate results. **72/72** proved kill-chain rules in this v7 snapshot.

---

## 1. Why 5 Universal Primitives?

Instead of adding a bespoke one-off Python analyzer for every new archive, markup, log, or registry format, `tool-graph` v7.0.0 decomposes **any** future artifact through **5 orthogonal, composable primitives** wired directly into `universal_artifact_router.py` (`auto-deep`) and formally proved in `convergent_apk_fusion.py`:

```mermaid
flowchart TD
    IN["Any Target: Local File | Directory | URL | Domain | IP | Live Ref"] --> P3{"Primitive 3: Live Reference?\n(git+https / docker:// / oci:// / pkg:purl)"}
    P3 -->|Yes & not local file| R3["primitive_live_resolver.py\n(route_family = live_ref, offline-safe)"]
    P3 -->|No| NET{"URL / Domain / IP / Dir / Specialized?"}
    NET -->|Specialized v6 Stack| V6["PE/ELF/Mach-O | APK | OCI/Pkg | Doc/WASM/FW | IaC | ML | EVM | Email | Web/Net"]
    NET -->|Container Magic / Ext| P1["Primitive 1: Recursive Container Unpacker\nprimitive_recursive_unpacker.py\n(.asar, .ipa, .deb, .iso, .zip, .tar, .tgz)"]
    NET -->|Forensic Magic| P4["Primitive 4: Forensic Binary Parser\nprimitive_forensic_binary.py\n(SQLite3, Windows regf, MDMP Minidump)"]
    NET -->|Text / Markup / Log| P2["Primitive 2: Declarative TOML Text Engine\nprimitive_declarative_text.py + rules/declarative_formats.toml\n(.svg, .har, .pem/.key/.jwt/.kubeconfig, CloudTrail, Sysmon, Zeek, SBOM)"]
    NET -->|Any Unknown Blob| P5["Primitive 5: Universal Unknown-Blob Fallback\n(Magic/Magika + Shannon Entropy + YARA-X + SIMD IOCs + Carver)"]

    V6 --> FUSE["72/72 Z3-Proved Convergent Kill-Chain Fusion (Boolean Set Algebra)"]
    R3 --> FUSE
    P1 --> FUSE
    P4 --> FUSE
    P2 --> FUSE
    P5 --> FUSE

    FUSE --> VER["Verdict Engine + Proof-Carrying Verdict (Z3 + Ed25519) + 6-Standard Exchange"]
```

---

## 2. Primitive Reference

| # | Primitive | Module & Schema | `route_family` | CLI Subcommand | Scope & Safety Caps |
|---|---|---|---|---|---|
| **1** | **Recursive Container Unpacker** | `primitive_recursive_unpacker.py` (`rewb.primitive_unpacker.v1`) | `recursive_container` | `unpack-deep` | Pure-stdlib `.asar` (Chromium Pickle header + JSON table), `.ipa` (`Info.plist`/entitlements/Mach-O), `.deb` (`ar` + `control.tar.*`/`data.tar.*`), `.iso` (ISO 9660), `.zip`/`.tar`/`.tgz`. ZipSlip/TarSlip-safe, `max_depth=3`, `max_members=64`, `max_total_bytes=32 MiB`. |
| **2** | **Declarative Text / Markup / Log Engine** | `primitive_declarative_text.py` + `rules/declarative_formats.toml` (`rewb.primitive_declarative.v1`) | `declarative_text` | `decl-scan` | Pure-stdlib `tomllib` + `re`. Covers `.svg`, `.har`, `.pem`/`.key`/`.jwt`/`.kubeconfig`, `CloudTrail`, `Sysmon`, `Zeek`, and SBOM logs. Future text/markup/log formats plug in via TOML only — zero Python code required. |
| **3** | **Live Reference Resolver** | `primitive_live_resolver.py` (`rewb.primitive_live_ref.v1`) | `live_ref` | `resolve-ref` | Pure-stdlib classifier & offline-safe resolver (`live_network=False` default, zero network I/O unless opted in) for `git+https://...`, `github.com/owner/repo`, `docker://...`, `oci://...`, `pkg:pypi/...`, `pkg:npm/...`. Never hijacks existing local files. |
| **4** | **Forensic Binary Parser** | `primitive_forensic_binary.py` (`rewb.primitive_forensic.v1`) | `forensic_binary` | `forensic-scan` | Pure-stdlib `sqlite3` (read-only) + `struct`. Magic-byte classification for SQLite (`SQLite format 3\x00`), Windows Registry hives (`regf`), and Minidumps (`MDMP`). |
| **5** | **Universal Unknown-Blob Fallback** | `universal_artifact_router.py` | `unknown_blob` / fallback | `auto-deep` | Guarantees zero silent drops: any unrecognized file runs magic/Magika classification + Shannon entropy + YARA-X + SIMD IOC & embedded-payload carving. |

---

## 3. Deterministic Findings & 72/72 Z3 Kill-Chain Fusion

Every predicate emitted by Primitives 1–4 is statically verified by `benchmark_gate.py` Gate #6 (`fusion_parity`, `0` phantom predicates) and formally proved in Z3 4.13.0 (`convergence_formal_verifier.py`: Soundness `UNSAT`, Monotonicity `UNSAT`, Non-Vacuity `SAT`, Authority Isolation `0` counterexamples):

| Primitive | Deterministic Rule IDs | Z3-Proved Kill-Chain Rule |
|---|---|---|
| **Primitive 1** | `container.asar.hidden_preload_or_exec`, `container.ipa.dangerous_entitlement_or_ats_bypass`, `container.deb.maintainer_script_exec`, `container.iso.executable_lure_dropper` | `killchain.container.trojanized_app_bundle` |
| **Primitive 2** | `markup.svg.script_or_event_xss`, `log.har.credential_or_bearer_leak`, `crypto.key.private_key_material`, `crypto.jwt.alg_none_or_weak_secret`, `log.cloudtrail.root_or_iam_escalation`, `log.sysmon.encoded_powershell_or_lsass` | `killchain.markup.svg_or_har_credential_theft` |
| **Primitive 3** | `ref.purl.typosquat_or_malicious_pattern`, `ref.git.untrusted_hook_or_repo_ref`, `ref.oci.unpinned_latest_or_untrusted_registry` | `killchain.ref.supply_chain_typosquat_install` |
| **Primitive 4** | `forensic.sqlite.credential_or_c2_table`, `forensic.reg.run_key_or_ifeo_persistence`, `forensic.dmp.lsass_or_credential_dump` | `killchain.forensic.persistence_and_credential_dump` |

---

## 4. Extending Future Formats Without Code Bloat

1. **New text, markup, config, or security log format**: Append a format entry and regex rule block to `rules/declarative_formats.toml` — `primitive_declarative_text.py` picks it up automatically with zero Python edits.
2. **New nested container format**: Add a bounded extractor inside `primitive_recursive_unpacker.py` inheriting the shared ZipSlip/TarSlip, depth (`3`), member (`64`), and byte (`32 MiB`) safety guards.
3. **New remote package/repo/image reference scheme**: Register the URI/PURL pattern in `primitive_live_resolver.py` (offline-safe by default).
4. **New structured binary forensic format**: Register its magic bytes and `struct` parser in `primitive_forensic_binary.py`.
5. **Verification**: Run `python benchmark_gate.py` (`6/6` gates including `fusion_parity`) and `python run_suite.py --workers 8` (**94/94 PASS**, `57` CI checks in `ci_runner.py`).

---

## 5. Quick CLI Reference

```bash
# Auto-route any artifact, container, forensic binary, declarative log/markup, live ref, or unknown blob
python entrypoint.py auto-deep ./any_artifact_or_ref --budget-s 15

# Direct primitive entrypoints
python entrypoint.py unpack-deep   ./app.asar
python entrypoint.py decl-scan     ./capture.har
python entrypoint.py resolve-ref   pkg:pypi/reqeusts@2.31.0
python entrypoint.py forensic-scan ./NTUSER.DAT

# Offline self-checks & formal proofs
python entrypoint.py verify-formal
python entrypoint.py bench-gate
python run_suite.py --workers 8
python ci_runner.py
```
