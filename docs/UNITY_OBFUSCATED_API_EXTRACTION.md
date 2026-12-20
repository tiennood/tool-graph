# Unity/Android API extraction — operational lessons

Read this before claiming that `tool-graph` has produced an exhaustive API inventory for a
Unity APK/XAPK, especially when IL2CPP metadata or string constants are obfuscated.

Runtime-gate bypasses, a second backend that is absent from the static config, proxy CA
placement, claim idempotency and endpoint-specific signature checks are covered in the
companion [RUNTIME_GATE_AND_API_EXPLOIT_LESSONS.md](RUNTIME_GATE_AND_API_EXPLOIT_LESSONS.md).

## Core rule

**tool-graph is the first-pass triage, not the API extractor.**

For a protected Unity game, the static pass usually names the engine, the protection layers and
some SDK surfaces. The business API inventory comes from **runtime-decrypted configuration,
memory and traffic**. Zero findings, a capped DEX count or a URL total are not evidence that the
API surface is complete.

## Cases this came from

- Observed package `com.bitcoinminerdig.and` (Bitcoin Miner: Dig BTC 1.0.3), Unity 2022.3.62f3,
  IL2CPP arm64, PairIP license wrapper, Obfuz string/VM obfuscation, HybridCLR.
- `apk-core` on the base APK reported `dex_count=11`, `dex_analyzed=8`, `so_count=0`. The native
  libraries were all in the separate `config.arm64_v8a` split.
- `apk-cert-c2` reported `external_url_count=207`, but the JSON contained only a sample of URLs;
  it also reported no findings. The game endpoints were not in that sample because they lived in
  an encrypted runtime configuration, not as plaintext DEX strings.
- `apk-arm64` on the config split found 19/19 `.so` files and 0 high/medium findings. It confirmed
  the native stack; it did not decrypt IL2CPP metadata or list the business endpoints.
- The useful inventory came from a root Android emulator: memory scan of the live process found
  the decrypted server-config JSON; mitmproxy captured `pre_login_v4`; replay/probing produced
  the request/response envelope. The static config listed 24 endpoints, and a runtime-only
  `pre_login_v4` path was not in that config at all.
- The raw `global-metadata.dat` had a transformed header. `Il2CppDumper` could not read it.
  Do not treat "metadata exists" as "metadata is parseable"; check the magic and header first,
  and record the blocker as a scope limit.

## Playbook

1. **Inventory every artifact before scanning.**
   - XAPK/AAB: base + every split + asset packs. A base-only scan can legitimately have zero
     native libraries. Record DEX names, split names, `lib/<abi>/*.so` and large asset files.
   - Report scope next to totals: `dex_analyzed/dex_count`, `so_count`, split coverage.

2. **Run tool-graph triage, then read the raw fields.**
   - `apk-core` → DEX/native findings. Check `dex_analyzed == dex_count`; if not, the gap matters.
   - `apk-cert-c2` → URL count, certificate and findings. Treat `external_urls_sample` as a sample;
     if you need an inventory, extract URLs yourself or extend the extractor to save all hits.
   - `apk-arm64` on every split that contains `.so`. A clean report is only the absence of matched
     findings, never proof that the binary is clean or endpoint-free.
   - Keep `toolgraph_apk_*.json` as evidence; do not flatten to a single "clean" verdict.

3. **Identify engine and protector before choosing tools.**
   - Unity markers: `libil2cpp.so`, `libunity.so`, `assets/bin/Data`, `global-metadata.dat`,
     `Assembly-CSharp`, `UnityWebRequest`.
   - Obfuscation markers: `Obfuz.EncryptionVM`, `GeneratedEncryptionVirtualMachine.cs`,
     strings split into encrypted constants, unusual exports.
   - Install/licence wrappers: PairIP and similar license activities. If the app requires Play
     licensing, the installer identity can matter; for an owned test copy on an emulator, use
     the expected installer package rather than guessing that the app is broken.
   - Check APK assets for XOR/encoded Unity bundles. For the observed case, bundles were XOR
     0x40; only after decoding did UnityPy show the TextAssets. Do not report the bundle as
     invalid before testing a simple transform.

4. **Run the app in an isolated rooted emulator.**
   - Never execute an untrusted APK on the analysis host. Use a disposable AVD/VM, snapshot it.
   - ARM64-only Unity games may run on an x86_64 AVD only through ARM translation. Expect
     native SDK crashes unrelated to the app's own API logic. For the observed case, patching
     only the installed Firebase messaging teardown/processing functions on the emulator allowed
     startup to continue. Keep that workaround out of the original artifact and document it.
   - Use Frida/`/proc/self/maps` from an x86_64 agent to read translated arm64 mappings. Frida's
     `Process.enumerateModules()` may omit translated arm64 modules even though the memory is
     present. Scan `/proc/self/maps` ranges directly.
   - `global-metadata.dat` may be extracted to a world-readable app path but still remain
     encrypted on disk. A same-hash copy is not a decrypted metadata dump. Look for runtime
     decrypted config/files in memory, not only in the extracted file.

5. **Capture traffic and encrypt/decrypt known envelopes.**
   - Install the proxy CA in the **running app's mount namespace** on modern Android; root's
     namespace or only zygote's namespace may not be visible to the app. Confirm with a real
     success, not "CA file exists".
   - For UnityWebRequest, the captured User-Agent can be `UnityPlayer/... (UnityWebRequest...,
     libcurl/...)`. It may use its own TLS path; if the client rejects the proxy, test whether
     the failure is missing trust in the app namespace before assuming certificate pinning.
   - Find the envelope from a real request: Base64 decode, try AES modes/IVs/padding against
     observed plaintext structure. A static key in a runtime config is common. In the observed
     case POST bodies and responses were Base64(AES-128-ECB-PKCS7(JSON)).
   - GET query handling may be nonstandard: the whole raw query was
     Base64(AES(...form-urlencoded...)), not `?key=value`. Reproduce exact raw-query handling;
     percent-encoding or plain parameters produce different server errors.

6. **Turn memory/config into an endpoint catalogue, then verify.**
   - Search live readable memory for decrypted domains and path strings (`game-backend`,
     `game-pay`, `https://`). Keep the surrounding buffer and the address mapping as evidence.
   - Parse the runtime config table (observed: 75 `server_name/server_val/server_type` entries;
     24 `server_type=1` URLs). Also scan for runtime-only URL overrides; the app called one
     `pre_login_v4` path that was absent from the config.
   - Probe with the captured headers and body first. Reusing the same body and signature across
     endpoints can reveal which routes exist even when the sign formula is unknown. Vary method
     only to distinguish 404 route misses from `Sign is error`; do not perform destructive money
     operations just to fill a schema column.
   - Record validation messages. Go struct field names in a validator error are not necessarily
     the JSON tag names; label them as field hints, not confirmed wire fields.

7. **Separate game APIs from SDK telemetry by path, not by host.**
   - In the observed case the same host served both game backend endpoints and ThinkingData
     `/sync`, `/config` and remote-config paths. A domain-only inventory would conflate them.
   - Static URL lists are dominated by ad, attribution, IAP and schema/doc URLs. Produce both:
     all static URLs (with host) and a verified business endpoint table. Do not turn 256 hosts
     into 256 "APIs".

8. **Label evidence honestly.**
   - Use states such as `confirmed response`, `route exists, schema unknown`, `not exercised`.
   - Unknowns belong in the deliverable: unparsed metadata, un-recovered sign canonicalisation,
     and untested payment/write endpoints are limitations, not fields to invent.
   - Keep raw evidence and a human-readable document plus a machine-readable inventory/OpenAPI
     subset. Store tokens only redacted; never copy live app secrets into this repo.

## What "complete" means here

A complete API dossier for this class of app has:

- artifact/split coverage and hashes;
- tool-graph output paths and scope counters;
- engine/protector/metadata parsing status;
- runtime environment and any emulator-only workarounds;
- recovered host/config model (with secrets redacted from repo docs);
- transport, headers, encryption, auth/token model and sign constraints actually observed;
- endpoint table with method, path, status and evidence label;
- sample requests/responses for confirmed endpoints;
- explicit unknowns and non-tested destructive/payment routes.

## Suggested tool-graph improvements (backlog, not yet implemented)

- Split-aware Android/Unity inventory mode: base + config splits + asset packs, report DEX/lib
  coverage and engine markers in one pass.
- `apk-cert-c2`: option to persist all unique URLs with source file, not only count/sample.
- Output coverage fields in `verdict`: scanned vs declared DEX/splits/libraries so a scope gap
  cannot look like a clean result.
- Obfuz/Unity metadata probe: detect magic transformation/header mismatch and state
  `metadata_parseable=false` instead of implying endpoint absence.
- A dynamic companion recipe or bridge to the existing Frida/ADB support that captures
  in-memory decrypted config and tests Android 14+ CA namespace placement.
