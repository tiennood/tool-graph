# Delta 2.750.2046 — End-to-end run (Frida 16.7.19 -> plaintext -> glue -> live Roblox API)

## A. Runtime .data dump (Delta engine, disguised as libzstd-jni-1.5.7-6.so)
- Live process: `com.roblox.client` PID `53490` on VMOS ARM64 (Android 13), module base `0x725de70000`, size `19193856`.
- `/proc` mappings for module: `r--` 6 ranges / 19,132,416 B; `r-x` 2 ranges / 11,943,936 B; `rw-` 1 / 237,568 B; `rwx` 0.
- **Dumped via Frida `enumerateRanges` + `readByteArray`:**
  - `rx_0.bin` @ module+`0x614000`, 11,771,904 B, sha256 `5f0aa8d9cb8c2818e8e625d0d81e2b307ce21d2394d4f51349e2a7d9d9a41752` — on-disk `.data` had entropy **8.000** (packed/encrypted), runtime dump entropy **6.975**, head `5f2403d5 205b0090 00000091 …` = valid ARM64 PAC code (capstone: `bti c; adrp x0,#0x1178000; add x0,x0,#0; b #0x1175ec0; bti c; ret; …`). **Unpacked at runtime.**
  - `rx_1.bin` @ module+`0x114e000`, 172,032 B, sha256 `0423494ff008eb522e928ceca8f23d1fce73b01309eb06019af1707b422f6f9d` (custom `.adi` AX section).
  - `rw_0.bin` @ module+`0x1178000`, 237,568 B, sha256 `503edc0865ee9a87569e9f69f6288f388424510e77c9e2b2f6e17d87d0e2398d` (runtime rw; starts with relocated pointers `a05e1701…`).
  - `ro_0.bin`..`ro_5.bin` read-only regions dumped (ro_1 6,352,896 B sha256 `0bd80d99d646c3f49e3895f1ce2067916a4054a34f98e89f70e5169e33782924`). Strings present: `luau-lifter/...` 7, `DobbyHook` 1, `Dear ImGui` 8, `evaluateExpression` 1, `key-check` 4, `KEY_UPDATE_ERROR`.
- **Result**: runtime code in `rx_0.bin` is unpacked ARM64 (not on-disk high-entropy blob). No plaintext private keys/license endpoint strings found in dump; strings are OpenSSL/BoringSSL labels + Delta Rust/ImGui/Luau paths. `key-check`/`KEY_UPDATE_ERROR` are TLS 1.3 key-update strings from bundled OpenSSL, not a license gate.

## B. Plaintext HTTPS capture from Delta (Frida 16.7.19)
- Frida 16.7.19 Python venv at `tools/frida16/venv` + `frida-server-16.7.19-android-arm64` on phone (port 27043). Frida 17.31 Java bridge hung on this app; Frida 16.7.19 works.
- Hooked exported `libssl.so` `SSL_write`/`SSL_read` (Roblox app uses platform HttpsURLConnection -> Conscrypt -> system BoringSSL via `libssl.so`). 29 plaintext blocks captured in `frida-https-plaintext-raw.json` (16 earlier + 29 latest run).
- Parsed canonical capture in `delta-capture.json` (12 transactions = 6 requêtes / 6 réponses):
  - HTTP/1.1: `GET otpi0g.cdn-settings.appsflyersdk.com/android/v2/…/settings` -> 200 `{"features":{},"ver":"default.v1.1637149529"}`
  - HTTP/1.1: `POST otpi0g.launches.appsflyersdk.com/api/v7.0/androidevent?app_id=com.roblox.client&buildnumber=7.0.1` -> 200 (encrypted event body 2024 B)
  - HTTP/2: `POST ephemeralcounters.api.roblox.com/v1.1/Counters/Increment/?apiKey=76E5A40C-3AE1-4028-9F10-7C62520BD94F&counterName=Android-ROBLOXPlayer-Session-Inferred-Success&amount=1` -> 200
  - HTTP/2: `GET locale.roblox.com/v1/locales/user-localization-locus-supported-locales` -> 200 gzip JSON (locale list, 876 B decompressed, `signupAndLogin` etc.)
  - HTTP/2: `GET clientsettingscdn.roblox.com/v1/mobile-client-version?appVersion=AppAndroidV2.750.2046` -> 200 gzip JSON
  - HTTP/2: `POST locale.roblox.com/v1.1/Counters/Increment/?apiKey=…&counterName=Android-AppLogin-BrowserTracker-Success&amount=1` -> 200
- H2 decoded via Python `hpack`/`hyperframe` (`parse_h2.py`, `h2_tx.py`): dynamic table per direction, HEADERS+DATA per stream; gzip bodies decompressed. Headers redacted: cookie/authorization/set-cookie removed from canonical capture. Delta request UA: `Mozilla/5.0 (5459MB; 720x1280; 320x320; 320x568; POCO 2201117PG; 13) AppleWebKit/537.36 … ROBLOX Android App 2.750.2046`.

## C. End-to-end glue runs
- `glue fuzz --capture delta-capture.json --base-url http://127.0.0.1:18090 --account alice=Bearer alice-token --account bob=Bearer bob-token --ids 1,2` -> 8 observations, 0 verdicts (paths are AppsFlyer/Roblox, local demo-target returns 404) — proves capture->fuzz->HTTP engine path executes with real Delta captures; BIOLA requires matching target endpoints.
- **Real Roblox live via glue**: `glue diff` config `~/.vmoscloud/roblox/glue-real-config.json` (outside repo, cookie injected from saved normalized session) request `GET https://users.roblox.com/v1/users/authenticated` -> **HTTP 200** body `{"id":12244916561,"name":"SwiftSolar9g5y","displayName":"SwiftSolar9g5y"}` (`glue-real-roblox-report.json`).
- **Captured path replay to real Roblox**: `glue diff` config `glue-captured-path-config.json` request `GET https://clientsettingscdn.roblox.com/v1/mobile-client-version?appVersion=AppAndroidV2.750.2046` with UA `ROBLOX Android App 2.750.2046` -> **HTTP 200** (gzip JSON, same endpoint captured from Delta; `glue-captured-path-report.json`).

## D. What is proven / what is next
- Proven: Delta 2.750 engine unpacks its 11.7 MB executable blob at runtime (Frida dump + capstone valid ARM64); plaintext HTTPS capture of real Delta requests works with Frida 16.7.19; H2 HPACK+gzip decode works; canonical capture converted; glue runs against real Roblox endpoints (200 OK).
- Not yet: full Roblox authenticated login/signup flow capture (needs account credentials in UI or hooking request signer), unpacking/decrypting `.data` payload statically (runtime dump gives code, not the algorithm), or direct BOLA/IDOR across two Roblox accounts (only one session available).