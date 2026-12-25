# Delta 2.750.2046 — high-value .so deep dive

## 1. `libzstd-jni-1.5.7-6.so` — disguised Delta engine (Rust)

- SHA-256 `cfb099726fe2aa72a25671af78e5b5159251d7b294e5c6818098463f69855550` · 19,128,424 bytes · exports: 148 zstd-jni `Java_com_github_luben_zstd_*` + `JNI_OnLoad` only.
- Decoy layer: real zstd JNI symbols and zstd strings (155), so it looks like a compression library in symbol scans.
- Engine layer (hidden inside):
  - **Luau bytecode lifter**: `luau-lifter/src/deserializer/{bytecode,constant,function,chunk}.rs`, `luau-lifter/src/lifter.rs`, `luau-lifter/src/instruction.rs`, `luau-lifter/src/lib.rs`; AST/CFG strings `ast/src/for.rs`, `cfg/src/ssa/upvalues.rs`, `ast/src/name_locals.rs`, `restructure/src/conditional.rs`, `restructure/src/loop.rs`.
  - **Dear ImGui 1.92.9** (`imgui_impl_android`, `imgui_impl_opengl3`, `imgui_impl_vulkan`, `imgui.ini`, `imgui_log.txt`) — menu overlay.
  - **DobbyHook** inline-hooking framework (strings `DobbyHook`, `[!] function %p already been hooked.`) — hooking runtime calls.
  - Rust build paths: `/Users/user/.rustup/toolchains/nightly-aarch64-apple-darwin/...`, `/Users/user/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/...`; `rustc`/`cargo` markers 47/13; crate sample `gloop-deps-build`, `indexmap-1.9.3`, `array_tool-1.0.3`, `parking_lot_core-0.9.12`, `miniz_oxide-0.8.9`.
  - `evaluateExpression`, `invalid string`, `loop unroll failed` strings (Luau interpreter/lifter leftovers).
  - Bundles OpenSSL/curl (`libcurl`/`OpenSSL` strings 1967 etc.) for HTTPS/WebSocket inside engine.
- ELF section anomalies (packed/protected):
  - `.rodata` 0xd0000 size 4,216,332 entropy 7.507; `.data` @0x614000 size 11,771,440 entropy **8.000** and mapped **R E** (executable data); custom `.adi` section size 145,744 (AX, ARM64 code, custom anti-debug/self-check); `.text` only 18,200 bytes but `JNI_OnLoad` at 0x11759fc 248 bytes.
  - `.data` at 0x614000 starts `9f2f158a acee4631 89f07695 7f0ea269…` — high-entropy encrypted/packed payload/runtime code; no UPX header; 3 UPX string hits are in libcurl/backtrace area, not a UPX stub.
  - custom `.adi` contains `mov w9, #0xbeef; movk w9, #0xdead` magics + `dladdr` anti-analysis pattern.
- No embedded private keys/webhooks/cloud tokens found in this .so (no Discord webhook, no AIza, no AKIA, no ghp_, no firebase). `PRIVATE KEY` strings are OpenSSL PEM labels only.

## 2. `libroblox.so` — Roblox native engine (highest-value Roblox logic)

- SHA-256 `5249f241dcc63dc2ea573355ec3a1526a694a84206d2ab2a39ef489d5e44bf28` · 111,912,920 bytes · 597 JNI exports, `JNI_OnLoad`, `CrashpadHandlerMain`.
- **3 embedded RSA-2048 public keys** extracted to `extracted/libroblox-rsa-pubkey-{1,2,3}.pem`:
  - key1 @ file offset `0x25f277` sha256 `96d2f98630d99cef6ba44ea9942777a7343b140e2b21f474f93fbbd3fc80b56b` (SPKI 294 DER, RSA-2048)
  - key2 @ file offset `0x42368c` sha256 `3e975cf29b043adea5c9db188912f8dd637615714faa669aa581bd925869046d` (SPKI 294 DER, RSA-2048)
  - key3 @ file offset `0x5adc43` sha256 `5809bf945761d52d4dcfc11eb6c0dcfc7603cea898417f22e2d45cac36deef2d` (SPKI 294 DER, RSA-2048)
- Public key usage context: near `Error invalid public key index, %d`, `SignatureGuard`, `metadataSignature`, `PreloadedCacheVerifier Signature verification error`, `DataModelPatchConfigurer Signature verification failed`, `FlagCache Signature validated` — used for signed config/cache/asset verification.
- Integrity / anti-tamper / attestation strings: `IntegrityCheckedProcessor`, `Integrity Mode:`, `JoinTicketV2_SignatureInvalid`, `StreamingEnabledIntegrityMode`, `RequestCaptureAndMetadataSignature`, `PlayerIntegrityVersion`, `ReportUntrustedIntegrityOnly`, `EnableAsyncDeviceIntegrityTokenRetreival`, `getDeviceAttestationToken`, `deviceIntegrityAvailable`, `SignatureGuard`.
- 12 `PRIVATE KEY` string hits are only OpenSSL PEM labels (`ENCRYPTED PRIVATE KEY`, `RSA PRIVATE KEY` …) — **no private key material embedded**.
- 151 PEM CERTIFICATE blocks are OpenSSL built-in CA bundle (libroblox static OpenSSL/BoringSSL), not app secrets.
- URL surface: **2,272 https URLs**, 37 hosts. Roblox hosts: `apis.roblox.com`, `apis.rbxcdn.com`, `assetdelivery.roblox.com`, `assetgame.roblox.com`, `client-telemetry.roblox.com`, `ecsv2.roblox.com`, `tracing.roblox.com`, `sentry-relay.rbxinfra.com`, `uploads.backtrace.rbx.com`, `apis.simulprod.com`, `test.public.ecs.roblox.com`, `github.rbx.com`, `www.roblox.com`, `create.roblox.com`, etc. Asset URLs dominate (`assetdelivery.roblox.com/v1/asset/?id=...`). Debug/local URLs: `http://127.0.0.1:8001/submit_image_snapshot`, `http://127.0.0.1:8080/validate`, `http://localhost:33001/filterandtranslate`, `http://localhost:8360`.
- High-value JNI: `JNIAccountProtocol_getAuthenticationDigitsKey`, `getIntegrityTokenMethodName`, `getDeviceIntegrityAvailableMethodName`, `getEndpointNameKey`, `JNILinkingProtocol_getUIDKey`, `NativeMetaInterface_getDeviceAttestationToken`, `MessageBus_makeRequest*`, `JNICallProtocol_*`, `LocalStorageManager_*`, `NativeSettingsInterface_nativeConfigureDevRpc`, `NativeGLInterface_initMaquettesSDK`.

## 3. `libbacktrace-native.so` — crashpad + static BoringSSL

- 10,994 defined dynsyms: C++ 5,341 · OpenSSL/BoringSSL 2,777 · other 2,866 · JNI 10. Not stripped (exported SSL functions).
- SSL exports (vaddr): `SSL_CTX_new 0x29ffac`, `SSL_do_handshake 0x29e5e4`, `SSL_new 0x29c5c8`, `SSL_read 0x29e9c0`, `SSL_read_ex 0x29ea18`, `SSL_write 0x29ee1c`, `SSL_write_ex 0x29ee74`. Useful hook surface via export / base+offset.
- Crashpad strings 2,709; ptrace 11; URLs: crashpad.chromium.org, android.googlesource.com/toolchain/llvm-project, hg.mozilla.org (certdata.txt). No app secrets.

## 4. `libtrampoline.so`

- 5,104 bytes · 0 defined dynsyms · imports `dlopen`, `dlsym`, `dlerror`, `__android_log_print`, `__libc_init`, `__cxa_atexit`, `__stack_chk_fail`. Strings `crashpad_trampoline`, `CrashpadHandlerMain`, `dlopen: %s`, `dlsym: %s`, `usage: %s <path>`. It is a crashpad trampoline launcher; not a hook engine. (tool-graph flags it only by name token heuristic.)

## 5. Low-value/system libs

- `librenderscript-toolkit.so` Google RenderScript Toolkit (730 exports, 4 JNI)
- `libsurface_util_jni.so` AndroidX Camera SurfaceUtil (1 JNI)
- `libimage_processing_util_jni.so` AndroidX Camera ImageProcessingUtil (8 JNI)
- `libdatastore_shared_counter.so` AndroidX DataStore (9 exports)
