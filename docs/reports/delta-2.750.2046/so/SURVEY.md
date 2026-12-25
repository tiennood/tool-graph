# Delta 2.750.2046 — all 8 native libraries survey

Source APK: `Delta-2.750.2046-03.apk` — com.roblox.client 2.750.2046 (versionCode 25104), only `arm64-v8a` ABI. All 8 `.so` extracted and analyzed (ELF64 AArch64, machine=183).

| .so | Bytes | Exports | Imports | Export categories | What it is / notes |
|---|---:|---:|---:|---|---|
| `libbacktrace-native.so` | 5339704 | 10994 | 315 | {'other': 2866, 'OpenSSL/BoringSSL': 2777, 'JNI': 10, 'C++': 5341} | Backtrace/crashpad + statically linked BoringSSL/OpenSSL (2777 crypto exports incl SSL_read/write/SSL_CTX_new); 10,994 defined dynsyms (not stripped); 10 JNI |
| `libdatastore_shared_counter.so` | 7112 | 9 | 10 | {'JNI': 4, 'C++': 5} | AndroidX DataStore shared counter JNI: 9 exports |
| `libimage_processing_util_jni.so` | 32544 | 8 | 18 | {'JNI': 8} | AndroidX Camera ImageProcessingUtil JNI: 8 exports |
| `librenderscript-toolkit.so` | 394112 | 730 | 89 | {'JNI': 4, 'C++': 716, 'other': 10} | Google RenderScript Toolkit JNI: 730 exports (4 JNI) |
| `libroblox.so` | 111912920 | 619 | 585 | {'other': 22, 'JNI': 597} | Main Roblox native engine: 597 JNI exports (account/auth/messagebus/call protocol), crashpad, ImGui, zstd, embedded OpenSSL strings, 40 URLs |
| `libsurface_util_jni.so` | 4896 | 1 | 9 | {'JNI': 1} | AndroidX Camera SurfaceUtil JNI: 1 export |
| `libtrampoline.so` | 5104 | 0 | 7 | {} | 5KB crashpad trampoline loader: imports dlopen/dlsym/dlerror; strings crashpad_trampoline/CrashpadHandlerMain; 0 defined dynsyms, no JNI_OnLoad |
| `libzstd-jni-1.5.7-6.so` | 19128424 | 149 | 341 | {'other': 1, 'JNI': 148} | Disguised Delta engine: keeps zstd JNI symbols (148) but contains Rust (rustc/cargo paths), luau-lifter deserializer/lifter, Dear ImGui 1.92.9, DobbyHook, evaluateExpression |

## libroblox.so
- 619 defined dynamic symbols: **597 JNI exports** (`Java_com_roblox_*`), `JNI_OnLoad`, `CrashpadHandlerMain`, `Java_com_google_androidgamesdk_GameActivity_initializeNativeCode`.
- Auth/protocol JNI exports observed: `JNIAccountProtocol_getAuthenticationDigitsKey`, `getIntegrityTokenMethodName`, `getEndpointNameKey`, `NativeMetaInterface_getDeviceAttestationToken`, `JNILinkingProtocol_getUIDKey`, `MessageBus_makeRequest*`, `JNICallProtocol_*`.
- Markers: crashpad 337, OpenSSL strings 92, curl 29, nghttp2 14, ptrace 10, ImGui 1, zstd 9.
- URLs: http://127.0.0.1:8001, http://127.0.0.1:8001/submit_image_snapshot, http://127.0.0.1:8080/validate, http://assetdelivery.roblox.com/v1/asset/?id=, http://assetdelivery.roblox.qq.com/v1/asset/?id=, http://assetdelivery.s.robloxdev.cn/v1/asset/?id=, http://assetgame.roblox.com/asset/?id=, http://assetgame.roblox.qq.com/asset/?id=, http://assetgame.s.robloxdev.cn/asset/?id=, http://bit.ly/1eMQ42U, http://catalog., http://crl.comodo.net/AAACertificateServices.crl0, http://crl.comodoca.com/AAACertificateServices.crl06, http://crl.comodoca.com/COMODOCertificationAuthority.crl0, http://localhost:33001/filterandtranslate, http://localhost:8360, http://test.public.ecs.roblox.com/, http://tools.medialab.sciences-po.fr/iwanthue/index.php, http://www.google.com/generate_204, http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01

## libzstd-jni-1.5.7-6.so (disguised Delta engine)
- Size 19,128,424; SHA-256 `cfb099726fe2aa72a25671af78e5b5159251d7b294e5c6818098463f69855550`; 149 defined exports (148 `Java_com_github_luben_zstd_*` + `JNI_OnLoad`).
- Rust artifacts: `rustc` ×47, `cargo` paths; `luau-lifter/src/deserializer/{bytecode,constant,function,chunk}.rs`, `luau-lifter/src/lifter.rs`, `src/instruction.rs`; `Dear ImGui 1.92.9`, `imgui_impl_android`, `imgui_impl_opengl3`, `DobbyHook`, `evaluateExpression`.
- Strings: `DobbyHook`, `[!] function %p already been hooked.`; also zstd symbols (disguise).

## libbacktrace-native.so
- 10,994 defined dynsyms: C++ 5341, OpenSSL/BoringSSL 2777, other 2866, JNI 10.
- BoringSSL SSL exports (file vaddr): `SSL_CTX_new 0x29ffac`, `SSL_do_handshake 0x29e5e4`, `SSL_new 0x29c5c8`, `SSL_read 0x29e9c0`, `SSL_read_ex 0x29ea18`, `SSL_write 0x29ee1c`, `SSL_write_ex 0x29ee74`.
- Crashpad strings 2709, ptrace 11; URLs: https://android.googlesource.com/toolchain/llvm-project, https://crashpad.chromium.org/, https://crashpad.chromium.org/bug/new, https://hg.mozilla.org/releases/mozilla-release/raw-file/default/security/nss/lib/ckfw/builtins/certdata.txt

## libtrampoline.so
- 5,104 bytes; 0 defined dynsyms; imports `dlopen`, `dlsym`, `dlerror`, `__android_log_print`, `__libc_init`, `__cxa_atexit`, `__stack_chk_fail`.
- Strings: `crashpad_trampoline`, `CrashpadHandlerMain`, `dlopen: %s`, `dlsym: %s`, `usage: %s <path>`; no `JNI_OnLoad`. It is a tiny crashpad trampoline loader; tool-graph flags name token "trampoline" + dlopen/dlsym.

## Other system/AAR libs
- `librenderscript-toolkit.so` 394,112 B — Google RenderScript Toolkit (730 exports, 4 JNI).
- `libsurface_util_jni.so` 4,896 B — AndroidX Camera SurfaceUtil (1 JNI).
- `libimage_processing_util_jni.so` 32,544 B — AndroidX Camera ImageProcessingUtil (8 JNI).
- `libdatastore_shared_counter.so` 7,112 B — AndroidX DataStore NativeSharedCounter (9 exports).

## Artifacts in this directory
- `manifest.json` size+SHA-256 for each extracted `.so`; raw `.so` files here (workspace only).
- `analysis/<name>.so.json` — per-lib exports/imports categories, JNI list sample, URLs sample, markers.
- Scripts: `extract_all.py`, `elf_info.py`, `nm_all.py`, `analyze_all.py`. Do not commit binaries/secret artifacts.