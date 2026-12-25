# Delta engine STANDALONE INIT SUCCESS via original packed library in own Android app (VMOS ARM64, com.glue.deltaloader v10)

## What changed the picture
- Earlier approach (inert2 + restored rw snapshot + manual init_array replay) was a detour: the original on-disk `libzstd-jni-1.5.7-6.so` (packed .data, high entropy 8.0) **unpacks itself in its own constructors**, needs no Roblox process, no rw snapshot, no pointer rebasing.
- In our minimal app `com.glue.deltaloader` (real ART JNIEnv), bundle original packed engine as `libzstd-orig.so` in APK native libs and simply `dlopen(RTLD_NOW|RTLD_LOCAL)`.

## Verified (run log `deltaloader-v10-orig-run.log`)
- `dlopen OK base=0x7266fb2000`
- `.init_array` after dlopen: **750 / 750 entries non-zero and inside unpacked rx range [base+0x614000, base+0x1178000)**.
- Runtime code words: `base+0x614000 = 0xd503245f` (`bti c`), `base+0xed9dd4 = 0xd0001b88` (`adrp x8,#0x124b000` intact), i.e. engine unpacked in place by its own ctor.
- Runtime bss `base+0x1248f00 = "DebugLuauTimeTracing"` present -> data/bss initialized.
- `dlsym(h,"JNI_OnLoad")` = non-null; `dlsym(h,"Java_com_github_luben_zstd_Zstd_isError")` = non-null (unlike inert2).
- Real JNI call: `Zstd_isError(env, cls, 1)` returns `0` — zstd JNI dispatch works through the real exported symbol/PLT into backend. Process pid 34344 alive after call.
- Seed at bss 0x1249618 = `0x3788d4f3a596fb7e` (fresh per-process, confirms replay snapshot seed was not meant to be reused).

## Consequence for "executor riêng"
- Standalone rehost path is proven: arbitrary Android app can load Delta engine and get fully initialized backend with real heap, all 750 ctors, working JNI exports. No Roblox app or Delta UI required for engine init.
- Remaining: expose backend luau-lifter/executor entry (e.g. via JNI/Zstd wrapper stubs or offset-based native calls) and call it with bytecode/script from the app.

## Files
- App source: `android-harness/app/src/main/jniLibs/deltaloader_orig.c` (v10), `MainActivity.java` loads `libzstd-orig.so`.
- Harness libs: `android-harness/app/src/main/jniLibs/arm64-v8a/libzstd-orig.so` (copy of `so/libzstd-jni-1.5.7-6.so`), `libdeltaloader.so`.
- Saved logs: `init-progress/deltaloader-v10-orig-run.log`, `init-progress/deltaloader-v9-orig-run.log`.


## Clean memory dump from own app (fresh heap, no Roblox)
- Frida attached to DeltaLoader pid 34344 (`libzstd-orig.so` base `0x7266fb2000`): single rw- range `0x72681b7000` size 299008 -> `so/harness-clean-dump/rw_0x72681b7000_0.bin`.
- seed `0x3788d4f3a596fb7e`, `DebugLuauTimeTracing` at bss, 1139 pointers into module. Differs from Roblox-process rw dump in 20,657 bytes of 299,008 (fresh addresses/heap).
