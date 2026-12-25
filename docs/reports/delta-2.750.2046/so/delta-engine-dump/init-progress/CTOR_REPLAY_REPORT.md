# Delta engine standalone init — ctor replay results (2026-12-24, VMOS ARM64 Android 13, app com.glue.deltaloader)

## Discovery: init_array constructors use a runtime seed in .bss
- ctor0 @0x114e058 reads module bss at 0x1249618 (`adrp x26,#0x1249000; ldr x10,[x26,#0x618]`) as opaque-predicate seed. The earlier rw dump `engine-rw-0x1205000-237KB.bin` stopped at 0x123f000 and did NOT include 0x1249618 (bss). Zero seed -> ctor0 takes wrong branch -> reaches 0x116ae74 `blr x8` (a decoder) then `bl 0xed9dd4` (cache maintenance on bad range) -> the "re-corrupt code" SIGILL.
- Re-dumped live Delta (`libzstd-jni-1.5.7-6.so`, Roblox PID 28153, base 0x7260f8c000) via Frida 16.7.19 `Process.enumerateRanges({protection:'rw-'})` of the module: single range `0x7262191000` size 299008 (`0x49000`, module offset 0x1205000..0x124e000) — includes bss tail. Saved `engine-rw-full-with-bss-0x1205000.bin`.
- Its overlap with the old snapshot differs in 12664 bytes; new tail 0x3a000..0x49000 has 12857 non-zero bytes. `[0x1249618] = 0x70f4b625de8179d1` (non-zero seed). Strings/F-flags live in bss (e.g. "DebugLuauTimeTracing", "LuauPromoteProto", "LuauCostModel" near 0x1248e00-0x1248f60).

## Replay in inert2-loaded ELF inside the Android app (real ART)
Harness `android-harness` `deltaloader.c` v7:
1. `dlopen(nativeLibraryDir/libzstd-inert2.so, RTLD_NOW|RTLD_LOCAL)` -> base, e.g. `0x725fd35000`. Code at base+0xed9dd4 intact `0xd0001b88`.
2. Read bundled rw snapshot (`libglue_rw_full.so`), mprotect base+0x1205000 (0x49000, ret 0), **rebase pointer words**: any 8-byte aligned value in `[0x72620c0000, 0x72620c0000+0x1240000)` (old dump process base) gets `+ (new_base - old_base)` (506 qwords), then memcpy to base+0x1205000. Seed now `0x70f4b625de8179d1`.
3. Call each of the 750 `init_array` entries (offsets from `init-array-pointers.json`; header `init_array_offsets.h`) with SIGILL/SEGV/SIGBUS/SIGABRT/SIGFPE isolation via sigsetjmp/siglongjmp on altstack; on fault log `CTOR i @off FAULT sig=.. fault=..` and continue.

Result (run log `init-progress/deltaloader-v7-run.log`):
- **747 / 750 constructors return OK**, including ctor0 @0x114e058. Word at base+0xed9dd4 stays `0xd0001b88` (no self-corruption).
- 3 faulting ctors: index 721 @0xbe66f0, 725 @0xc1bd6c, 732 @0xc38b18 — all `SIGSEGV fault=0x53530072657573` (bytes "suer\0SS"), i.e. dereference of a stale non-module pointer captured in the rw snapshot (likely heap/registration-table built in the original process; not rebasable by delta). They are skipped; whether they matter for executor paths is untested.
- Post-ctor probe call to backend `base+0x102a56c` (zstd context-create path, wrapper JNI Zstd_isError @0x1172c3c `b #0x102a56c`) executes and returns `0x4f8d1d80` (truncated int of a malloc'd context pointer from `0x1176010`) — no fault.
- `dlsym(h,"JNI_OnLoad")` / `dlsym(h,"Java_com_github_luben_zstd_...")` still NULL on inert2 (Android linker lookup quirk); `dlopen(NOLOAD)` returns same handle -> use base+offset from dynsym (`readelf`/LIEF).

## Remaining gaps to a separate executor
- The 3 skipped ctors (FFlag/registration consumers) need the heap objects from the original process or clean re-init on fresh heap.
- No public backend entry for luau-lifter/ImGui yet; `init_array` + rodata xrefs (`luau-lifter/src/deserializer/*`, DobbyHook) are the map. Backend addresses usable as `base+offset`.
- rw snapshot is process-specific: any pointers outside module range (heap) are stale by construction. A clean-room re-run would need to rebuild those structures from scratch rather than replay the snapshot.
