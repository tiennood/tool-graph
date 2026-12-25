# Delta 2.750 engine dump package (renamed libzstd-jni-1.5.7-6.so)

Fresh dump from live `com.roblox.client` PID 8381 on VMOS ARM64 Android 13 (base `0x72620c0000`, module size 19,193,856), Frida 16.7.19.

## Files

| File | Meaning |
|---|---|
| `engine-rx-0x614000-11.77MB.bin` | Runtime **unpacked ARM64 code** replacing disk `.data` at module offset `0x614000` (11,771,904 B). Disk `.data` entropy 8.000 → runtime entropy 6.975, starts `bti c; adrp x0,#0x1178000; …`; sha256 `5f0aa8d9cb8c2818e8e625d0d81e2b307ce21d2394d4f51349e2a7d9d9a41752` |
| `adi-rx-0x114e000-172KB.bin` | Custom `.adi` AX section runtime dump (172,032 B); sha256 `0423494ff008eb522e928ceca8f23d1fce73b01309eb06019af1707b422f6f9d` |
| `engine-rw-0x1205000-237KB.bin` | Runtime `rw-` range (237,568 B; vtables/pointers after relocation); sha256 `c544221cd4444ac163d1383e6045dbb5f442030263039402d48c220c607d21a1` |
| `rodata-0x5000-6.35MB.bin` | Runtime read-only strings (`luau-lifter/...`, `DobbyHook`, ImGui, OpenSSL); sha256 `0bd80d99d646c3f49e3895f1ce2067916a4054a34f98e89f70e5169e33782924` |
| `libzstd-runtime-reconstructed.so` | Original ELF with runtime `.data@0x614000` and `.adi@0x114e000` overwritten → ELF64 AArch64 DYN with LOAD `R` / `R E` / `RW`; sha256 `a016f7a29034cc4e…` |
| `engine-memory-image.bin` | Linear image 0x0..0x1205000+237568 (r-- + rx + rw ranges, gaps zero) for IDA/Ghidra load at base 0 |

`MANIFEST.json` has sizes + full SHA-256.

## Backend core

- Real engine lives in renamed `libzstd-jni-1.5.7-6.so`: 148 visible exports are zstd-jni JNI (`Java_com_github_luben_zstd_*`), hidden Rust backend includes:
  - `luau-lifter/src/deserializer/{chunk,function,constant,bytecode}.rs`, `lifter.rs`, `instruction.rs` (Luau bytecode deserializer/lifter)
  - `Dear ImGui 1.92.9` (`imgui_impl_android`, `imgui_impl_opengl3`, `imgui_impl_vulkan`)
  - `DobbyHook` inline-hook framework + `[!] function %p already been hooked.`
  - bundled OpenSSL/curl for HTTPS
- Entry: `JNI_OnLoad` at vaddr `0x11759fc`; zstd JNI stubs at `0x1171780+`; backend implementation inside `engine-rx-0x614000-11.77MB.bin` (mapped R E at `module+0x614000`).
- Reconstructed `.so` keeps original ELF header/sections/dynsym/dynstr; runtime rw at `0x1205000` in `engine-rw-...`; disk original kept at `so\libzstd-jni-1.5.7-6.so`.

Use only where authorized; do not redistribute binary.