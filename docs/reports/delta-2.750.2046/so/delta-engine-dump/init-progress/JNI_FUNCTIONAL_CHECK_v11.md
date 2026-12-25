# Delta standalone engine — v11 JNI functional smoke test (VMOS ARM64 Android 13, own app com.glue.deltaloader)

## Build
- `deltaloader_orig.c` (v11) dlopens bundled original packed `libzstd-orig.so` (exact copy of Delta `libzstd-jni-1.5.7-6.so`) inside own app, then calls exported JNI through `dlsym`.

## Verified results (`deltaloader-v11-orig-run.log`, pid 36604, base 0x7264e71000)
| Call | Result |
|---|---|
| `.init_array` nonzero after dlopen | 750 / 750 |
| `Zstd_magicNumber(env, cls)` | `4247762216` = `0xfd2fb528` (ZSTD magic number) |
| `Zstd_errNoError(env, cls)` | `0` |
| `Zstd_maxCompressionLevel(env, cls)` | `22` |
| `Zstd_getErrorName(env, cls, 1)` | jstring `"No error detected"` (allocated in real ART, read back OK) |
| `Zstd_compressBound(env, cls, 1024)` | `1091` |
| `dlsym("Zstd_compressByteArray")` | NULL (symbol not in this build's dynsym) |

- Real JNI string marshalling works; engine backend live and correct in our app without Roblox.
- `spawn` via Frida 16.7.19 times out on this loaded VMOS phone (load ~9.5) -> launch app with `am start`, then attach (works).
- Rizin full `aaa` on 18 MB raw image exceeds 280 s (killed) — use targeted raw scans instead.

## Candidate luau-lifter code found by static scan
- Correct ADRP page fix: Location structs at 0x11f4250/0x11f7148 are on pages 0x11f4000 / 0x11f7000.
- Code xrefs to luau-lifter Location structs:
  - `lib.rs` Location 0x11f4250/0x11f4268/0x11f4280/0x11f4298 <- code at 0xee0678/0xee0ca8/0xee3bac/0xee3c0c (panic paths in big fn 0xee1a98? region 0xee0000..0xee4400).
  - `lifter.rs` Location 0x11f7148 <- code at 0xf898b4; 0x11f7160 <- 0xf892cc; `function.rs` 0x11f7b78 <- 0xf9e8cc; `instruction.rs` 0x11f7848 <- 0xfa10a8; `chunk.rs`/`bytecode.rs` 0x11f7db8/0x11f7860 <- 0xee2350/0xee2380.
- Candidate functions: `0xee1a98` (prologue `stp x29,x30`, reads bytes [x0]++, arg len x1; sub sp #0x7e0; region 0xee1a98..0xee4408) and `0xf9e830` (sub sp #0x460; args x0,w3,w4; region 0xf9e830..0xfa1318).
- Attempt calling `0xee1a98(buf,8,0,0)` via Frida NativeFunction with fabricated buffer -> process SIGSEGV (pid 34344 died, signal 11 in Zygote log). Signature unknown (likely sret x8 or expects Rust struct/allocator args) — do NOT test in place without ABI knowledge.

## Next
- Derive exact ABI of 0xee1a98 / 0xf9e830 from callers (via pointer table/indirect) or trace during real Delta script execution; expose a C wrapper in harness native lib once known.
