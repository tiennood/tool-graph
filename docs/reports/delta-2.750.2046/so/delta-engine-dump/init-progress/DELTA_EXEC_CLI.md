# Delta standalone executor CLI `delta-exec` (round 6) — arm64 Android static binary, PIE, 12,091,328 B
- Build: NDK clang++ -O2 -fPIE -pie -std=c++17 with Luau 0.751 static libs (libLuau.VM/.Compiler/.Ast/.Bytecode/.Common.a) + -static-libstdc++ -ldl.
- Source: `api-re-glue/tools/delta-exec/deltaexec_main.cpp`; binary `tools/delta-exec/delta-exec`; copy of source `init-progress/deltaexec_main_v16.cpp`.
- Usage: `delta-exec [--lift-only] [--show-lifted] [--engine PATH] <script.luau | -> | --eval code>`; default engine `/data/local/tmp/libzstd-orig.so` (packed original, self-unpacks on dlopen); self-locating base via `dl_iterate_phdr("libzstd-orig")`; lifter call `base+0xee1a98(bc, bcsz, 1, 0)`.
- Pushed to phone `/data/local/tmp/delta-exec` (chmod 755) alongside `/data/local/tmp/libzstd-orig.so`.

## Verified on VMOS ARM64 Android 13 (no Roblox process, no app harness needed)
- File `test.luau` (285 B) → `--show-lifted`: lifted Lua (loops folded), then executed output:
  `sum	55` / `add	60` / `table	hi	3	11` / `pcall	false	executor:12: boom`; exit 0.
- Runtime error `error('runtime boom')` → stderr `delta-exec: runtime error: executor:1: runtime boom`, exit 7.
- Syntax error `local x= ` → compiled bytecode 59 B, `delta-exec: luau_load failed: executor:1: Expected identifier when parsing expression, got <eof>`, exit 6.
- Missing file → `delta-exec: cannot open ...`, exit 2.
- Stdin `echo 'print(1+2)' | ./delta-exec -` → stdout `3`, exit 0.
- `--lift-only --show-lifted ok.luau` → `print(3)`, exit 0.
- Note: adb shell exit code capture needs `echo realexit=$?` escaping; PowerShell & adb stderr lines are normal (not failures).
- Engine base differs per run (ASLR) e.g. 0x757ca09000, 0x74155b0000, 0x714c717000.
