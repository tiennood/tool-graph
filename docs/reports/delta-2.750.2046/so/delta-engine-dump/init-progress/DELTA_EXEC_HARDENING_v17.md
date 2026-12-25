# delta-exec hardening (round 7, v17): instruction budget + sandbox option
- Rebuilt `tools/delta-exec/delta-exec` (12,092,032 B).
- New flags: `--max-steps N` (default 20,000,000), `--sandbox`.
- Implementation: sets `lua_callbacks(L)->interrupt = interrupt_cb`; increments counter at each safepoint, raises `luaL_error(L, "delta-exec: instruction limit exceeded (%llu)")` over budget. `--sandbox` nils globals io/os/package/debug/dofile/loadfile/require then `luaL_sandbox(L)`.
- Verified on phone (file-pushed scripts to avoid adb quoting corruption):
  - normal script `print('hello',1+2)` + table -> `hello\t3` / `3`, exit 0 (both default and `--sandbox`).
  - `while true do end` with `--max-steps 200000` -> `delta-exec: runtime error: delta-exec: instruction limit exceeded (200000)`, exit 7 (hung script terminated).
  - `--sandbox` script printing io/os/debug/require -> `nil nil nil nil`, exit 0.
  - stdin and `--max-steps 1000000` normal script exit 0.
- Note: adb `printf '...'` with escapes in PowerShell mangles quotes -> malformed string; use pushed .luau files or `echo`.
