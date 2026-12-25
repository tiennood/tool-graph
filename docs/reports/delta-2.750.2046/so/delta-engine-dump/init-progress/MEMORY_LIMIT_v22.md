# delta-exec v22 (round 13): memory limit via custom lua_Alloc
- Rebuilt binary (12,101,336 B), pushed.
- `--memory-mb N`: when set, creates state with `lua_newstate(limited_alloc, NULL)` instead of `luaL_newstate()`; `limited_alloc` tracks g_mem_used/peak, rejects realloc that would exceed limit; on exit stderr `[delta-exec] memory peak=..KB limit=..KB`.
- Verified via helper (updated with --memory-mb, commit pending):
  - `--memory-mb 16`: allocating 1000 strings of 100 x -> rc 0 `100`, peak=371 KB limit=16384 KB.
  - `--memory-mb 1`: loop 100000 x 100-x strings -> rc 7 `delta-exec: runtime error: not enough memory`, peak=763 KB limit=1024 KB.
  - `--memory-mb 2`: `string.rep("a", 5MB)` -> rc 7 `not enough memory`, peak=347 KB limit=2048 KB.
- Note: without --memory-mb uses default luaL_newstate (unchanged).
- Libs present in VM: string.split, table.find/create, buffer, utf8, vector, debug, bit32, coroutine, os; io is nil (Luau VM has no io lib).
