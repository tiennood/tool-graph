# delta-exec v21 (round 12): loadstring/load supported (embedded Luau 0.751 compiler)
- Rebuilt binary (12,100,712 B), pushed.
- Added C hook `loadstring_hook`: reads source via luaL_checklstring, optional chunkname (default "=loadstring"), luau_compile with opts O1/debug1, luau_load(L,name,bc,bcsz,0) returning function; compile/load error returns nil + error message. Registered globals `loadstring` and `load`.
- Verified via helper:
  - `loadstring("return 6*7")` -> type function, f() = 42.
  - `loadstring("return +")` -> nil, `loadstring:1: Expected identifier when parsing expression, got '+'` (rc 0).
  - `load("local a=3 return a*2")` -> 6.
  - `loadstring("return 1/0")()` -> inf.
  - loaded runtime error `error('inloaded')` under pcall -> `false loadstring:1: inloaded`.
  - `load == loadstring` -> false (two distinct C closures), both work.
- Note: previously `load`/`loadstring` were nil in VM build; now available with full compiler pipeline.

- Extra: loaded function containing `task.wait` run via `task.spawn` interleaves correctly (`outer` then `inner-wait`); `--sandbox` keeps loadstring working (`loadstring("return 2+2")()` -> 4).
