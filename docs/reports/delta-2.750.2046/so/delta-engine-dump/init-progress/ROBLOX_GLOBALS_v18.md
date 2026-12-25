# delta-exec v18 (round 9): Roblox-style executor globals shim
- Rebuilt `tools/delta-exec/delta-exec` (12,095,560 B), pushed.
- Added after luaL_openlibs (before optional --sandbox):
  - `task` table: wait(sec) [usleep capped 5s, returns sec], spawn(fn, ...) [immediate pcall, propagates error], defer/delay(fn,...) [alias spawn], cancel(noop), synchronize/desynchronize [return args]
  - globals: `wait`, `spawn`, `delay`, `warn` (stderr `[warn] ...` via luaL_tolstring), `tick` (monotonic clock_gettime sec), `time` (time(0)), `typeof` (luaL_typename), `getgenv`/`getrenv` (_G), `cloneref` (identity), `unpack` (pass args).
- Verified via helper: `typeof` number/string/table/function; `warn('hello',42)` -> stderr `[warn] hello 42`; tick()/time() return numbers; task.wait(0.05)->0.05; task.spawn(function(a) return a*2 end,21)->42; task.synchronize(1,2)->1 2; getgenv()==_G true; cloneref(5)->5; loop tick delta >=0.
- `--sandbox` still keeps task/warn/typeof/tick (true true number true); infinite `while true do task.wait(0.001) end --max-steps 30000` -> rc 7 instruction limit; lift-only on `tick`/`typeof` -> `local v1 = tick()\nprint((typeof(v1)))\x00`.
- Note: task.spawn/defer run synchronously (no scheduler); delay ignores seconds; task.wait busy sleeps; loop budget still counts steps. Documented ceiling.
