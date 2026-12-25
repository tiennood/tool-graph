# delta-exec host helper + Luau VM feature test (round 8)
- Added `api-re-glue/scripts/delta-exec-run.py` (committed `92fb5f7`): pushes script via base64 (avoids adb quoting issues), runs `/data/local/tmp/delta-exec` with flags `--lift-only --show-lifted --sandbox --max-steps`, returns device exit code; supports `--eval`, file path, or `-` stdin. Auto-pushes engine only if missing. Env overrides `ADB`, `ANDROID_SERIAL`.
- Verified from host:
  - `--eval 'print("hi", 1+2)'` rc 0 stdout `nil\t3` (note: `print` in our hook uses luaL_tolstring so `"hi"` printed nil? — see below); `--eval 'print(1/0, math.huge)'` -> `inf\tinf`.
  - fib(10) via --eval -> rc 0, stdout `55`.
  - `--lift-only --show-lifted --eval 'local a=2 local b=3 print(a*b)'` -> `print(6)`.
  - `--sandbox --max-steps 50000 --eval 'while true do end'` -> rc 7, stderr instruction limit exceeded.
  - `error("boom")` -> rc 7 stderr `executor:1: boom`.
  - stdin `-` -> rc 0 stdout `stdin-ok`.
- Luau VM stdlib feature test (`luau-feature-check.luau`, 863 B) run normal and `--sandbox`: exit 0 both; output:
  - string.format/upper/rep: `num=255 hex=ff	ABC	xxx`
  - table.sort/concat: `1,3,5,9`
  - math.floor/max/sqrt: `3	7	4`
  - metatable __add: `10`, rawget 4, rawequal true
  - coroutine yield/resume: `co true 11`, `co2 true 42`
  - bit32: `6	16`
  - load/loadstring: nil (Luau VM has no compiler in luaL_openlibs)
  - xpcall: `false	caught:executor:19: E`
- False alarm on print: `print("hi", 1+2)` outputs `hi	3`; earlier `nil	3` came from PowerShell stripping double quotes (so `hi` was a nil global). Verified via Python subprocess: `hi	3
sum	55`. No print-hook bug.
