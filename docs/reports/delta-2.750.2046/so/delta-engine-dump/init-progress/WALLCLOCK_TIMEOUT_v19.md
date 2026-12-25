# delta-exec v19 (round 10): wall-clock timeout + CLI polish
- Binary rebuilt ~12.09 MB, pushed to phone.
- Flags added: `--timeout-ms MS` (wall-clock budget), `--name CHUNK` (luau_load chunkname, default executor), `--help`/`-h`.
- Interrupt callback now checks wall-clock every 256 safepoints BEFORE step budget -> infinite busy loop with `--timeout-ms 200` returns rc 7 `delta-exec: wall-clock timeout exceeded (200 ms)`.
- task.wait also honors timeout: if elapsed + sec*1000 > timeout -> sleeps remaining then raises same error; e.g. `for i=1,10 do task.wait(0.1) end` with `--timeout-ms 300` -> rc 7 timeout (300 ms).
- Verified: normal `task.wait(0.05)` with `--timeout-ms 300` -> rc 0 `0.05`; `--max-steps 100000` infinite loop -> rc 7 instruction limit; `--name myscript` error -> `myscript:1: e` rc 7.
- Host helper `scripts/delta-exec-run.py` updated to pass `--timeout-ms` and `--name`; commit pending.
