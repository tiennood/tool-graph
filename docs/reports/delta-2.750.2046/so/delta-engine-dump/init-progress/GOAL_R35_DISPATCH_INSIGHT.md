# Goal round 10/256 (round 35) - 00:26-00:36
- Discovered in gate disasm: Function 610 (settings module init/OnOpen): calls U3:LoadAutoRuns() directly! Path: if _DELTADEBUG maybe; then LoadAutoRuns; earlier Function 106 LoadAutoRuns body: if dispatch and dispatch.AutoExecute then dispatch(1), dispatch(2). So `dispatch` in gate script is a CALLABLE engine object (Luau table with __call / function placed by engine env): calls like dispatch(37), dispatch(30), dispatch(1), dispatch(2) are engine hooks.
- Hooked resume helper 0x31c0df4: hits 18390/5s, L varies (0x73349e3e10 etc); stack dump at one hit: [closure tt=7, number tt=3, table tt=6, boolean tt=1 ...] game scripts.
- pid 5976 alive, in-game place 1818, logged in SwiftSolar9g5y. frida-server167 killed.
- Marker (writefile side-effect version) still NOT executed: no logcat marker, no DELTA_PROOF file, no proofdir, Workspace empty.
