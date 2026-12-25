# Goal round 13/256 (round 38) - 00:52-01:02
- Engine global table in bss (base+0x123fe88) = array of 64-bit pointers to ARM64 code stubs in heap (0x73e7fcfe30 bytes: 62 02 00 b4 28 00 40 b9 ... = aarch64 code; 0x73e7fbacb4: ff c3 01 d1 ...). So these are lua_CFunction thunks of engine globals (loadstring, getgenv, hookfunction...). Table of function pointers confirmed.
- Gate Function 231 (line 3703): if dispatch.is_unlocked then OpenDelta(); then Ui enabled. No GrantAccess call.
- Autoexec still requires gate calling LoadAutoRuns (dispatch(1)/dispatch(2)) or engine receiving autoexec request; no marker executed on pid 5976.
- Current: Delta pid 5976 alive in place 1818 logged in SwiftSolar9g5y; frida-server167 killed.
