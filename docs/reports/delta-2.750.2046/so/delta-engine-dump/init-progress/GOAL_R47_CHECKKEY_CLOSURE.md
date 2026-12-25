# Goal round 22/256 (round 47) - engine CFunction thunks hot + checkkey closure found
- Engine global table thunks (base+0x123fe88 array of 64-bit pointers, RWX heap regions): hooked first 64 -> 39,491 hits/5s; first arg x0 values like 0xb4000074d22fc5d0 (heap/tagged ptr; not verified as lua_State).
- Scanned heap for TStrings: checkkey -> data 0x735b5a97a8 (base 0x735b5a9790); refs: 0x733cae01b0 ktt=5 vtt=7 v=0x734d8dd600 (Lua closure), 0x734ad1f5e8 ktt=5 vtt=115 (garbage), 0x735942ede8 ktt=0.
- Dump 0x734d8dd600: header 00 07 02 00 02 00 00 00; +8 = 0x735af1f1e0 (Proto: 00 06 02 07 03 00 00 00, next fields point 0x735b939250 code?, 0x735af1f240); +0x10 = 0x735a35e520 (another proto/table). This is gate global checkkey closure (created via NEWCLOSURE P76 -> SETGLOBAL checkkey in main chunk disasm).
- GrantAccess TStrings: only string constants inside Proto constant arrays (0x733debd488, 0x734e366388) no closure TValue found.
- Still no autoexec marker; pid 5976 alive in-game 1818 logged in SwiftSolar9g5y; frida-server167 killed.
