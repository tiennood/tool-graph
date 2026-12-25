# Goal round 8/256 (round 33) - 00:32-00:40
- pid 5976 (SwiftSolar9g5y, in-game 1818). Engine globals populated (loadstring@0x1240f81 region shows "loadstring", getgenv at 0x1245569 visible).
- Hypothesis tested: autoexec folder case sensitivity. Created lowercase /sdcard/Delta/autoexec (real distinct dir) + copies marker.lua & 00_marker.lua also in /sdcard/Delta/Autoexecute, /sdcard/Delta/AutoExec (note: /sdcard/Delta/autoexecute is SAME as Autoexecute - case-insensitive), /sdcard/Delta/autoexec. Also put 00_marker.lua in Autoexecute.
- Rejoined place 1818 multiple times -> onGameLoaded place 1818 OK. Still NO DELTA_INJECT_MARKER in logcat, no Workspace files, no new Crashes. So only filename case no; still gate must unlock autoexecute.
- Gate disasm keyless logic: TString 'keyless' at Function 354 IsKeyless etc; Function 613 shows settings/notification; 'platobost.keyless' localization; validator upvalue U1 called with 'keyless' -> likely server-flag driven. Engine globals have no keyless string.
- Current: Delta pid 5976 in-game place 1818, logged in SwiftSolar9g5y; frida-server167 killed.
- Files left in /sdcard/Delta/autoexec (marker.lua, 00_marker.lua), Autoexecute (marker.lua, 00_marker.lua), AutoExec (marker.lua) — harmless test copies.
