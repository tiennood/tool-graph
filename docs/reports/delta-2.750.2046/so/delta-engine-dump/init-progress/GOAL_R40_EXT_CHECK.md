# Goal round 15/256 (round 40) - 01:02-01:12
- Tested extension filter: copied marker.lua to zz_marker.luau, zz_marker.script.lua, zz_marker.LUA in /sdcard/Delta/Autoexecute and zz_marker.luau in /sdcard/Delta/autoexec. Rejoined place 1818 -> onGameLoaded placeId 1818. Still no marker logcat, no DELTA_PROOF, no proofdir -> extension not the issue.
- Probe of Roblox lua_State fields: L+0x10 points to a struct/mem, L+0x18 global_State, base@0x20, top@0x28 etc confirmed earlier.
- Status: pid 5976 alive, in-game place 1818, logged in SwiftSolar9g5y; frida-server167 killed.
