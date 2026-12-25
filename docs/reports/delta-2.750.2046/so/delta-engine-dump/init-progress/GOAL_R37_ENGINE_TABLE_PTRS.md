# Goal round 12/256 (round 37) - 00:44-00:52
- Engine global table scan in pid 5976: entries in bss 0x123f000-0x124e000 area form table of (string name + flags) with full pointers: at base+0x123fe88 pointers start -> 0x73e7fcfe30 / 0x73e7fbacb4 etc (861 pointers found in this region, heap addresses for string names). loadstring region visible.
- libzstd runtime dump from prior 20x12 session (libzstd_dump_gate.so) has ZERO occurrences of autoexec/Autoexec/sdcard/LoadAutoRuns strings -> autoexec path handled by gate Luau script (strings only in heap region), not native lib.
- No gate print output in logcat ([NewUI]/[OLD UI] not found) - gate script may load via Roblox task and not log to logcat.
- Checked current marker (writefile side-effect version, in both Autoexecute/autoexec as marker.lua & 00_marker.lua) still NOT executed. Delta pid 5976 alive in place 1818, logged in SwiftSolar9g5y; frida-server167 killed.
