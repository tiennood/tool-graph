# Goal round 9/256 (round 34) - 00:18-00:26
- pid 5976 (SwiftSolar9g5y, in-game 1818). Engine globals populated (loadstring, getgenv visible).
- Fast targeted scan of mimalloc ranges for is_unlocked TString: data 0x7328d31dc0; refs:
  - 0x734b3911c8 ktt=5 vtt=0 v=0x266d6070 (TValue value 0x7326... not bool? actually prior v=644702320=0x266d6070 pointer? wait hexdump shows value=0x7326...??). Node at 0x734b3911b8: val TValue? Let's read: 0x734b3911b8: 70 60 6d 26 73 00 00 00 ... hmm value 0x73266d6070 pointer, tt=0 = nil? Not boolean. So these are key refs inside table array/string constants; actual boolean value node not located via tt=0.
  - 0x734d263a68 ktt=5 vtt=0 similarly; 0x734d3bea18 ktt=5 vtt=5.
- Hooked luaD_call unique closures during 5s: 6 closures called via luaD_call returning to 0x23748a8 (Lua closure invocation from call sites): counts 301,109,127,7,71,20,8 → mostly game scripts. Not gate checkkey (probably coroutine resume path).
- Tried marker with file write side effects (writefile/appendfile/makefolder) copied to /sdcard/Delta/Autoexecute + /sdcard/Delta/autoexec as marker.lua and 00_marker.lua (279 B):
  local marker="DELTA_INJECT_MARKER_20261224"; print(marker); warn(marker); pcall(writefile("DELTA_PROOF_20261225.txt", ...)); appendfile; makefolder("proofdir")
  Rejoined place 1818 (GameLoaded) -> NO marker logcat, no DELTA_PROOF file, no proofdir, Workspace empty. Marker definitely not executed.
- Analysis: dispatch.is_unlocked read at gate line 17616 if true then OpenDelta; setting it true (when found) didn't invoke GrantAccess/LoadAutoRuns. checkkey watchdog likely returns true (otherwise StartUp would reset flag each second). To make autoexec run need actual GrantAccess call (which calls LoadAutoRuns) or engine dispatch signal; not achieved.
- Current: Delta pid 5976 in-game place 1818 logged in SwiftSolar9g5y; frida-server167 killed. Marker files updated with writefile side-effect version.
