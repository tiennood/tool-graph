# Goal round 6/256 (round 31) - 00:10-00:25
- Re-verified pid 18174 alive (in-game place 1818, SwiftSolar9g5y logged in). frida-server167 killed at end.
- is_unlocked node layout clarified: node is 32 bytes = val TValue(16) + key TValue(16). At 0x771cf17918 val {value=0x7700000001, extra=0, tt=1} boolean true; key at 0x771cf17928 {value=TString 0x7730157310 ("is_unlocked"), extra=0x40509000, tt=5}. Our write is structurally correct boolean true.
- Function 106 (LoadAutoRuns body) only does: if dispatch and dispatch.AutoExecute then call dispatch(1) / dispatch(2) (signals); so GrantAccess -> LoadAutoRuns triggers engine-side autoexec via dispatch signals (not Lua file reading in script). Hence need GrantAccess/validator path or engine dispatch call, not just is_unlocked.
- Engine global table in libzstd bss at 0x123fb?? - entries like "loadstring","hookfunction","restorefunction","replaceclosure","hookfunc" with header bytes 01 01 00 00 a4 47 00 00 before each name (not function pointers inline).
- Still no marker execution: logcat/stdout/Workspace/Crashes unchanged.
