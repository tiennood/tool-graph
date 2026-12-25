# Goal round 16/256 (round 41) - 01:12-01:22
- Found TString "AutoExecute" (data 0x733b3d2680, TString base 0x733b3d2668) in large heap ranges pid 5976.
- Refs with key tt=5: 0x733aa7a6e8 vtt=1 v=1, 0x733b423930 vtt=1 v=1, 0x733b423b38 vtt=1 v=1 -> THREE nodes with boolean TRUE for AutoExecute; others string/nil. So dispatch.AutoExecute / settings.AutoExecute is TRUE in gate Lua state.
- Therefore LoadAutoRuns would call dispatch(1) & dispatch(2) if invoked; autoexec still never produced marker file/log. Could be dispatch(1)/(2) are UI notifications not execution; or LoadAutoRuns not invoked yet (needs GrantAccess / settings module init).
- Current: Delta pid 5976 alive, in-game place 1818, SwiftSolar9g5y logged in; frida-server167 killed.
