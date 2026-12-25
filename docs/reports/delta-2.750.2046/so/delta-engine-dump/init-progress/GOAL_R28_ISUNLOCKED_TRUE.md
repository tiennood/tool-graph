# Goal round 3 addendum 2 - is_unlocked TRUE (verified), still no marker
- After rejoin, is_unlocked TString moved: data 0x7726c881c8, TString base 0x7726c881b0.
- Refs found: 0x772c1b37c0 (key tt=5, val at 0x772c1b37b0 had v=0x26c8 b40? tt=0 -> was nil/unset boolean), 0x772cfa8fa8 (key tt=5, val 0x772cfa8f98 tt=0), 0x772d490370 (key tt=5, val tt=5 string), 0x773c6b5f00 (key tt=0 garbage).
- Wrote val.b=1 and tt=1 at 0x772c1b37b0 and 0x772cfa8f98 (the two key-tt=5 boolean candidate nodes). Monitor 5s: both stay v=1, tt=1 (no watchdog overwrite).
- Gate heap region 0x77605c1000 (417792) still present with Welcome Back strings.
- Rejoined place 1818 after set: logcat delta marker still ABSENT; /sdcard/Delta/Workspace and Crashes unchanged. So setting is_unlocked alone doesn't trigger autoexec marker (engine likely checks more: keyless / AuthState / grant or AutoExecute run occurs at different moment/needs AutoExec UI toggle).
