# Goal round 17/256 (round 42) - 01:22-01:34
- Hooked libc open/openat/opendir/access in pid 5976 during 25s + triggered deep link rejoin 1818: ZERO calls with paths containing Delta|autoexec|Autoexecute. So engine/gate never opens /sdcard/Delta/autoexec (nor Delta files) during in-game rejoin in our environment -> autoexec is not attempted at all when locked.
- Rejoin log: "Joining game ... place 1818" at 00:36:15; pid 5976 stayed alive.
- No DELTA_PROOF/proofdir/logcat marker. Delta pid 5976 alive in-game place 1818 (SwiftSolar9g5y); frida-server167 killed.
