# Goal round 11/256 (round 36) - 00:36-00:44
- pid 5976: is_unlocked related memory at 0x734b3911b8 no longer held the node (read v=0 vtt=115, valptr=0; bytes changed) -> heap churn/GC frees gate structures; addresses unstable.
- Note: gate Function 610 (settings module init) already calls LoadAutoRuns at load time; LoadAutoRuns body only signals dispatch(1)/dispatch(2) if dispatch.AutoExecute truthy. Since autoexec never ran, either dispatch.AutoExecute false in gate settings object or signal not autoexec.
- Marker side-effect version still not executed on pid 5976. Delta pid 5976 alive in place 1818, logged in SwiftSolar9g5y. frida-server167 killed.
