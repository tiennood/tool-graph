# Goal round 14/256 (round 39) - 00:30-00:40
- pid 5976: gate heap region found at 0x736f1f2000 (417792 B).
- Fast scan large ranges for is_unlocked TString: data 0x73271b8818; refs 0x73400a96c8 (ktt=5,vtt=0), 0x7342affa10 (ktt=5,vtt=5), 0x7349672d70 (ktt=5,vtt=0), 0x734da31300 (ktt=0).
- Wrote val=1,tt=1 at 0x73400a96a8 and 0x7349672d60 (derived ref-16 = 0x73400a96b8? verify: ref-16). After write read at those addresses: {v:1,tt:1}. After rejoining place 1818, memory re-read showed values changed again (a v=0 tt=0, b v=0 tt=34) -> heap reused/reallocated during rejoin; is_unlocked addresses are ephemeral.
- Searched entire /sdcard and app data for DELTA_PROOF/proofdir -> none; still no autoexec marker output. Delta pid 5976 alive in place 1818 logged in SwiftSolar9g5y; frida-server167 killed.
