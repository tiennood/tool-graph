# Goal round 3/256 addendum - gate found live in pid 18174
- In-game pid 18174 (fresh launch + join 1818): full rw- heap scan found Delta gate script at anon region base 0x77605c1000 size 417792 (same 417KB region as prior session).
  Hits: Welcome Back @+0xfb68, Welcome back @+0x5141(?), KEY_example @+0x101ef, is_unlocked @+0xf228, Access Delta by completing @+0x4103.
- Dumped region -> init-progress/gate_region_18174.bin (417792B); sliced Luau chunk at 0xb90 -> disasm init-progress/gate18174_disasm.txt (58512 lines, Version 14/types v3).
- Disasm confirms Function 219 (GrantAccess): dispatch.rLib.End(); Ui.Enabled=false; dispatch.is_unlocked=true; tween sidebar; upvalue U3... LoadAutoRuns etc. Validator Function 311 (line 3988): if typeof(arg)=='string' and checkkey(arg) -> GrantAccess(); if arg==true boolean -> GrantAccess(); elseif keyless(upvalue) -> ...
- is_unlocked TString found at 0x773608b568 (header base) data 0x773608b580. Refs found 4: 0x771f778d18, 0x7720597348, 0x772b9b7580, 0x773179e1e0. Candidate value nodes at ref-16: 0x771f778d08 and 0x7720597338 were {v=0x35f6a040, tt=0} (tt=0 not boolean - likely not the node; may be array/hash node layout offset differs from prior session). We WROTE v=1,tt=1 at those two addresses - monitor 4s stable. But autoexec marker still not executed (no log/stdout/crash) after rejoin 1818.
- Other refs: 0x772b9b7580 preceded by pointer + tt=5 (string TValue) at 0x772b9b7570, 0x772b9b7580 itself tt=5; 0x773179e1e0 next word 0x772b... (function?).
- Need proper node layout for is_unlocked boolean (prior session succeeded: val tt==1 & value.b 0/1). Our scan only matched tt==1||tt==5 refs; found one tt=5; so true boolean node not yet located.
- Engine table now populated in bss (getgenv@0x1245569 etc). not yet autoexec.
