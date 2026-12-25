# Goal round 3/256: VM loader chain analysis
- Interpreter entry: 0x31c14c0 (luaV_execute-like, only BL caller 0x31c0b70 inside wrapper 0x31c0a??; called with x0=state x1=base?).
- Bytecode reader 0x31bd27c (function start; sub sp,#0x170) called from 0x31bc7ec (inside 0x31bc788) and 0x31bcdb0 (inside 0x31bcd08) with args x0..x4 from loader struct (not 5-arg luau_load). 0x31bd27c contains mismatch 0x40b883 & corrupted 0x2c1371 string xrefs.
- No BL/B callers found for 0x31bcd08, 0x31bc788, 0x31bd27c other than those internal; no raw pointer refs -> likely invoked via tail-call from inlined luau_load or indirect table.
- Hooking 0x31bd27c caused SIGTRAP previously -> do not hook loader internals; use only 0x31c7328.
- Delta pid 26646 alive in game (Adopt Me), no frida-server running currently; cookie endfu persists.
