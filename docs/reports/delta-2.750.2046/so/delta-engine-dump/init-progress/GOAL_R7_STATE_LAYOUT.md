# Goal round 7/256:
- Started frida-server167 (pid 28748) while Delta pid 26646 in game; hooked safe interpreter handler 0x31c7328 and dumped live lua_State first 0x80 bytes (state 0x7862dac420):
  +0x08=0, +0x10=0x69c7ecaca0, +0x18=0x782c4a2110 (global), +0x20=0x7862e4fa28 (base, x26), +0x28=0x7862e4fc88 (top, +0x260 above base), +0x30=0x7862de9c88 (ci, x8), +0x38.. rw pointers, +0x60.. rw.
- Inferred Roblox Luau lua_State layout: top@0x28, base@0x20, ci@0x30, global@0x18 (shifted +0x10 vs upstream 0.751 where top@0x08... of this build due to CommonHeader).
- TValue layout confirmed from headers: 16 bytes, tt at +12 (upstream: LUA_TNUMBER=3 etc).
- No lua_pushlstring/luau_load located yet; manual TValue push only feasible for numbers/strings (requires TString object). Not enough to execute arbitrary script yet.
