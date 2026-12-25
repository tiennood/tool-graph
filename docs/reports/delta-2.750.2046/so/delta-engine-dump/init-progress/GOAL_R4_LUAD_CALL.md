# Goal round 4/256:
- Found luaD_call equivalent: 0x31c0ae8(L, func_StkId, nresults, flags) — calls 0x235c304 (precall) then 0x31c14c0 (interpreter loop); BL callers 0x23748a4 (lua_call path), 0x23efcdc, 0x31c1360. Confirmed by arg setup (x0=L, x1=func ptr, w2=nresults, w3=flags).
- 0x31bd27c is confirmed a low-level byte reader helper (ldrb data[x2+offset] -> out[x6]), not luau_load wrapper. Its callers 0x31bc788 / 0x31bcd08 are loader internals (read varint/string etc.), no direct BL callers found.
- Next: find luau_load (creates closure onto L stack) -> then luaD_call(0x31c0ae8) to run it in live state. Or find lua_pushcclosure equivalent to create closure directly from C function ptr.
- State: Delta pid 26646 alive in Adopt Me (endfu auto-login); frida-server off. No screenshots/clicks.
