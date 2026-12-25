# Round 15 (after correction): hướng (1) inject qua Frida vào Luau VM của Delta
- Delta app launched on phone pid 45924; Frida 16.7.19 attach OK; Java.perform works via setImmediate (verification 25007 classes).
- Current screen = Roblox Sign In / Create Account (OCR screenshot: "ROBLOX Create Account Sign In"), NOT in a game; no Luau scripts running -> dynamic hook of luau_load/luau_execute cannot be triggered yet.
- libroblox.so stripped (only 1205 dynsyms, 599 exports, no symtab). Static anchors found:
  - Luau error strings in .rodata: "attempt to index %s with '%s'" @0x265ea6, "stack overflow (%s)" @0x247e3c, "attempt to %s a %s value" @0x2a35e0, "cannot resume dead" @0x338520, "C stack overflow" @0x2de0d0, "bytecode type version mismatch" @0x40b883.
  - Typeerror helper function 0x23f6090 (called from VM handlers 0x31c51d4, 0x31caccc); caller handlers at 0x31c18cc / 0x31c7328 show dispatch pattern `ldrb w8,[x28]; ldr x8,[x25,x8,lsl#3]; br x8`.
  - Opcode handler pointer table at vaddr 0x6579d88 (0x800 bytes = 256 entries relocated via ~604k AARCH64_RELATIVE relocs); handlers around 0x31ce68c..0x31cf...; table referenced at 0x2270530 (memcpy into VM context +0x280) and by handlers 0x31c6154 etc.
  - VM context init/constructor: 0x2270404 (alloc 0x438, zero buffers) -> 0x227051c (copies 0x800-byte dispatch table to obj+0x280, sets many fn ptrs in 0x10..0xb0); caller 0x2270378 (larger object construct).
- Next when a game is running: hook candidate functions (0x2270404 / 0x227051c, handler table 0x31c..., or 0x23f6090 call frequency) to capture live lua_State*, then call luau_load/luau_pcall or push script into VM. Alternative: sign in needed manually (Roblox app login needs password/2FA; stored cookies are web-session only).
