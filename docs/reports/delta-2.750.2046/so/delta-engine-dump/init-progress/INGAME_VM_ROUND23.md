# Round 23 (API-only): live VM anchors in-game
- Attached Frida to Delta pid 24527 in Adopt Me game (libroblox base 0x786a8e0000, engine base 0x789726f000).
- Verified VM interpreter handler 0x31c7328 is LIVE in-game: 21,421 hits in 4s; typeerror 0x23f6090 0 hits during idle, init 0x227051c 0 hits.
- Captured live lua_State at handler entry onEnter: x0 = 0x783d64dc50 (also x27); handler prologue shows x27=state, x25=dispatch table (adrp 0x6579000+0x478), x26=base, x28=pc. (state address varies per capture: 0x784240d350 later).
- Attempted call to candidate luau_load 0x31bd280 (contains bytecode version mismatch + corrupted string xrefs) with 5 args -> Frida "access violation accessing 0x0" (function takes >=6 args: x5 offset ptr, x6 out buffer; it is internal bytecode reader helper, no BL/B refs found to it). Delta still alive pid 24527.
- Next: find real luau_load/lua_pcall wrappers or call internal reader with x5/x6/x7 set, then call closure in live state; or patch a running script. All API-only, no screenshots/clicks.
