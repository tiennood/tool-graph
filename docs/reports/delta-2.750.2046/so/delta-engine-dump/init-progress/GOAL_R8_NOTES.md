# Goal round 8/256:
- Tried fingerprinting lua_pushcclosurek via its distinctive stack limit constant 0x1f3f0 in our clang18 build -> libroblox has no movz #0xf3f0 candidate (0 hits; Roblox likely different stack limits/build).
- Verified lua_pushcclosurek calls luaF_newcclosure/luaC_link in our build; libroblox stripped, no lua_* exports.
- Still cannot create closure/push string into live lua_State; goal objective blocked at last step (running custom script in game). Auto-login + join game works API-only.
