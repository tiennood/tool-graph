# Executor prototype WORKS end-to-end in own app (com.glue.deltaloader v15, no Roblox, no Delta UI)
Pipeline verified in one JNI call `runExecutor`:
1) Luau source (133 B) -> `luau_compile` (Luau 0.751 static libs built for Android arm64 with NDK; libLuau.{VM,Compiler,Ast,Bytecode,Common}.a) -> bytecode 297 B.
2) bytecode -> Delta engine `luau-lifter` at libzstd-orig base+0xee1a98(mode=1) -> 102-byte Lua source:
   local v1 = 0 + 1 + 2 + 3 + 4 + 5 + 6 + 7 + 8 + 9 + 10
   print("sum", v1)
   print("add", v1 + 5)
   return v1
3) bytecode -> `luau_load` + `lua_pcall` in Luau VM (luaL_newstate + luaL_openlibs, print overridden by lua_pushcclosure with custom `luaL_tolstring` capture) -> `lua_pcall OK`; OUTPUT: `sum\t55`, `add\t60`.
Process pid 41172 alive; engine libzstd-orig base=0x726865a000.

## Build details
- Luau source: `api-re-glue/tools/luau-src` (git clone tag 0.751, shallow); cross build dir `api-re-glue/tools/luau-android-build` with cmake -G Ninja + NDK android.toolchain.cmake, ABI arm64-v8a, platform 26, LUAU_BUILD_CLI=OFF, LUAU_BUILD_TESTS=OFF.
- `deltaexec.cpp`: includes lua.h/lualib.h/luacode.h WITHOUT extern "C" (Luau is C++ mangled: luau_compile -> _Z12luau_compilePKcmP18lua_CompileOptionsPm). Links static libs + -static-libstdc++. `libdeltaexec.so` 11.6 MB in APK.
- MainActivity loads `deltaloader` then `deltaexec`, calls loadEngine then runExecutor; stdout captured via luaL_tolstring + lua_pushcclosure custom print. Logcat tag DeltaLoader; BOM stripped from Java file (javac rejects BOM).
- APK `android-harness/build/deltaloader-v15-exec-signed.apk` 19,022,454 B; installed over v14.
