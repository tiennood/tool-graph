// deltaexec.cpp — standalone Delta executor prototype:
//   Luau source -> luau_compile (Luau 0.751, arm64 static libs) -> bytecode
//   bytecode -> Delta luau-lifter at engine base+0xee1a98(mode=1) -> recovered Lua source
//   bytecode -> luau_load + lua_pcall -> stdout capture via print override
#include <jni.h>
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <vector>
#include <sched.h>
#include <stdarg.h>

#include "lua.h"
#include "lualib.h"
#include "luacode.h"

struct Str16 { const char* ptr; uint64_t len; };
typedef Str16 (*LiftFn)(const unsigned char*, uint64_t, uint32_t, uint32_t);

static std::string g_log;
static void LOG(const char* fmt, ...) {
    char tmp[2048]; va_list ap; va_start(ap, fmt); vsnprintf(tmp, sizeof(tmp), fmt, ap); va_end(ap);
    g_log += tmp;
}
static std::string g_output;
static int g_print_hook(lua_State* L) {
    int n = lua_gettop(L);
    std::string line;
    for (int i = 1; i <= n; i++) {
        size_t len = 0; const char* s = luaL_tolstring(L, i, &len);
        if (i > 1) line += "\t";
        if (s) line.append(s, len);
        lua_pop(L, 1);
    }
    g_output += line; g_output += "\n";
    return 0;
}
static uint64_t g_engine_base = 0;
static int phcb(struct dl_phdr_info* i, size_t s, void* d) {
    if (strstr(i->dlpi_name, "libzstd-orig")) g_engine_base = i->dlpi_addr;
    return 0;
}

extern "C" JNIEXPORT jstring JNICALL Java_com_glue_deltaloader_MainActivity_runExecutor(JNIEnv* env, jclass cls, jstring jengineSearch, jstring jsource) {
    g_log.clear(); g_output.clear();
    const char* source = env->GetStringUTFChars(jsource, 0);
    size_t srclen = strlen(source);
    LOG("executor: source=%zu bytes\n", srclen);

    // 1) compile source -> bytecode
    lua_CompileOptions opts; memset(&opts, 0, sizeof(opts));
    opts.optimizationLevel = 2; opts.debugLevel = 1;
    size_t bcsz = 0;
    char* bc = luau_compile(source, srclen, &opts, &bcsz);
    env->ReleaseStringUTFChars(jsource, source);
    if (!bc || bcsz == 0) { LOG("luau_compile FAILED\n"); return env->NewStringUTF(g_log.c_str()); }
    LOG("compile: bytecode=%zu bytes\n", bcsz);
    const unsigned char* ubc = (const unsigned char*)bc;

    // 2) lift bytecode back with Delta engine luau-lifter
    g_engine_base = 0; dl_iterate_phdr(phcb, 0);
    if (g_engine_base) {
        LiftFn lift = (LiftFn)(g_engine_base + 0xee1a98ULL);
        Str16 r = lift(ubc, bcsz, 1, 0);
        LOG("lifter: ptr=%p len=%llu\n", r.ptr, (unsigned long long)r.len);
        if (r.ptr && r.len > 0 && r.len < 65536) {
            LOG("lifted_lua[%llu]:\n%.*s\n", (unsigned long long)r.len, (int)r.len, r.ptr);
        }
    } else LOG("engine libzstd-orig not loaded; skip lift\n");

    // 3) execute bytecode in Luau VM and capture print output
    lua_State* L = luaL_newstate();
    if (!L) { free(bc); LOG("luaL_newstate FAILED\n"); return env->NewStringUTF(g_log.c_str()); }
    luaL_openlibs(L);
    lua_pushcclosure(L, g_print_hook, "print", 0);
    lua_setglobal(L, "print");
    int lr = luau_load(L, "=executor", bc, bcsz, 0);
    free(bc);
    if (lr != 0) { const char* e = lua_tostring(L, -1); LOG("luau_load FAILED: %s\n", e ? e : "?"); lua_close(L); return env->NewStringUTF(g_log.c_str()); }
    int pr = lua_pcall(L, 0, 0, 0);
    if (pr != 0) { const char* e = lua_tostring(L, -1); LOG("lua_pcall FAILED: %s\n", e ? e : "?"); }
    else LOG("lua_pcall OK\n");
    lua_close(L);
    LOG("OUTPUT:\n%s", g_output.c_str());
    return env->NewStringUTF(g_log.c_str());
}