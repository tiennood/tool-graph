// delta-exec — standalone CLI executor: Luau source -> luau_compile -> Delta luau-lifter (engine) -> Luau VM run.
// usage: delta-exec [--lift-only] [--show-lifted] [--engine PATH] <script.luau | ->   (or --eval "code")
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>
#include <fstream>
#include <iostream>
#include <sstream>
#include "lua.h"
#include "lualib.h"
#include "luacode.h"

struct Str16 { const char* ptr; uint64_t len; };
typedef Str16 (*LiftFn)(const unsigned char*, uint64_t, uint32_t, uint32_t);

static uint64_t g_base = 0;
static std::string g_engine_needle;
static int phcb(struct dl_phdr_info* i, size_t, void*) {
    if (i->dlpi_name && strstr(i->dlpi_name, g_engine_needle.c_str())) { g_base = i->dlpi_addr; return 1; }
    return 0;
}
static std::string g_output;
static uint64_t g_steps = 0, g_max_steps = 20000000ULL;
static void interrupt_cb(lua_State* L, int gc) { (void)gc; if (++g_steps > g_max_steps) luaL_error(L, "delta-exec: instruction limit exceeded (%llu)", (unsigned long long)g_max_steps); }
static int print_hook(lua_State* L) {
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

int main(int argc, char** argv) {
    const char* engine = "/data/local/tmp/libzstd-orig.so";
    bool lift_only = false, show_lifted = false, sandbox = false;
    std::string script;
    bool have_script = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--engine") && i + 1 < argc) engine = argv[++i];
        else if (!strcmp(argv[i], "--lift-only")) lift_only = true;
        else if (!strcmp(argv[i], "--show-lifted")) show_lifted = true;
        else if (!strcmp(argv[i], "--sandbox")) sandbox = true;
        else if (!strcmp(argv[i], "--max-steps") && i + 1 < argc) g_max_steps = strtoull(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--eval") && i + 1 < argc) { script = argv[++i]; have_script = true; }
        else if (!strcmp(argv[i], "-")) { std::ostringstream ss; ss << std::cin.rdbuf(); script = ss.str(); have_script = true; }
        else if (argv[i][0] != '-') { std::ifstream f(argv[i], std::ios::binary); if (!f) { fprintf(stderr, "delta-exec: cannot open %s\n", argv[i]); return 2; } std::ostringstream ss; ss << f.rdbuf(); script = ss.str(); have_script = true; }
    }
    if (!have_script) { fprintf(stderr, "usage: delta-exec [--lift-only] [--show-lifted] [--engine PATH] <script|-> | --eval code\n"); return 2; }

    // load engine (unpacks itself in its constructors)
    void* h = dlopen(engine, RTLD_NOW | RTLD_LOCAL);
    if (!h) { fprintf(stderr, "delta-exec: dlopen %s failed: %s\n", engine, dlerror()); return 3; }
    g_engine_needle = "libzstd-orig"; dl_iterate_phdr(phcb, 0);
    if (!g_base) { fprintf(stderr, "delta-exec: engine module not found\n"); return 3; }
    LiftFn lift = (LiftFn)(g_base + 0xee1a98ULL);

    lua_CompileOptions opts; memset(&opts, 0, sizeof(opts));
    opts.optimizationLevel = 2; opts.debugLevel = 1;
    size_t bcsz = 0;
    char* bc = luau_compile(script.data(), script.size(), &opts, &bcsz);
    if (!bc || bcsz == 0) { fprintf(stderr, "delta-exec: compile failed\n"); return 4; }
    fprintf(stderr, "[delta-exec] source=%zu bytecode=%zu engine=0x%llx\n", script.size(), bcsz, (unsigned long long)g_base);

    Str16 lifted = lift((const unsigned char*)bc, bcsz, 1, 0);
    if (lifted.ptr && lifted.len > 0 && lifted.len < (1u << 20)) {
        if (show_lifted || lift_only) { fwrite(lifted.ptr, 1, lifted.len, stdout); fputc('\n', stdout); fflush(stdout); }
    } else { fprintf(stderr, "delta-exec: lift returned no text\n"); }
    if (lift_only) { free(bc); return 0; }

    lua_State* L = luaL_newstate();
    if (!L) { fprintf(stderr, "delta-exec: luaL_newstate failed\n"); free(bc); return 5; }
    luaL_openlibs(L);
    lua_pushcclosure(L, print_hook, "print", 0);
    lua_setglobal(L, "print");
    if (sandbox) {
        const char* drop[] = {"io", "os", "package", "debug", "dofile", "loadfile", "require", 0};
        for (int i = 0; drop[i]; i++) { lua_pushnil(L); lua_setglobal(L, drop[i]); }
        luaL_sandbox(L);
    }
    lua_callbacks(L)->interrupt = interrupt_cb;
    int lr = luau_load(L, "=executor", bc, bcsz, 0);
    free(bc);
    if (lr != 0) { fprintf(stderr, "delta-exec: luau_load failed: %s\n", lua_tostring(L, -1)); lua_close(L); return 6; }
    int pr = lua_pcall(L, 0, 0, 0);
    if (pr != 0) { fprintf(stderr, "delta-exec: runtime error: %s\n", lua_tostring(L, -1)); lua_close(L); return 7; }
    lua_close(L);
    fwrite(g_output.data(), 1, g_output.size(), stdout);
    fflush(stdout);
    return 0;
}