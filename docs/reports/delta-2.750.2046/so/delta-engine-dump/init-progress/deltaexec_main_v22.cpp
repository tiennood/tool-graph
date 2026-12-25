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
#include <time.h>
#include <unistd.h>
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
static double g_timeout_ms = 0; static double g_t0 = 0;
static double now_sec();
static void interrupt_cb(lua_State* L, int gc) { (void)gc; ++g_steps; if (g_timeout_ms > 0 && ((g_steps & 0xff) == 0) && (now_sec() - g_t0) * 1000.0 > g_timeout_ms) luaL_error(L, "delta-exec: wall-clock timeout exceeded (%.0f ms)", g_timeout_ms); if (g_steps > g_max_steps) luaL_error(L, "delta-exec: instruction limit exceeded (%llu)", (unsigned long long)g_max_steps); }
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
static double now_sec() { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec + ts.tv_nsec / 1e9; }
static double g_start = now_sec();
static lua_State* g_L = nullptr;
struct SchedCo { int ref; double wake; bool done; bool main; double retval; bool hasret; };
static std::vector<SchedCo> g_cos;
static int g_cur = -1;               // index of currently resumed scheduler coroutine

static SchedCo* sched_current() { if (g_cur >= 0 && g_cur < (int)g_cos.size()) return &g_cos[g_cur]; return nullptr; }

static int task_wait(lua_State* L) {
    double sec = luaL_optnumber(L, 1, 0.016);
    if (sec < 0) sec = 0;
    if (g_timeout_ms > 0) {
        double elapsed = (now_sec() - g_t0) * 1000.0;
        if (elapsed + sec * 1000.0 > g_timeout_ms) {
            double left = g_timeout_ms - elapsed; if (left > 0) usleep((useconds_t)(left * 1000.0));
            luaL_error(L, "delta-exec: wall-clock timeout exceeded (%.0f ms)", g_timeout_ms);
            return 0;
        }
    }
    if (lua_isyieldable(L) && g_cur >= 0) {
        g_cos[g_cur].wake = now_sec() + sec;
        g_cos[g_cur].retval = sec; g_cos[g_cur].hasret = true;
        return lua_yield(L, 0);
    }
    if (sec > 0) { if (sec > 5.0) sec = 5.0; usleep((useconds_t)(sec * 1e6)); }
    lua_pushnumber(L, sec); return 1;
}
static int make_thread_from_call(lua_State* L) {
    int n = lua_gettop(L);
    if (!lua_isfunction(L, 1)) return -1;
    lua_State* co = lua_newthread(L); // pushes thread object on L
    // copy function + args to top of L then move to co
    for (int i = 1; i <= n; i++) lua_pushvalue(L, i);
    lua_xmove(L, co, n);
    return 0;
}
static int task_spawn(lua_State* L) {
    int n = lua_gettop(L);
    if (!lua_isfunction(L, 1)) { lua_pushnil(L); return 1; }
    lua_State* co = lua_newthread(L); // thread obj on L top
    for (int i = 1; i <= n; i++) lua_pushvalue(L, i);
    lua_xmove(L, co, n);
    int status = lua_resume(co, L, n - 1);
    if (status != LUA_OK && status != LUA_YIELD) {
        const char* e = lua_tostring(co, -1);
        lua_pushstring(L, e ? e : "task.spawn error");
        lua_error(L);
        return 1;
    }
    if (status == LUA_OK) { /* thread object on top -> return it as handle */ return 1; }
    // yielded: register co for later resumption; return thread object as handle
    int ref = lua_ref(L, -1);
    g_cos.push_back(SchedCo{ ref, now_sec() + 0.0, false, false, 0.0, false });
    g_cos.back().wake = now_sec() + 0.016; // resumed after yield -> don't immediately spin
    return 1; // thread object left on stack as return value
}
static int task_defer_delay(lua_State* L) {
    int n = lua_gettop(L);
    double delay = 0.0;
    int argbase = 1;
    if (!lua_isfunction(L, 1)) { // delay(seconds, fn, ...)
        delay = luaL_optnumber(L, 1, 0); argbase = 2;
    }
    if (!lua_isfunction(L, argbase)) { lua_pushnil(L); return 1; }
    lua_State* co = lua_newthread(L);
    for (int i = argbase; i <= n; i++) lua_pushvalue(L, i);
    lua_xmove(L, co, n - argbase + 1);
    int ref = lua_ref(L, -1); lua_pop(L, 1);
    g_cos.push_back(SchedCo{ ref, now_sec() + delay, false, false, 0.0, false });
    lua_pushnil(L); return 1;
}
static int task_noop(lua_State* L) { (void)L; return 0; }
static int task_sync(lua_State* L) { return lua_gettop(L); }
static int warn_hook(lua_State* L) {
    int n = lua_gettop(L); fprintf(stderr, "[warn]");
    for (int i = 1; i <= n; i++) { size_t len = 0; const char* s = luaL_tolstring(L, i, &len); fprintf(stderr, " %.*s", (int)len, s ? s : "nil"); lua_pop(L, 1); }
    fprintf(stderr, "\n"); return 0;
}
static int tick_hook(lua_State* L) { lua_pushnumber(L, now_sec() - g_start); return 1; }
static int time_hook(lua_State* L) { lua_pushnumber(L, (double)time(0)); return 1; }
static int typeof_hook(lua_State* L) { lua_pushstring(L, luaL_typename(L, 1)); return 1; }
static int identity_hook(lua_State* L) { lua_pushvalue(L, 1); return 1; }
static int getgenv_hook(lua_State* L) { lua_pushvalue(L, LUA_GLOBALSINDEX); return 1; }
static int identity_multi_hook(lua_State* L) { return lua_gettop(L); }

static int loadstring_hook(lua_State* L) {
    size_t len = 0; const char* src = luaL_checklstring(L, 1, &len);
    const char* name = luaL_optstring(L, 2, "=loadstring");
    lua_CompileOptions o; memset(&o, 0, sizeof(o)); o.optimizationLevel = 1; o.debugLevel = 1;
    size_t bcsz = 0;
    char* bc = luau_compile(src, len, &o, &bcsz);
    if (!bc || bcsz == 0) { lua_pushnil(L); lua_pushstring(L, "loadstring: compile failed"); return 2; }
    int r = luau_load(L, name, bc, bcsz, 0);
    free(bc);
    if (r != 0) { lua_pushnil(L); lua_insert(L, -2); return 2; }
    return 1;
}
static void set_cfn(lua_State* L, const char* name, lua_CFunction fn) { lua_pushcclosure(L, fn, name, 0); lua_setglobal(L, name); }
static void install_executor_env(lua_State* L) {
    lua_newtable(L);
    lua_pushcclosure(L, task_wait, "wait", 0); lua_setfield(L, -2, "wait");
    lua_pushcclosure(L, task_spawn, "spawn", 0); lua_setfield(L, -2, "spawn");
    lua_pushcclosure(L, task_defer_delay, "defer", 0); lua_setfield(L, -2, "defer");
    lua_pushcclosure(L, task_defer_delay, "delay", 0); lua_setfield(L, -2, "delay");
    lua_pushcclosure(L, task_noop, "cancel", 0); lua_setfield(L, -2, "cancel");
    lua_pushcclosure(L, task_sync, "synchronize", 0); lua_setfield(L, -2, "synchronize");
    lua_pushcclosure(L, task_sync, "desynchronize", 0); lua_setfield(L, -2, "desynchronize");
    lua_setglobal(L, "task");
    set_cfn(L, "wait", task_wait);
    set_cfn(L, "spawn", task_spawn);
    set_cfn(L, "delay", task_defer_delay);
    set_cfn(L, "warn", warn_hook);
    set_cfn(L, "tick", tick_hook);
    set_cfn(L, "time", time_hook);
    set_cfn(L, "typeof", typeof_hook);
    set_cfn(L, "getgenv", getgenv_hook);
    set_cfn(L, "getrenv", getgenv_hook);
    set_cfn(L, "cloneref", identity_hook);
    set_cfn(L, "unpack", identity_multi_hook);
    set_cfn(L, "loadstring", loadstring_hook);
    set_cfn(L, "load", loadstring_hook);
}
static int run_scheduler(lua_State* T) {
    // T (main chunk thread) must be on g_L top; register it as main
    int ref = lua_ref(g_L, -1); lua_pop(g_L, 1);
    g_cos.push_back(SchedCo{ ref, 0.0, false, true, 0.0, false });
    int mainIdx = (int)g_cos.size() - 1;
    int rc = 0;
    for (;;) {
        // pick earliest ready (wake<=now) else earliest wake among alive
        int best = -1; double bestWake = 1e18;
        for (int i = 0; i < (int)g_cos.size(); i++) { if (g_cos[i].done) continue; if (g_cos[i].wake < bestWake) { bestWake = g_cos[i].wake; best = i; } }
        if (best < 0) break;
        double now = now_sec();
        if (bestWake > now) { double d = bestWake - now; if (d > 5.0) d = 5.0; usleep((useconds_t)(d * 1e6)); }
        if (g_timeout_ms > 0) { double el = (now_sec() - g_t0) * 1000.0; if (el > g_timeout_ms) { fprintf(stderr, "delta-exec: runtime error: wall-clock timeout exceeded (%.0f ms)\n", g_timeout_ms); rc = 7; break; } }
        SchedCo co = g_cos[best];
        g_cur = best;
        lua_getref(g_L, co.ref); // push thread
        lua_State* T2 = lua_tothread(g_L, -1); lua_pop(g_L, 1);
        int narg = 0;
        if (g_cos[best].hasret) { lua_pushnumber(T2, g_cos[best].retval); g_cos[best].hasret = false; narg = 1; }
        int status = lua_resume(T2, g_L, narg);
        g_cur = -1;
        if (status == LUA_OK) { g_cos[best].done = true; if (g_cos[best].main) { rc = 0; break; } }
        else if (status == LUA_YIELD) { /* keep scheduled with wake set by task.wait; clamp min */ if (g_cos[best].wake <= now_sec()) g_cos[best].wake = now_sec() + 0.001; }
        else { const char* e = lua_tostring(T2, -1); fprintf(stderr, "delta-exec: runtime error: %s\n", e ? e : "?"); rc = 7; if (g_cos[best].main) break; g_cos[best].done = true; }
    }
    return rc;
}


static size_t g_mem_used = 0, g_mem_limit = 0, g_mem_peak = 0;
static void* limited_alloc(void* ud, void* ptr, size_t osize, size_t nsize) {
    (void)ud;
    if (nsize == 0) { g_mem_used -= osize; free(ptr); return NULL; }
    if (g_mem_limit && g_mem_used - osize + nsize > g_mem_limit) return NULL;
    void* np = realloc(ptr, nsize);
    if (np) { g_mem_used = g_mem_used - osize + nsize; if (g_mem_used > g_mem_peak) g_mem_peak = g_mem_used; }
    return np;
}

int main(int argc, char** argv) {
    const char* engine = "/data/local/tmp/libzstd-orig.so";
    bool lift_only = false, show_lifted = false, sandbox = false; std::string chunkname = "=executor";
    std::string script;
    bool have_script = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--engine") && i + 1 < argc) engine = argv[++i];
        else if (!strcmp(argv[i], "--lift-only")) lift_only = true;
        else if (!strcmp(argv[i], "--show-lifted")) show_lifted = true;
        else if (!strcmp(argv[i], "--sandbox")) sandbox = true;
        else if (!strcmp(argv[i], "--max-steps") && i + 1 < argc) g_max_steps = strtoull(argv[++i], 0, 10);
        else if (!strcmp(argv[i], "--timeout-ms") && i + 1 < argc) g_timeout_ms = strtod(argv[++i], 0);
        else if (!strcmp(argv[i], "--memory-mb") && i + 1 < argc) g_mem_limit = (size_t)(strtod(argv[++i], 0) * 1024.0 * 1024.0);
        else if (!strcmp(argv[i], "--name") && i + 1 < argc) chunkname = std::string("=") + argv[++i];
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { fprintf(stderr, "usage: delta-exec [--lift-only] [--show-lifted] [--sandbox] [--max-steps N] [--timeout-ms MS] [--name CHUNK] [--engine PATH] <script|-> | --eval code\n"); return 0; }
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

    lua_State* L = g_mem_limit ? lua_newstate(limited_alloc, NULL) : luaL_newstate();
    if (!L) { fprintf(stderr, "delta-exec: luaL_newstate failed\n"); free(bc); return 5; }
    luaL_openlibs(L);
    lua_pushcclosure(L, print_hook, "print", 0);
    lua_setglobal(L, "print");
    install_executor_env(L);
    if (sandbox) {
        const char* drop[] = {"io", "os", "package", "debug", "dofile", "loadfile", "require", 0};
        for (int i = 0; drop[i]; i++) { lua_pushnil(L); lua_setglobal(L, drop[i]); }
        luaL_sandbox(L);
    }
    lua_callbacks(L)->interrupt = interrupt_cb;
    g_t0 = now_sec();
    int lr = luau_load(L, chunkname.c_str(), bc, bcsz, 0);
    free(bc);
    if (lr != 0) { fprintf(stderr, "delta-exec: luau_load failed: %s\n", lua_tostring(L, -1)); lua_close(L); return 6; }
    // run main chunk inside a coroutine thread driven by cooperative scheduler
    lua_State* T = lua_newthread(L);
    lua_pushvalue(L, -2);
    lua_remove(L, -3);
    lua_xmove(L, T, 1);
    g_L = L;
    int rc = run_scheduler(T);
    if (g_mem_limit) fprintf(stderr, "[delta-exec] memory peak=%zu KB limit=%zu KB\n", g_mem_peak/1024, g_mem_limit/1024);
    lua_close(L);
    fwrite(g_output.data(), 1, g_output.size(), stdout);
    fflush(stdout);
    return rc;
}