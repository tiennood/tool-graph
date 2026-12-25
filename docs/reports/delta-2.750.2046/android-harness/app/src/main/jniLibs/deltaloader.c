#include <jni.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <time.h>
#include <errno.h>
#include "init_array_offsets.h"

static unsigned long long g_base = 0;
static int cb(struct dl_phdr_info *i, size_t s, void *d) {
    if (strstr(i->dlpi_name, "libzstd-inert2")) g_base = i->dlpi_addr;
    return 0;
}
static char g_log[120000];
static int g_len = 0;
static int g_fd = -1;
static void emit(const char *s) {
    int n = strlen(s);
    if (g_len + n < (int)sizeof(g_log) - 1) { memcpy(g_log + g_len, s, n); g_len += n; }
    if (g_fd >= 0) write(g_fd, s, n);
}
#define LOG(...) do { char tmp[1024]; snprintf(tmp, sizeof(tmp), __VA_ARGS__); emit(tmp); } while (0)

static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_in_call = 0;
static volatile int g_sig = 0;
static volatile unsigned long long g_fault = 0;
static void sigh(int sig, siginfo_t *si, void *uc) {
    if (g_in_call) {
        g_sig = sig; g_fault = (unsigned long long)si->si_addr;
        g_in_call = 0;
        siglongjmp(g_jmp, 1);
    }
    _exit(128 + sig);
}

JNIEXPORT jstring JNICALL Java_com_glue_deltaloader_MainActivity_loadEngine(JNIEnv *env, jclass cls, jstring libPath, jstring rwPath) {
    g_log[0] = 0; g_len = 0;
    const char *path = (*env)->GetStringUTFChars(env, libPath, 0);
    const char *rw = (*env)->GetStringUTFChars(env, rwPath, 0);
    const char *logpath = (*env)->GetStringUTFChars(env, cls ? NULL : NULL, 0);
    // write log into app files dir via path passed by Java: rwPath's dir is nativeLibraryDir (read-only), so use /data/local/tmp fallback only if permitted; instead logcat-only return string
    (void)logpath;

    static char altstack[SIGSTKSZ * 4];
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof(altstack), .ss_flags = 0 };
    sigaltstack(&ss, 0);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigh; sa.sa_flags = SA_SIGINFO | SA_ONSTACK; sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, 0); sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0);
    sigaction(SIGABRT, &sa, 0); sigaction(SIGFPE, &sa, 0);

    LOG("== deltaloader v3 pid=%d rw=%s\n", getpid(), rw);
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) { LOG("dlopen FAILED: %s\n", dlerror()); (*env)->ReleaseStringUTFChars(env, libPath, path); (*env)->ReleaseStringUTFChars(env, rwPath, rw); return (*env)->NewStringUTF(env, g_log); }
    dl_iterate_phdr(cb, 0);
    LOG("dlopen OK handle=%p base=0x%llx\n", h, g_base);
    LOG("word@ed9dd4 before=0x%08x seed@1249618=%016llx\n", *(unsigned int *)(g_base + 0xed9dd4ULL), *(unsigned long long *)(g_base + 0x1249618ULL));

    // restore full rw region (0x1205000..0x123f000 incl. bss tail to 0x124e000)
    FILE *f = fopen(rw, "rb");
    if (f) {
        fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
        unsigned char *buf = malloc(n); fread(buf, 1, n, f); fclose(f);
        unsigned long long va = g_base + 0x1205000ULL;
        long pages = (n + 0xfff) / 4096 * 4096;
        int pr = mprotect((void *)va, pages, PROT_READ | PROT_WRITE);
        LOG("rw mprotect=%d errno_ok=%d\n", pr, pr == 0);
        unsigned long long oldbase = 0x72620c0000ULL;
        unsigned long long delta = g_base - oldbase;
        int rebased = 0;
        for (long o = 0; o + 8 <= n; o += 8) {
            unsigned long long v = *(unsigned long long *)(buf + o);
            if (v >= oldbase && v < oldbase + 0x1240000ULL) {
                *(unsigned long long *)(buf + o) = v + delta;
                rebased++;
            }
        }
        memcpy((void *)va, buf, n);
        LOG("rw restored %ld bytes rebased=%d delta=0x%llx\n", n, rebased, delta);
        free(buf);
    } else LOG("rw open failed\n");

    int ok = 0, fail = 0, firstfail = -1;
    for (int i = 0; i < G_CTOR_COUNT; i++) {
        if (sigsetjmp(g_jmp, 1) == 0) {
            g_in_call = 1; g_sig = 0; g_fault = 0;
            void (*ctor)(void) = (void (*)(void))(g_base + (unsigned long long)g_ctors[i]);
            ctor();
            g_in_call = 0;
            ok++;
            if ((i % 100) == 0) LOG("ctor %d @0x%x ok\n", i, g_ctors[i]);
        } else {
            int s = g_sig; unsigned long long fl = g_fault;
            LOG("CTOR %d @0x%x FAULT sig=%d fault=0x%llx (off=0x%llx)\n", i, g_ctors[i], s, fl, fl - g_base);
            fail++;
            if (firstfail < 0) firstfail = i;
            if (fail > 20) break;
            // resume with next constructor
        }
    }
    LOG("DONE ok=%d fail=%d firstfail=%d\n", ok, fail, firstfail);
    LOG("word@ed9dd4 after=0x%08x\n", *(unsigned int *)(g_base + 0xed9dd4ULL));
    // post-ctor probe: call backend Zstd_isError path (wrapper at module+0x1172c3c -> backend+0x102a56c)
    {
        typedef int (*FN)(void);
        FN getCtx = (FN)(g_base + 0x102a56cULL);
        int r = -1;
        if (sigsetjmp(g_jmp, 1) == 0) { g_in_call = 1; r = getCtx(); g_in_call = 0; LOG("probe fn 0x102a56c ret=0x%x\n", r); }
        else { LOG("probe fn 0x102a56c FAULT sig=%d fault=0x%llx\n", g_sig, g_fault); }
    }
    // post-ctor probes: can linker resolve symbols now? and are known backend tables sane?
    void *p1 = dlsym(h, "JNI_OnLoad"); LOG("dlsym JNI_OnLoad=%p\n", p1);
    void *p2 = dlsym(h, "Java_com_github_luben_zstd_ZstdCompressCtx_nativeSetLevel"); LOG("dlsym zstd native=%p\n", p2);
    void *p3 = dlopen("libzstd-inert2.so", RTLD_NOW | RTLD_NOLOAD); LOG("dlopen NOLOAD=%p (h=%p)\n", p3, h);
    // use dladdr to locate module via handle: try dlinfo-like via dl_iterate_phdr for symbol names isn't needed
    LOG("probe done\n");
    // check bytes at JNI export function (zstd native) still intact
    LOG("word@ed9dd4 final=0x%08x seed=%016llx\n", *(unsigned int *)(g_base + 0xed9dd4ULL), *(unsigned long long *)(g_base + 0x1249618ULL));
    (*env)->ReleaseStringUTFChars(env, libPath, path);
    (*env)->ReleaseStringUTFChars(env, rwPath, rw);
    return (*env)->NewStringUTF(env, g_log);
}

