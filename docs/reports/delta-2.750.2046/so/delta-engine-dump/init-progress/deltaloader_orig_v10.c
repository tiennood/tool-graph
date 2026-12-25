#include <jni.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <time.h>
#include <fcntl.h>

static char g_log[120000];
static int g_len = 0;
static void emit(const char *s) { int n = strlen(s); if (g_len + n < (int)sizeof(g_log) - 1) { memcpy(g_log + g_len, s, n); g_len += n; } }
#define LOG(...) do { char tmp[1024]; snprintf(tmp, sizeof(tmp), __VA_ARGS__); emit(tmp); } while (0)

static unsigned long long g_base=0;
static int cb(struct dl_phdr_info*i,size_t s,void*d){ if(strstr(i->dlpi_name,"libzstd-orig")) g_base=i->dlpi_addr; return 0; }
static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_in_call = 0;
static volatile int g_sig = 0;
static volatile unsigned long long g_fault = 0;
static void sigh(int sig, siginfo_t *si, void *uc) {
    if (g_in_call) { g_sig = sig; g_fault = (unsigned long long)si->si_addr; g_in_call = 0; siglongjmp(g_jmp, 1); }
    _exit(128 + sig);
}

JNIEXPORT jstring JNICALL Java_com_glue_deltaloader_MainActivity_loadEngine(JNIEnv *env, jclass cls, jstring libPath, jstring rwPath) {
    g_log[0] = 0; g_len = 0;
    const char *path = (*env)->GetStringUTFChars(env, libPath, 0);
    const char *rw = (*env)->GetStringUTFChars(env, rwPath, 0);
    static char altstack[SIGSTKSZ * 4];
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof(altstack), .ss_flags = 0 };
    sigaltstack(&ss, 0);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigh; sa.sa_flags = SA_SIGINFO | SA_ONSTACK; sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, 0); sigaction(SIGSEGV, &sa, 0); sigaction(SIGBUS, &sa, 0);
    sigaction(SIGABRT, &sa, 0); sigaction(SIGFPE, &sa, 0);

    LOG("== deltaloader v10 orig-packed pid=%d\n", getpid());
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) { LOG("dlopen FAILED: %s\n", dlerror()); goto out; }
    dl_iterate_phdr(cb, 0);
    LOG("dlopen OK base=0x%llx\n", g_base);
    int nz = 0, nz_ok = 0;
    for (int i = 0; i < 750; i++) {
        unsigned long long p = *(unsigned long long *)(g_base + 0x1200f38ULL + i * 8);
        if (p) nz++;
        if (p >= g_base + 0x614000ULL && p < g_base + 0x1178000ULL) nz_ok++;
    }
    LOG("init_array nonzero=%d in_rx=%d\n", nz, nz_ok);
    LOG("seed@1249618=%016llx word@ed9dd4=%08x word@614000=%08x\n",
        *(unsigned long long *)(g_base + 0x1249618ULL), *(unsigned int *)(g_base + 0xed9dd4ULL), *(unsigned int *)(g_base + 0x614000ULL));
    // find BSS FFlag string area
    LOG("bss@1248f00=%.20s\n", (char *)(g_base + 0x1248f00ULL));
    void *p1 = dlsym(h, "JNI_OnLoad"); LOG("dlsym JNI_OnLoad=%p\n", p1);
    void *p2 = dlsym(h, "Java_com_github_luben_zstd_Zstd_isError"); LOG("dlsym Zstd_isError=%p\n", p2);
    // call Zstd_isError(env, cls, jlong) via obtained pointer
    { typedef jboolean (*F)(JNIEnv*, jclass, jlong);
      if (sigsetjmp(g_jmp,1)==0) { g_in_call=1; jboolean r=((F)p2)(env, cls, (jlong)1); g_in_call=0; LOG("Zstd_isError(1)=%d\n", (int)r); }
      else LOG("Zstd_isError FAULT sig=%d fault=0x%llx\n", g_sig, g_fault); }
    out:
    (*env)->ReleaseStringUTFChars(env, libPath, path);
    (*env)->ReleaseStringUTFChars(env, rwPath, rw);
    return (*env)->NewStringUTF(env, g_log);
}
