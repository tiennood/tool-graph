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

    LOG("== deltaloader v9 orig-packed pid=%d\n", getpid());
    void *h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!h) { LOG("dlopen FAILED: %s\n", dlerror()); goto out; }
    dl_iterate_phdr(cb, 0);
    LOG("dlopen OK base=0x%llx\n", g_base);
    // Check whether the constructor ran + unpacked rx region: word@base+0xed9dd4 should be valid adrp d0001b88 if unpacked in place; on disk at that offset is packed data.
    LOG("entries: ed9dd4=0x%08x  rx_head=%08x %08x %08x %08x\n", *(unsigned int *)(g_base+0xed9dd4ULL),
        *(unsigned int *)(g_base+0x614000ULL), *(unsigned int *)(g_base+0x614004ULL), *(unsigned int *)(g_base+0x614008ULL), *(unsigned int *)(g_base+0x61400cULL));
    // Compare memory at init_array region: does it contain relocated ptrs?
    LOG("init_array[0..3]=%016llx %016llx %016llx %016llx\n",
        *(unsigned long long *)(g_base+0x1200f38ULL), *(unsigned long long *)(g_base+0x1200f40ULL), *(unsigned long long *)(g_base+0x1200f48ULL), *(unsigned long long *)(g_base+0x1200f50ULL));
    void *p1 = dlsym(h, "JNI_OnLoad");
    LOG("dlsym JNI_OnLoad=%p\n", p1);
    typedef int (*FN)(void);
    // probe: call zstd ctx-create path if code at 0x102a56c is unpacked code
    { int r=-1;
      if (sigsetjmp(g_jmp,1)==0) { g_in_call=1; r=((FN)(g_base+0x102a56cULL))(); g_in_call=0; LOG("probe 0x102a56c ret=0x%x\n", r); }
      else LOG("probe 0x102a56c FAULT sig=%d fault=0x%llx\n", g_sig, g_fault); }
out:
    (*env)->ReleaseStringUTFChars(env, libPath, path);
    (*env)->ReleaseStringUTFChars(env, rwPath, rw);
    return (*env)->NewStringUTF(env, g_log);
}
