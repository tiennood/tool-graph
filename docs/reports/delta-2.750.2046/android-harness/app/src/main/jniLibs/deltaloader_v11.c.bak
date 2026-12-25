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

static char g_log[120000];
static int g_len = 0;
static void emit(const char *s) { int n = strlen(s); if (g_len + n < (int)sizeof(g_log) - 1) { memcpy(g_log + g_len, s, n); g_len += n; } }
#define LOG(...) do { char tmp[1024]; snprintf(tmp, sizeof(tmp), __VA_ARGS__); emit(tmp); } while (0)
static unsigned long long g_base=0;
static int cb(struct dl_phdr_info*i,size_t s,void*d){ if(strstr(i->dlpi_name,"libzstd-orig")) g_base=i->dlpi_addr; return 0; }
static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_in_call=0; static volatile int g_sig=0; static volatile unsigned long long g_fault=0;
static void sigh(int sig, siginfo_t *si, void *uc) { if (g_in_call) { g_sig=sig; g_fault=(unsigned long long)si->si_addr; g_in_call=0; siglongjmp(g_jmp,1);} _exit(128+sig); }

JNIEXPORT jstring JNICALL Java_com_glue_deltaloader_MainActivity_loadEngine(JNIEnv *env, jclass cls, jstring libPath, jstring rwPath) {
    g_log[0]=0; g_len=0;
    const char *path=(*env)->GetStringUTFChars(env,libPath,0);
    (*env)->GetStringUTFChars(env,rwPath,0);
    static char altstack[SIGSTKSZ*4]; stack_t ss={.ss_sp=altstack,.ss_size=sizeof(altstack)}; sigaltstack(&ss,0);
    struct sigaction sa; memset(&sa,0,sizeof(sa)); sa.sa_sigaction=sigh; sa.sa_flags=SA_SIGINFO|SA_ONSTACK; sigemptyset(&sa.sa_mask);
    sigaction(SIGILL,&sa,0); sigaction(SIGSEGV,&sa,0); sigaction(SIGBUS,&sa,0); sigaction(SIGABRT,&sa,0); sigaction(SIGFPE,&sa,0);

    void *h=dlopen(path, RTLD_NOW|RTLD_LOCAL);
    if(!h){ LOG("dlopen FAILED: %s\n", dlerror()); goto out; }
    dl_iterate_phdr(cb,0);
    LOG("engine base=0x%llx\n", g_base);
    LOG("init_array nonzero: %d\n", ({ int c=0; for(int i=0;i<750;i++) if(*(unsigned long long*)(g_base+0x1200f38ULL+i*8)) c++; c; }));

    // 1) zero-arg JNI functions returning jint/jlong
    { typedef jlong (*F)(JNIEnv*,jclass);
      const char *names[] = {"Java_com_github_luben_zstd_Zstd_magicNumber","Java_com_github_luben_zstd_Zstd_errNoError","Java_com_github_luben_zstd_Zstd_maxCompressionLevel"};
      for(int i=0;i<3;i++){ void *p=dlsym(h,names[i]); if(!p){LOG("dlsym %s NULL\n",names[i]);continue;}
        if(sigsetjmp(g_jmp,1)==0){ g_in_call=1; jlong r=((F)p)(env,cls); g_in_call=0; LOG("%s() = %lld (0x%llx)\n", names[i], (long long)r, (unsigned long long)r); }
        else { LOG("%s FAULT sig=%d\n", names[i], g_sig); } } }

    // 2) jstring builder: Zstd_getErrorName(env, cls, int code) -> jstring
    { typedef jstring (*F)(JNIEnv*,jclass,jint); void *p=dlsym(h,"Java_com_github_luben_zstd_Zstd_getErrorName");
      if(p){ if(sigsetjmp(g_jmp,1)==0){ g_in_call=1; jstring js=((F)p)(env,cls,(jint)1); g_in_call=0;
          if(js){ const char *s=(*env)->GetStringUTFChars(env,js,0); LOG("getErrorName(1)=\"%s\"\n", s?s:"(null)"); if(s) (*env)->ReleaseStringUTFChars(env,js,s); }
          else LOG("getErrorName returned NULL\n"); }
        else LOG("getErrorName FAULT sig=%d\n", g_sig); } }

    // 3) compression bound: Zstd_compressBound(env, cls, size_t srcSize) -> size_t
    { typedef jlong (*F)(JNIEnv*,jclass,jlong); void *p=dlsym(h,"Java_com_github_luben_zstd_Zstd_compressBound");
      if(p){ if(sigsetjmp(g_jmp,1)==0){ g_in_call=1; jlong r=((F)p)(env,cls,(jlong)1024); g_in_call=0; LOG("compressBound(1024)=%lld\n",(long long)r); }
        else LOG("compressBound FAULT sig=%d\n", g_sig); } }

    // 4) real compress round-trip via Zstd_compressByteArray? check symbol
    { void *p=dlsym(h,"Java_com_github_luben_zstd_Zstd_compressByteArray"); LOG("dlsym Zstd_compressByteArray=%p\n",p); }
    out:
    (*env)->ReleaseStringUTFChars(env,libPath,path);
    return (*env)->NewStringUTF(env,g_log);
}
