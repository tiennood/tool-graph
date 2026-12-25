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

static char g_log[120000]; static int g_len=0;
static void emit(const char *s){int n=strlen(s); if(g_len+n<(int)sizeof(g_log)-1){memcpy(g_log+g_len,s,n);g_len+=n;}}
#define LOG(...) do{char tmp[1200];snprintf(tmp,sizeof(tmp),__VA_ARGS__);emit(tmp);}while(0)
static unsigned long long g_base=0;
static int cb(struct dl_phdr_info*i,size_t s,void*d){ if(strstr(i->dlpi_name,"libzstd-orig")) g_base=i->dlpi_addr; return 0; }
static sigjmp_buf g_jmp; static volatile sig_atomic_t g_in=0; static volatile int g_sig=0;
static void sigh(int sig, siginfo_t*si, void*uc){ if(g_in){g_sig=sig;g_in=0;siglongjmp(g_jmp,1);} _exit(128+sig); }

// compiled: local x = 1 + 2 print(x)  (Luau 0.751 -O2, 70 bytes)
static const unsigned char bc1[] = {0x0E,0x03,0x01,0x05,0x70,0x72,0x69,0x6E,0x74,0x00,0x01,0x39,0x02,0x00,0x00,0x01,0x0A,0x00,0x06,0x41,0x00,0x00,0x00,0x0C,0x00,0x01,0x00,0x00,0x00,0x00,0x40,0x04,0x01,0x03,0x00,0x15,0x00,0x02,0x01,0x16,0x00,0x01,0x00,0x02,0x03,0x01,0x04,0x00,0x00,0x00,0x40,0x00,0x01,0x00,0x01,0x18,0x00,0x00,0x00,0x00,0x00,0x01,0x01,0x00,0x00,0x00,0x00,0x00,0x05,0x00};

JNIEXPORT jstring JNICALL Java_com_glue_deltaloader_MainActivity_loadEngine(JNIEnv *env, jclass cls, jstring libPath, jstring rwPath) {
    g_log[0]=0; g_len=0;
    const char *path=(*env)->GetStringUTFChars(env,libPath,0);
    static char altstack[SIGSTKSZ*4]; stack_t ss={.ss_sp=altstack,.ss_size=sizeof(altstack)}; sigaltstack(&ss,0);
    struct sigaction sa; memset(&sa,0,sizeof(sa)); sa.sa_sigaction=sigh; sa.sa_flags=SA_SIGINFO|SA_ONSTACK; sigemptyset(&sa.sa_mask);
    sigaction(SIGILL,&sa,0); sigaction(SIGSEGV,&sa,0); sigaction(SIGBUS,&sa,0); sigaction(SIGABRT,&sa,0); sigaction(SIGFPE,&sa,0);
    void *h=dlopen(path, RTLD_NOW|RTLD_LOCAL);
    if(!h){ LOG("dlopen FAILED: %s\n", dlerror()); goto out; }
    dl_iterate_phdr(cb,0);
    LOG("engine base=0x%llx\n", g_base);
    // call luau-lifter: String lift_lua(const u8* bc, size_t len, u32 mode, u32 flags) returning 24-byte Rust String (ptr,len,cap)
    {
        typedef struct { const char *ptr; uint64_t len; } Str16;
        typedef Str16 (*LiftFn)(const unsigned char*, uint64_t, uint32_t, uint32_t);
        LiftFn lift=(LiftFn)(g_base+0xee1a98ULL);
        if(sigsetjmp(g_jmp,1)==0){
            g_in=1;
            Str16 s=lift(bc1, sizeof(bc1), 1, 0);
            g_in=0;
            LOG("lift returned ptr=%p len=%llu\n", s.ptr, (unsigned long long)s.len);
            if(s.ptr && s.len>0 && s.len<4096){ char hex[1024]; uint64_t n=s.len<200?s.len:200; for(uint64_t i=0;i<n;i++) snprintf(hex+i*3,4,"%02x ",(unsigned char)s.ptr[i]); hex[n*3]=0; LOG("LIFTED[%llu] hex: %s\n", (unsigned long long)s.len, hex); }
        } else LOG("lift FAULT sig=%d\n", g_sig);
    }
    out:
    (*env)->ReleaseStringUTFChars(env,libPath,path);
    return (*env)->NewStringUTF(env,g_log);
}
