#include <stdio.h>
#include <dlfcn.h>
#include <string.h>
#include <link.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
#include "FalsoJNI.h"
static unsigned long long g_base=0;
static int cb(struct dl_phdr_info*i,size_t s,void*d){ if(strstr(i->dlpi_name,"libzstd-inert2")) g_base=i->dlpi_addr; return 0; }
static void h(int sig,siginfo_t*si,void*uc){ ucontext_t*u=uc; unsigned long pc=u->uc_mcontext.pc; Dl_info di; dladdr((void*)pc,&di); fprintf(stderr,"SIG %d pc=0x%lx off=0x%lx fname=%s lr=0x%llx\n",sig,pc,pc-(unsigned long)di.dli_fbase,di.dli_fname?di.dli_fname:"",u->uc_mcontext.regs[30]); _exit(139); }
int main(){
  struct sigaction sa={0}; sa.sa_sigaction=h; sa.sa_flags=SA_SIGINFO; sigaction(SIGSEGV,&sa,0); sigaction(SIGILL,&sa,0); sigaction(SIGABRT,&sa,0);
  jni_init(); void*hl=dlopen("/data/local/tmp/libzstd-inert2.so",RTLD_NOW|RTLD_LOCAL); if(!hl){printf("dl err %s\n",dlerror());return 1;} dl_iterate_phdr(cb,0);
  printf("base=%p jvmptr=%p jniptr=%p\n",(void*)g_base,(void*)&jvm,(void*)&jni); fflush(stdout);
  typedef jint(*F)(void*,void*); F fn=(F)(g_base+0x11759fcULL);
  printf("call with &jni\n"); fflush(stdout); jint v=fn((void*)&jni,0); printf("JNI_OnLoad ret=%x\n",v); fflush(stdout);
  printf("calling ctor0...\n"); fflush(stdout);
  void(*ctor)(void)=(void(*)(void))(g_base+0x114e058ULL); ctor(); printf("ctor0 OK\n"); fflush(stdout);
  return 0;
}