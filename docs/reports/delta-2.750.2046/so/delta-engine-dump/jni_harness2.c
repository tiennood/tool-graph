#define _GNU_SOURCE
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
static void h(int sig,siginfo_t*si,void*uc){ ucontext_t*u=uc; unsigned long pc=u->uc_mcontext.pc; Dl_info di; dladdr((void*)pc,&di); fprintf(stderr,"SIG %d pc=0x%lx off=0x%lx fname=%s lr=0x%llx sp=0x%llx x0=0x%llx\n",sig,pc,pc-(unsigned long)di.dli_fbase,di.dli_fname?di.dli_fname:"",u->uc_mcontext.regs[30],u->uc_mcontext.sp,u->uc_mcontext.regs[0]); _exit(139); }
int main(){
  struct sigaction sa={0}; sa.sa_sigaction=h; sa.sa_flags=SA_SIGINFO; sigaction(SIGSEGV,&sa,0); sigaction(SIGILL,&sa,0); sigaction(SIGABRT,&sa,0);
  jni_init(); void*hl=dlopen("/data/local/tmp/libzstd-inert2.so",RTLD_NOW|RTLD_LOCAL); if(!hl){printf("dl err %s\n",dlerror());return 1;} dl_iterate_phdr(cb,0);
  printf("base=%p jvm=%p jni=%p\n",(void*)g_base,&jvm,&jni); fflush(stdout);
  typedef jint(*F)(JavaVM*,void*); F fn=(F)(g_base+0x11759fcULL);
  printf("call JNI_OnLoad\n"); fflush(stdout); jint v=fn(&jvm,0); printf("ret=%x\n",v); fflush(stdout); return 0;
}