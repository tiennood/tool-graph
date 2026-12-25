#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <signal.h>
#include <ucontext.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#ifndef __USE_GNU
#define __USE_GNU
#endif
static void handler(int sig, siginfo_t *si, void *uc){
  ucontext_t *u=(ucontext_t*)uc; unsigned long pc=0;
#if defined(__aarch64__)
  pc=(unsigned long)u->uc_mcontext.pc;
#endif
  Dl_info info; memset(&info,0,sizeof(info));
  int ok=dladdr((void*)pc,&info);
  unsigned int word=0; if(pc) word=*(volatile unsigned int*)pc; fprintf(stderr,"SIGNAL %d si_code=%d fault_addr=%p pc=0x%lx word=0x%08x dladdr=%d fname=%s sname=%s fbase=%p offset=0x%lx\n",sig,si->si_code,si->si_addr,pc,word,ok,info.dli_fname?info.dli_fname:"",info.dli_sname?info.dli_sname:"",info.dli_fbase, pc-(unsigned long)info.dli_fbase);
  if(ok && info.dli_saddr) fprintf(stderr,"  symbol=%s symaddr=%p symoff=%ld\n",info.dli_sname?info.dli_sname:"",info.dli_saddr, pc-(unsigned long)info.dli_saddr);
  fflush(stderr); _exit(128+sig);
}
int main(int argc,char**argv){
  struct sigaction sa={0}; sa.sa_sigaction=handler; sa.sa_flags=SA_SIGINFO; sigemptyset(&sa.sa_mask);
  sigaction(SIGILL,&sa,0); sigaction(SIGSEGV,&sa,0); sigaction(SIGBUS,&sa,0); sigaction(SIGTRAP,&sa,0);
  const char*path=argc>1?argv[1]:"/data/local/tmp/libzstd-runtime-reconstructed.so";
  printf("dlopen %s\n",path); fflush(stdout);
  void*h=dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!h){printf("dlopen FAILED: %s\n",dlerror()); return 1;}
  printf("dlopen OK handle=%p JNI_OnLoad=%p\n",h,dlsym(h,"JNI_OnLoad")); fflush(stdout);
  return 0;
}
