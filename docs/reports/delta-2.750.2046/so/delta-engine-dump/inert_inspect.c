#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <link.h>
static unsigned long long g_base=0;
static int cb(struct dl_phdr_info*info,size_t size,void*data){ if(strstr(info->dlpi_name,"libzstd-inert2")){ g_base=info->dlpi_addr; } return 0; }
int main(){
  void*h=dlopen("/data/local/tmp/libzstd-inert2.so",RTLD_NOW|RTLD_LOCAL);
  if(!h){printf("dlopen FAILED: %s\n",dlerror()); return 1;}
  dl_iterate_phdr(cb,0);
  printf("base=%p\n",(void*)g_base);
  void*fn=(void*)(g_base+0x114e058ULL);
  printf("ctor0=%p bytes=%08x %08x\n",fn,*(unsigned int*)fn,*(unsigned int*)(fn+4)); fflush(stdout);
  // call JNI_OnLoad-like? no. print symbols via dlsym err
  dlerror(); void*s=dlsym(h,"JNI_OnLoad"); printf("dlsym JNI=%p err=%s\n",s,dlerror());
  void*s2=dlsym(h,"Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_freeDStreamNative"); printf("dlsym zstd=%p err=%s\n",s2,dlerror());
  fflush(stdout); return 0;
}