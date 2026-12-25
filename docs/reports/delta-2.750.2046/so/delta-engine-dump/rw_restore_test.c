#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <link.h>
static unsigned long long g_base=0;
static int cb(struct dl_phdr_info*info,size_t size,void*data){
  if(strstr(info->dlpi_name,"libzstd-recon")||strstr(info->dlpi_name,"libzstd-inert")){ g_base=info->dlpi_addr; printf("PHDR base=%p name=%s\n",(void*)info->dlpi_addr,info->dlpi_name); }
  return 0;
}
int main(int argc,char**argv){
  const char*path=argc>1?argv[1]:"/data/local/tmp/libzstd-runtime-inert2.so";
  const char*rwpath=argc>2?argv[2]:"/data/local/tmp/rw_0.bin";
  printf("dlopen %s\n",path); fflush(stdout);
  void*h=dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!h){printf("dlopen FAILED: %s\n",dlerror()); return 1;}
  printf("dlopen OK handle=%p JNI_OnLoad=%p zstd=%p\n",h,dlsym(h,"JNI_OnLoad"),dlsym(h,"Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_freeDStreamNative")); fflush(stdout);
  dl_iterate_phdr(cb,0);
  if(!g_base) g_base=(unsigned long long)dlopen(path,RTLD_NOW|RTLD_NOLOAD);
  // read rw dump
  FILE*f=fopen(rwpath,"rb"); if(!f){printf("rw open fail %s\n",rwpath);return 2;}
  fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET);
  unsigned char*buf=malloc(n); fread(buf,1,n,f); fclose(f); printf("rw file %ld bytes\n",n);
  unsigned long long va=g_base+0x1205000ULL;
  unsigned long long pg=va & ~0xfffULL; unsigned long long len=(0x1205000UL+n+0xfff)&~0xfffULL;
  printf("base=%p va=%p\n",(void*)g_base,(void*)va);
  int pr=mprotect((void*)(va&~0xfffULL),((0x1205000UL+n+0xfff)/4096)*4096,PROT_READ|PROT_WRITE); printf("mprotect=%d\n",pr); if(pr) perror("mprotect");
  memcpy((void*)va,buf,n); printf("rw copied. word@ed9dd4=%08x\n",*(unsigned int*)(g_base+0xed9dd4ULL)); fflush(stdout);
  // restore RX cell to R-X
  mprotect((void*)(va&~0xfffULL),((0x1205000UL+n+0xfff)/4096)*4096,PROT_READ);
  printf("state restored (constructors skipped)\n");
  return 0;
}