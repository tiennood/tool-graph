#include <dlfcn.h>
#include <stdio.h>
int main(int argc,char**argv){
  const char*path=argc>1?argv[1]:"/data/local/tmp/libzstd-runtime-reconstructed.so";
  printf("dlopen %s\n",path);
  void*h=dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!h){printf("dlopen FAILED: %s\n",dlerror()); return 1;}
  printf("dlopen OK handle=%p\n",h);
  void*fn=dlsym(h,"JNI_OnLoad"); printf("JNI_OnLoad=%p\n",fn);
  void*z=dlsym(h,"Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_freeDStreamNative"); printf("zstd JNI=%p\n",z);
  return 0;
}