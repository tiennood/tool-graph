#include <stdio.h>
#include <dlfcn.h>
#include <string.h>
#include <link.h>
#include "FalsoJNI.h"
static unsigned long long g_base=0;
static int cb(struct dl_phdr_info*info,size_t s,void*d){ if(strstr(info->dlpi_name,"libzstd-inert2")) g_base=info->dlpi_addr; return 0; }
typedef jint (*JNI_OnLoad_t)(JavaVM*, void*);
int main(){
  printf("FalsoJNI harness start\n"); fflush(stdout);
  jni_init();
  printf("jni_init done jvm=%p jni=%p\n",&jvm,&jni); fflush(stdout);
  void*h=dlopen("/data/local/tmp/libzstd-inert2.so",RTLD_NOW|RTLD_LOCAL);
  if(!h){ printf("dlopen FAILED: %s\n",dlerror()); return 1; }
  dl_iterate_phdr(cb,0); printf("base=%p\n",(void*)g_base); fflush(stdout);
  JNI_OnLoad_t fn=(JNI_OnLoad_t)(g_base+0x11759fcULL);
  printf("calling JNI_OnLoad at %p ...\n",fn); fflush(stdout);
  jint ver=fn(&jvm,0);
  printf("JNI_OnLoad returned 0x%x\n",ver); fflush(stdout);
  // give constructors a chance? call first constructor manually
  printf("calling ctor0 at base+0x114e058\n"); fflush(stdout);
  void(*ctor)(void)=(void(*)(void))(g_base+0x114e058ULL);
  ctor();
  printf("ctor0 returned OK!\n"); fflush(stdout);
  return 0;
}
