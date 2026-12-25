#include <jni.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
static unsigned long long g_base=0;
static int cb(struct dl_phdr_info*i,size_t s,void*d){ if(strstr(i->dlpi_name,"libzstd-inert2")) g_base=i->dlpi_addr; return 0; }
static char g_log[16384];
#define LOG(...) do{ char tmp[1024]; snprintf(tmp,sizeof(tmp),__VA_ARGS__); strncat(g_log,tmp,sizeof(g_log)-strlen(g_log)-1); }while(0)
JNIEXPORT jstring JNICALL Java_com_glue_deltaloader_MainActivity_loadEngine(JNIEnv *env, jclass cls, jstring libPath, jstring rwPath){
  g_log[0]=0;
  const char*path=(*env)->GetStringUTFChars(env,libPath,0);
  const char*rw=(*env)->GetStringUTFChars(env,rwPath,0);
  LOG("loadEngine env=%p lib=%s rw=%s\n",env,path,rw);
  void*h=dlopen(path,RTLD_NOW|RTLD_LOCAL);
  if(!h){ LOG("dlopen FAILED: %s\n",dlerror()); (*env)->ReleaseStringUTFChars(env,libPath,path); (*env)->ReleaseStringUTFChars(env,rwPath,rw); return (*env)->NewStringUTF(env,g_log); }
  LOG("dlopen OK handle=%p\n",h);
  dl_iterate_phdr(cb,0);
  LOG("base=%p\n",(void*)g_base);
  JavaVM*vm=NULL; (*env)->GetJavaVM(env,&vm); LOG("JavaVM=%p\n",vm); typedef jint(*F)(void*,void*); F fn=(F)(g_base+0x11759fcULL);
  LOG("calling JNI_OnLoad at %p with real JavaVM*\n",fn);
  jint v=fn((void*)vm,0);
  LOG("JNI_OnLoad ret=0x%x (%d)\n",v,(int)v);
  // copy rw snapshot into mapped base+0x1205000 (make writable)
  FILE*f=fopen(rw,"rb");
  if(f){ fseek(f,0,SEEK_END); long n=ftell(f); fseek(f,0,SEEK_SET); unsigned char*buf=malloc(n); fread(buf,1,n,f); fclose(f);
    unsigned long long va=g_base+0x1205000ULL; long pages=(n+0xfff)/4096*4096;
    int pr=mprotect((void*)va,pages,PROT_READ|PROT_WRITE); LOG("rw mprotect=%d\n",pr);
    memcpy((void*)va,buf,n); LOG("rw copied %ld bytes\n",n); free(buf);
    LOG("word@ed9dd4=%08x\n",*(unsigned int*)(g_base+0xed9dd4ULL));
  } else LOG("rw open failed\n");
  LOG("calling ctor0 base+0x114e058\n");
  void(*ctor)(void)=(void(*)(void))(g_base+0x114e058ULL);
  ctor();
  LOG("ctor0 returned OK!\n");
  (*env)->ReleaseStringUTFChars(env,libPath,path); (*env)->ReleaseStringUTFChars(env,rwPath,rw);
  return (*env)->NewStringUTF(env,g_log);
}

