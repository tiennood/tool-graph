#include <stdarg.h>
#include <stdio.h>
#include "FalsoJNI_Logger.h"
void _fjni_log_info(const char *fi,int li,const char *fn,const char*fmt,...){ va_list a; va_start(a,fmt); vfprintf(stdout,fmt,a); va_end(a); fputc('\n',stdout); fflush(stdout);}
void _fjni_log_warn(const char *fi,int li,const char *fn,const char*fmt,...){ va_list a; va_start(a,fmt); fprintf(stderr,"[W] "); vfprintf(stderr,fmt,a); va_end(a); fputc('\n',stderr); fflush(stderr);}
void _fjni_log_debug(const char *fi,int li,const char *fn,const char*fmt,...){ va_list a; va_start(a,fmt); vfprintf(stdout,fmt,a); va_end(a); fputc('\n',stdout); fflush(stdout);}
void _fjni_log_error(const char *fi,int li,const char *fn,const char*fmt,...){ va_list a; va_start(a,fmt); fprintf(stderr,"[E] "); vfprintf(stderr,fmt,a); va_end(a); fputc('\n',stderr); fflush(stderr);}