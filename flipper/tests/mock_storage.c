#define _POSIX_C_SOURCE 200809L
#include "storage/storage.h"
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
static void path(Storage*s,const char*p,char b[1024]){snprintf(b,1024,"%s%s",s->root,p);}
File*storage_file_alloc(Storage*s){File*f=calloc(1,sizeof *f);f->s=s;return f;}
void storage_file_free(File*f){free(f);}
bool storage_file_open(File*f,const char*p,int access,int mode){
    char b[1024];path(f->s,p,b);
    if(access==FSAM_READ){f->fp=fopen(b,"rb");f->readback_fault=f->s->fail_readback&&strstr(p,".null")!=NULL;}
    else if(mode==FSOM_CREATE_NEW){int fd=open(b,O_WRONLY|O_CREAT|O_EXCL,0600);if(fd>=0){f->fp=fdopen(fd,"wb");if(!f->fp)close(fd);}}
    return f->fp!=NULL;
}
bool storage_file_close(File*f){if(!f->fp)return false;int r=fclose(f->fp);f->fp=NULL;return r==0;}
size_t storage_file_read(File*f,void*b,size_t n){size_t r=fread(b,1,n,f->fp);if(f->readback_fault&&r)((unsigned char*)b)[0]^=1;return r;}
size_t storage_file_write(File*f,const void*b,size_t n){return fwrite(b,1,f->s->fail_write?n/2:n,f->fp);}
uint64_t storage_file_size(File*f){long x=ftell(f->fp);fseek(f->fp,0,SEEK_END);long n=ftell(f->fp);fseek(f->fp,x,SEEK_SET);return (uint64_t)n;}
bool storage_file_seek(File*f,uint32_t offset,bool absolute){return fseek(f->fp,(long)offset,absolute?SEEK_SET:SEEK_CUR)==0;}
bool storage_file_sync(File*f){return !f->s->fail_sync&&!fflush(f->fp)&&!fsync(fileno(f->fp));}
FS_Error storage_common_stat(Storage*s,const char*p,FileInfo*i){(void)i;char b[1024];struct stat st;path(s,p,b);return stat(b,&st)?FSE_ERROR:FSE_OK;}
FS_Error storage_common_remove(Storage*s,const char*p){if(s->fail_remove)return FSE_ERROR;char b[1024];path(s,p,b);return remove(b)?FSE_ERROR:FSE_OK;}
FS_Error storage_common_mkdir(Storage*s,const char*p){char b[1024];path(s,p,b);return mkdir(b,0700)?FSE_ERROR:FSE_OK;}
