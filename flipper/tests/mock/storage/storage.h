#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
typedef struct {const char*root;bool fail_write,fail_sync,fail_readback,fail_remove;} Storage;
typedef struct {Storage*s;FILE*fp;bool readback_fault;} File;
typedef struct {int unused;} FileInfo;
typedef enum {FSE_OK,FSE_ERROR} FS_Error;
enum {FSAM_READ,FSAM_WRITE};
enum {FSOM_OPEN_EXISTING,FSOM_CREATE_NEW};
File*storage_file_alloc(Storage*);
void storage_file_free(File*);
bool storage_file_open(File*,const char*,int,int);
bool storage_file_close(File*);
size_t storage_file_read(File*,void*,size_t);
size_t storage_file_write(File*,const void*,size_t);
uint64_t storage_file_size(File*);
bool storage_file_seek(File*,uint32_t,bool);
bool storage_file_sync(File*);
FS_Error storage_common_stat(Storage*,const char*,FileInfo*);
FS_Error storage_common_remove(Storage*,const char*);
FS_Error storage_common_mkdir(Storage*,const char*);
