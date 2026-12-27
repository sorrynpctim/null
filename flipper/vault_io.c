#include "vault_io.h"
#include "null_stream.h"
#include <furi.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static char lower(char a){return a>='A'&&a<='Z'?a+32:a;}
static bool equal_ci(const char*a,const char*b){
    while(*a&&*b){if(lower(*a++)!=lower(*b++))return false;}return *a==*b;
}
static bool prefix_ci(const char*a,const char*b){
    while(*b){if(!*a||lower(*a++)!=lower(*b++))return false;}return true;
}
static bool suffix(const char*a,const char*b){
    size_t x=strlen(a),y=strlen(b);return x>=y&&equal_ci(a+x-y,b);
}
const char* vault_basename(const char*p){const char*b=strrchr(p,'/');return b?b+1:p;}
bool vault_path_ok(const char*p){
    if(!p||strlen(p)>=VAULT_PATH||strncmp(p,"/ext/",5)||!p[5])return false;
    const char*part=p+5;
    for(const char*q=part;;q++){
        if(*q=='/'||!*q){
            size_t n=q-part;
            if(!n||(n==1&&part[0]=='.')||(n==2&&part[0]=='.'&&part[1]=='.'))return false;
            if(!*q)break;
            part=q+1;
        }else if(*q=='\\')return false;
    }
    return true;
}
static bool own_dir(const char*p){return prefix_ci(p,VAULT_DIR "/")||equal_ci(p,VAULT_DIR)||prefix_ci(p,VAULT_EXPORT "/")||equal_ci(p,VAULT_EXPORT);}
bool vault_encryptable(const char*p){
    return vault_path_ok(p)&&!own_dir(p)&&!suffix(p,".key")&&!suffix(p,".pub")&&!suffix(p,".null")
        &&!suffix(p,".part")&&null_safe_name((const uint8_t*)vault_basename(p),strlen(vault_basename(p)));
}
bool vault_cipher_path(const char*p){return vault_path_ok(p)&&!own_dir(p)&&suffix(p,".null");}
bool vault_valid_recovery(const uint8_t k[NULL_KEY_FILE]){
    static const uint8_t head[]={0x4e,0x4b,0x45,0x59,1,0,9,0x27,0xc0};
    uint8_t nonzero=0;for(unsigned i=37;i<69;i++)nonzero|=k[i];
    return !memcmp(k,head,sizeof head)&&nonzero;
}
static bool read_exact(Storage*s,const char*p,uint8_t*buf,size_t n){
    File*f=storage_file_alloc(s);bool ok=storage_file_open(f,p,FSAM_READ,FSOM_OPEN_EXISTING);
    if(ok)ok=storage_file_size(f)==n&&(!n||storage_file_read(f,buf,n)==n);
    bool closed=storage_file_close(f);storage_file_free(f);return ok&&closed;
}
static bool file_equals(Storage*s,const char*p,const uint8_t*buf,size_t n){
    uint8_t block[512];File*f=storage_file_alloc(s);
    bool ok=storage_file_open(f,p,FSAM_READ,FSOM_OPEN_EXISTING);
    if(ok)ok=storage_file_size(f)==n;
    for(size_t pos=0;ok&&pos<n;){size_t part=n-pos;if(part>sizeof block)part=sizeof block;
        ok=storage_file_read(f,block,part)==part&&!memcmp(block,buf+pos,part);pos+=part;}
    bool closed=storage_file_close(f);storage_file_free(f);null_wipe(block,sizeof block);return ok&&closed;
}
static VaultResult write_new(Storage*s,const char*p,const uint8_t*buf,size_t n){
    /* CREATE_NEW refuses a collision, including directories. Never overwrite. */
    File*f=storage_file_alloc(s);bool created=storage_file_open(f,p,FSAM_WRITE,FSOM_CREATE_NEW);
    bool ok=created&&(!n||storage_file_write(f,buf,n)==n)&&storage_file_sync(f);
    bool closed=storage_file_close(f);storage_file_free(f);
    if(!created){FileInfo info;return storage_common_stat(s,p,&info)==FSE_OK?VaultExists:VaultWrite;}
    if(!ok||!closed||!file_equals(s,p,buf,n)){
        /* Only remove an output that this call successfully created. */
        storage_common_remove(s,p);return VaultWrite;
    }
    return VaultOk;
}
bool vault_read_key(Storage*s,const char*p,uint8_t k[NULL_KEY_FILE]){
    bool ok=vault_path_ok(p)&&read_exact(s,p,k,NULL_KEY_FILE)&&vault_valid_recovery(k);
    if(!ok)null_wipe(k,NULL_KEY_FILE);
    return ok;
}
bool vault_save_key(Storage*s,const uint8_t k[NULL_KEY_FILE]){
    if(!vault_valid_recovery(k))return false;
    storage_common_mkdir(s,"/ext/apps_data");storage_common_mkdir(s,VAULT_DIR);
    return write_new(s,VAULT_KEY,k,NULL_KEY_FILE)==VaultOk;
}
static bool make_path(const char*input,const char*name,size_t nl,char out[VAULT_PATH]){
    size_t prefix=(size_t)(vault_basename(input)-input);
    if(prefix+nl>=VAULT_PATH)return false;
    memcpy(out,input,prefix);memcpy(out+prefix,name,nl);out[prefix+nl]=0;
    return vault_path_ok(out);
}
static bool key_magic(const uint8_t*p,size_t n){return n>=4&&(!memcmp(p,"NKEY",4)||!memcmp(p,"NPUB",4)||!memcmp(p,"NULL",4));}
VaultResult vault_check_cipher(Storage*s,const NullCrypto*c,const uint8_t pub[32],const char*p){
    if(!vault_cipher_path(p))return VaultInput;
    File*f=storage_file_alloc(s);uint8_t header[NULL_HEADER],hash[32];VaultResult r=VaultInput;
    if(storage_file_open(f,p,FSAM_READ,FSOM_OPEN_EXISTING)){
        uint64_t n=storage_file_size(f);
        if(n>VAULT_CIPHER_LIMIT)r=VaultLimit;
        else if(n>=88&&storage_file_read(f,header,sizeof header)==sizeof header&&!memcmp(header,"NULL\1",5)){
            if(!c->sha256(pub,32,hash))r=VaultCrypto;
            else r=memcmp(header+5,hash,32)?VaultWrongKey:VaultOk;
        }
    }
    bool closed=storage_file_close(f);storage_file_free(f);null_wipe(header,sizeof header);null_wipe(hash,sizeof hash);
    return r==VaultOk&&!closed?VaultInput:r;
}

static bool export_one(Storage*s,const char*path,const uint8_t*data,size_t n){
    return file_equals(s,path,data,n)||write_new(s,path,data,n)==VaultOk;
}
bool vault_export_keys(Storage*s,const uint8_t k[NULL_KEY_FILE]){
    if(!vault_valid_recovery(k))return false;
    uint8_t pub[NULL_PUBLIC_FILE];memcpy(pub,"NPUB\1",5);memcpy(pub+5,k+37,32);
    storage_common_mkdir(s,VAULT_EXPORT);
    /* Do not overwrite either existing export, or create a mismatched pair. */
    FileInfo info;
    bool key_ok=storage_common_stat(s,VAULT_EXPORT "/null.key",&info)!=FSE_OK||
        file_equals(s,VAULT_EXPORT "/null.key",k,NULL_KEY_FILE);
    bool pub_ok=storage_common_stat(s,VAULT_EXPORT "/null.pub",&info)!=FSE_OK||
        file_equals(s,VAULT_EXPORT "/null.pub",pub,sizeof pub);
    bool ok=key_ok&&pub_ok&&export_one(s,VAULT_EXPORT "/null.key",k,NULL_KEY_FILE)&&
        export_one(s,VAULT_EXPORT "/null.pub",pub,sizeof pub);
    null_wipe(pub,sizeof pub);return ok;
}
bool vault_pin_key(Storage*s,const uint8_t k[NULL_KEY_FILE]){
    uint8_t p[NULL_PUBLIC_FILE];memcpy(p,"NPUB\1",5);memcpy(p+5,k+37,32);
    bool ok=vault_valid_recovery(k)&&file_equals(s,VAULT_KEY,k,NULL_KEY_FILE);
    if(ok&&!file_equals(s,VAULT_PUBLIC,p,sizeof p))ok=write_new(s,VAULT_PUBLIC,p,sizeof p)==VaultOk;
    null_wipe(p,sizeof p);return ok;
}
bool vault_key_ready(Storage*s,const uint8_t k[NULL_KEY_FILE]){
    uint8_t p[NULL_PUBLIC_FILE];memcpy(p,"NPUB\1",5);memcpy(p+5,k+37,32);
    bool ok=vault_valid_recovery(k)&&file_equals(s,VAULT_KEY,k,NULL_KEY_FILE)&&file_equals(s,VAULT_PUBLIC,p,sizeof p);
    null_wipe(p,sizeof p);return ok;
}

#define CHUNK 4096u
typedef struct {
    NullGcm g;
    uint8_t buf[CHUNK],compare[CHUNK];
    uint8_t key[32],nonce[12],header[69],tag[16],name[NULL_MAX_NAME];
    size_t nl;
} Work;
static Work* work_alloc(void){
    if(memmgr_get_free_heap()<sizeof(Work)+12288u)return NULL;
    return calloc(1,sizeof(Work));
}
static void work_free(Work*w){if(w){stream_clear(&w->g);null_wipe(w,sizeof *w);free(w);}}
static bool progress_set(VaultProgress p,void*c,const char*phase,size_t n,size_t total){return !p||p(c,phase,(uint32_t)n,(uint32_t)total);}
static size_t part(size_t n){return n<CHUNK?n:CHUNK;}
static bool readn(File*f,void*p,size_t n){return !n||storage_file_read(f,p,n)==n;}
static bool writen(File*f,const void*p,size_t n){return !n||storage_file_write(f,p,n)==n;}
static bool gread(File*f,Work*w,uint8_t*b,size_t n){return readn(f,b,n)&&stream_update(&w->g,b,n);}
static bool gwrite(File*f,Work*w,uint8_t*b,size_t n){return stream_update(&w->g,b,n)&&writen(f,b,n);}
static bool check_header(File*f,Work*w,size_t length){
    return storage_file_seek(f,0,true)&&storage_file_size(f)==length&&readn(f,w->buf,69)&&!memcmp(w->buf,w->header,69);
}
/* Replace only the final extension. The authenticated payload still stores
   the complete original filename, including its extension. */
static VaultResult create_cipher(Storage*s,const char*input,char out[VAULT_PATH],File*f){
    const char*base=vault_basename(input);
    const char*dot=strrchr(base,'.');
    size_t stem=dot&&dot!=base?(size_t)(dot-base):strlen(base);
    char filename[NULL_MAX_NAME+1];
    if(stem+5>NULL_MAX_NAME)return VaultInput;
    memcpy(filename,base,stem);
    memcpy(filename+stem,".null",6);
    if(!null_safe_name((const uint8_t*)filename,stem+5)||
       !make_path(input,filename,stem+5,out))return VaultInput;
    if(storage_file_open(f,out,FSAM_WRITE,FSOM_CREATE_NEW))return VaultOk;
    storage_file_close(f);
    FileInfo info;
    return storage_common_stat(s,out,&info)==FSE_OK?VaultExists:VaultWrite;
}
static bool make_header(const NullCrypto*c,const uint8_t pub[32],Work*w){
    uint8_t ephemeral[32];memcpy(w->header,"NULL\1",5);
    bool ok=c->sha256(pub,32,w->header+5)&&c->random(ephemeral,32)&&c->public_key(ephemeral,w->header+37)
       &&null_hpke(c,ephemeral,pub,w->header+37,pub,(const uint8_t*)"null.file.v1",12,w->key,w->nonce);
    null_wipe(ephemeral,sizeof ephemeral);return ok;
}
static bool open_header(const NullCrypto*c,NullSession*s,File*f,Work*w,size_t n){
    uint8_t hash[32];bool ok=n>=88&&readn(f,w->header,69)&&!memcmp(w->header,"NULL\1",5)&&
      c->sha256(s->pub,32,hash)&&!memcmp(hash,w->header+5,32)&&
      null_hpke(c,s->priv,w->header+37,w->header+37,s->pub,(const uint8_t*)"null.file.v1",12,w->key,w->nonce);
    null_wipe(hash,sizeof hash);return ok;
}
/* Read and authenticate a complete ciphertext in one pass.
   Optional destination: write or compare plaintext data only, not filename.
   A previous authenticated pass is required before writing plaintext. */
typedef enum {PassCheck,PassWrite,PassCompare} Pass;
static VaultResult decode(File*src,File*dest,Work*w,size_t full,Pass mode,size_t expected_nl,
                          size_t*data_len,VaultProgress cb,void*ctx,const char*phase){
    if(!check_header(src,w,full)||!stream_start(&w->g,w->key,w->nonce,w->header,false))return VaultCrypto;
    size_t payload=full-85;
    if(payload<3||!gread(src,w,w->buf,2))return VaultCrypto;
    size_t nl=(size_t)w->buf[0]*256+w->buf[1];
    if(!nl||nl>NULL_MAX_NAME||nl>payload-2)return VaultCrypto;
    if(!gread(src,w,w->buf,nl)||!null_safe_name(w->buf,nl))return VaultCrypto;
    if(mode==PassCheck){memcpy(w->name,w->buf,nl);w->nl=nl;}
    else if(nl!=expected_nl||memcmp(w->name,w->buf,nl))return VaultCrypto;
    size_t length=payload-2-nl;if(length>VAULT_LIMIT)return VaultLimit;
    if(mode==PassCompare&&storage_file_size(dest)!=length)return VaultWrite;
    if(!progress_set(cb,ctx,phase,0,length))return VaultCancelled;
    for(size_t at=0;at<length;){
        size_t n=part(length-at);
        if(!gread(src,w,w->buf,n))return VaultCrypto;
        if(mode==PassWrite&&!writen(dest,w->buf,n))return VaultWrite;
        if(mode==PassCompare&&(!readn(dest,w->compare,n)||memcmp(w->buf,w->compare,n)))return VaultWrite;
        null_wipe(w->buf,n);null_wipe(w->compare,n);at+=n;if(!progress_set(cb,ctx,phase,at,length))return VaultCancelled;
    }
    if(!readn(src,w->tag,16)||!stream_finish(&w->g,w->tag)||storage_file_size(src)!=full)return VaultCrypto;
    *data_len=length;return VaultOk;
}
VaultResult vault_encrypt(Storage*s,const NullCrypto*c,const uint8_t recovery[NULL_KEY_FILE],const char*p,char out[VAULT_PATH],VaultProgress cb,void*ctx){
    out[0]=0;if(!vault_encryptable(p))return VaultInput;
    if(!vault_key_ready(s,recovery))return VaultKeyChanged;
    Work*w=work_alloc();if(!w)return VaultMemory;
    File*src=storage_file_alloc(s),*dst=storage_file_alloc(s);
    bool created=false,keep_output=false,src_open=false,dst_open=false;
    VaultResult r=VaultInput;
    if(!storage_file_open(src,p,FSAM_READ,FSOM_OPEN_EXISTING)){storage_file_close(src);goto done;}
    src_open=true;
    uint64_t len=storage_file_size(src);if(len>VAULT_LIMIT){r=VaultLimit;goto done;}
    size_t n=(size_t)len;
    if(n>=4&&(!readn(src,w->buf,4)||key_magic(w->buf,4)))goto done;
    if(!storage_file_seek(src,0,true))goto done;
    w->nl=strlen(vault_basename(p));memcpy(w->name,vault_basename(p),w->nl);
    if(!make_header(c,recovery+37,w)||!stream_start(&w->g,w->key,w->nonce,w->header,true)){r=VaultCrypto;goto done;}
    r=create_cipher(s,p,out,dst);if(r!=VaultOk)goto done;created=dst_open=true;
    r=VaultWrite;
    if(!writen(dst,w->header,69))goto done;
    w->buf[0]=(uint8_t)(w->nl>>8);w->buf[1]=(uint8_t)w->nl;
    memcpy(w->buf+2,w->name,w->nl);
    if(!gwrite(dst,w,w->buf,2+w->nl))goto done;
    if(!progress_set(cb,ctx,"Encrypting",0,n)){r=VaultCancelled;goto done;}
    for(size_t at=0;at<n;){
        size_t k=part(n-at);
        if(!readn(src,w->buf,k)||!gwrite(dst,w,w->buf,k))goto done;
        null_wipe(w->buf,k);at+=k;if(!progress_set(cb,ctx,"Encrypting",at,n)){r=VaultCancelled;goto done;}
    }
    if(!stream_finish(&w->g,w->tag)||!writen(dst,w->tag,16)||!storage_file_sync(dst))goto done;
    dst_open=false;if(!storage_file_close(dst))goto done;
    /* Read back the saved GCM record and compare the authenticated plaintext
       with the original. This verifies the filename, length, contents and tag. */
    if(!storage_file_open(dst,out,FSAM_READ,FSOM_OPEN_EXISTING)){storage_file_close(dst);goto done;}
    dst_open=true;
    if(!storage_file_seek(src,0,true))goto done;
    size_t verified=0,full=n+w->nl+87;
    r=decode(dst,src,w,full,PassCompare,w->nl,&verified,cb,ctx,"Verifying");
    if(r!=VaultOk||verified!=n){if(r==VaultOk)r=VaultWrite;goto done;}
    dst_open=false;if(!storage_file_close(dst)){r=VaultWrite;goto done;}
    src_open=false;if(!storage_file_close(src)){r=VaultWrite;goto done;}
    keep_output=true; /* From now on, never discard the verified ciphertext. */
    if(!vault_key_ready(s,recovery)){r=VaultOriginalKept;goto done;}
    r=storage_common_remove(s,p)==FSE_OK?VaultOk:VaultOriginalKept;
done:
    /* The storage API requires close even on a failed open. */
    if(src_open)storage_file_close(src);
    if(dst_open)storage_file_close(dst);
    storage_file_free(src);storage_file_free(dst);
    if(created&&!keep_output)storage_common_remove(s,out);
    if(r!=VaultOk&&r!=VaultOriginalKept)out[0]=0;
    work_free(w);return r;
}
VaultResult vault_decrypt(Storage*s,const NullCrypto*c,NullSession*session,const char*p,char out[VAULT_PATH],VaultProgress cb,void*ctx){
    out[0]=0;if(!vault_cipher_path(p)||!session->unlocked)return VaultInput;
    Work*w=work_alloc();if(!w)return VaultMemory;
    File*src=storage_file_alloc(s),*dst=storage_file_alloc(s);
    bool created=false,keep=false,src_open=false,dst_open=false;VaultResult r=VaultInput;
    if(!storage_file_open(src,p,FSAM_READ,FSOM_OPEN_EXISTING)){storage_file_close(src);goto done;}
    src_open=true;
    uint64_t length=storage_file_size(src);if(length>VAULT_CIPHER_LIMIT){r=VaultLimit;goto done;}
    size_t full=(size_t)length,n=0,check=0;
    if(!open_header(c,session,src,w,full)){r=VaultCrypto;goto done;}
    /* Authenticate the entire ciphertext before creating any plaintext file. */
    r=decode(src,NULL,w,full,PassCheck,0,&n,cb,ctx,"Verifying");
    if(r!=VaultOk)goto done;
    if(!make_path(p,(const char*)w->name,w->nl,out)||!vault_encryptable(out)){r=VaultInput;goto done;}
    if(!storage_file_open(dst,out,FSAM_WRITE,FSOM_CREATE_NEW)){
        storage_file_close(dst);FileInfo info;r=storage_common_stat(s,out,&info)==FSE_OK?VaultExists:VaultWrite;goto done;
    }
    created=dst_open=true;
    r=decode(src,dst,w,full,PassWrite,w->nl,&check,cb,ctx,"Restoring");
    if(r!=VaultOk||check!=n){if(r==VaultOk)r=VaultWrite;goto done;}
    if(!storage_file_sync(dst)){r=VaultWrite;goto done;}
    dst_open=false;if(!storage_file_close(dst)){r=VaultWrite;goto done;}
    if(!storage_file_open(dst,out,FSAM_READ,FSOM_OPEN_EXISTING)){storage_file_close(dst);r=VaultWrite;goto done;}
    dst_open=true;
    r=decode(src,dst,w,full,PassCompare,w->nl,&check,cb,ctx,"Checking file");
    if(r!=VaultOk||check!=n){if(r==VaultOk)r=VaultWrite;goto done;}
    dst_open=false;if(!storage_file_close(dst)){r=VaultWrite;goto done;}
    src_open=false;if(!storage_file_close(src)){r=VaultWrite;goto done;}
    /* The restored file has been synced, reopened and verified against the
       authenticated ciphertext. Only now remove the encrypted source. */
    keep=true;
    r=storage_common_remove(s,p)==FSE_OK?VaultOk:VaultOriginalKept;
done:
    if(src_open)storage_file_close(src);
    if(dst_open)storage_file_close(dst);
    storage_file_free(src);storage_file_free(dst);
    if(created&&!keep)storage_common_remove(s,out);
    if(r!=VaultOk&&r!=VaultOriginalKept)out[0]=0;
    work_free(w);return r;
}
