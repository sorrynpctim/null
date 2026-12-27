#include "vault_io.h"
#include "host_crypto.h"
#include "test_fixture.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <dirent.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);return 1;}}while(0)
static void put(Storage*s,const char*p,const void*b,size_t n){
    File*f=storage_file_alloc(s);if(!storage_file_open(f,p,FSAM_WRITE,FSOM_CREATE_NEW)||
      storage_file_write(f,b,n)!=n||!storage_file_close(f))abort();
    storage_file_free(f);
}
static bool exists(Storage*s,const char*p){return storage_common_stat(s,p,NULL)==FSE_OK;}
static bool eqfile(Storage*s,const char*p,const void*data,size_t n){
    const uint8_t*b=data;uint8_t block[4096];File*f=storage_file_alloc(s);
    bool ok=storage_file_open(f,p,FSAM_READ,FSOM_OPEN_EXISTING)&&storage_file_size(f)==n;
    for(size_t at=0;ok&&at<n;){size_t k=n-at;if(k>sizeof block)k=sizeof block;ok=storage_file_read(f,block,k)==k&&!memcmp(block,b+at,k);at+=k;}
    storage_file_close(f);storage_file_free(f);return ok;
}
static uint8_t* get(Storage*s,const char*p,size_t*n){
    File*f=storage_file_alloc(s);if(!storage_file_open(f,p,FSAM_READ,FSOM_OPEN_EXISTING))abort();
    *n=(size_t)storage_file_size(f);uint8_t*b=malloc(*n?*n:1);if(!b||storage_file_read(f,b,*n)!=*n||!storage_file_close(f))abort();
    storage_file_free(f);return b;
}
static unsigned null_count(Storage*s){
    char p[1024];snprintf(p,sizeof p,"%s/ext/files",s->root);
    DIR*d=opendir(p);unsigned n=0;struct dirent*e;while((e=readdir(d)))if(strstr(e->d_name,".null"))n++;closedir(d);return n;
}
static bool cancel_verify(void*ctx,const char*phase,uint32_t done,uint32_t total){(void)ctx;(void)done;(void)total;return strcmp(phase,"Verifying")!=0;}
static bool cancel_restore(void*ctx,const char*phase,uint32_t done,uint32_t total){(void)ctx;(void)total;return strcmp(phase,"Restoring")!=0||done==0;}
static void pattern(uint8_t*p,size_t n){for(size_t i=0;i<n;i++)p[i]=(uint8_t)(i*131u+(i>>8));}
static unsigned create_kdf_calls;
static int counted_create_kdf(const char*pw,size_t n,const uint8_t*salt,uint8_t*out){
    create_kdf_calls++;return host_crypto.pbkdf2(pw,n,salt,out);
}
static int cancelled_kdf(const char*pw,size_t n,const uint8_t*salt,uint8_t*out){
    (void)pw;(void)n;(void)salt;null_wipe(out,32);return 0;
}
static bool zero(const void*p,size_t n){const uint8_t*b=p;uint8_t v=0;while(n--)v|=*b++;return v==0;}
int main(int argc,char**argv){
    CHECK(argc==2);Storage s={.root=argv[1]};storage_common_mkdir(&s,"/ext");storage_common_mkdir(&s,"/ext/files");
    uint8_t key[117];put(&s,"/ext/test.key",test_recovery,sizeof test_recovery);
    CHECK(vault_read_key(&s,"/ext/test.key",key)&&vault_save_key(&s,key)&&!vault_save_key(&s,key));
    CHECK(!vault_key_ready(&s,key));CHECK(vault_pin_key(&s,key)&&vault_key_ready(&s,key));
    CHECK(eqfile(&s,VAULT_KEY,test_recovery,sizeof test_recovery));
    CHECK(!vault_path_ok("/ext/a/../b")&&!vault_encryptable(VAULT_KEY)&&!vault_encryptable("/ext/a.KEY"));
    NullSession session={0};char pw[65]="test only random words";
    CHECK(null_session_unlock(&session,&host_crypto,key,sizeof key,pw,sizeof pw));
    char cipher[VAULT_PATH],out[VAULT_PATH],second[VAULT_PATH];
    /* 1 MiB + odd tail, way larger than the mocked 32 KiB free heap.
       Includes non-block-aligned filename and chunk boundaries. */
    size_t big_n=1024*1024+13;uint8_t*large=malloc(big_n);CHECK(large);pattern(large,big_n);
    put(&s,"/ext/files/large.bin",large,big_n);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/large.bin",cipher,NULL,NULL)==VaultOk);
    CHECK(!strcmp(cipher,"/ext/files/large.null")&&!exists(&s,"/ext/files/large.bin")&&exists(&s,cipher));
    CHECK(vault_check_cipher(&s,&host_crypto,key+37,cipher)==VaultOk);
    uint8_t other[32]={1};CHECK(vault_check_cipher(&s,&host_crypto,other,cipher)==VaultWrongKey);
    /* Independent one-shot decoder proves streaming writes still follow v1. */
    size_t cn=0;uint8_t*cipher_bytes=get(&s,cipher,&cn);uint8_t*payload=malloc(cn);CHECK(payload);
    size_t nl=0,dl=0;CHECK(null_open(&host_crypto,session.priv,session.pub,cipher_bytes,cn,payload,cn,&nl,&dl));
    CHECK(nl==9&&dl==big_n&&!memcmp(payload+2,"large.bin",9)&&!memcmp(payload+2+nl,large,big_n));
    /* A successful restore removes the encrypted file. A name collision
       or cancellation must keep both pre-existing files untouched. */
    put(&s,"/ext/files/large.bin",large,big_n);
    CHECK(vault_decrypt(&s,&host_crypto,&session,cipher,out,NULL,NULL)==VaultExists&&exists(&s,cipher));
    CHECK(storage_common_remove(&s,"/ext/files/large.bin")==FSE_OK);
    s.fail_write=true;
    CHECK(vault_decrypt(&s,&host_crypto,&session,cipher,out,NULL,NULL)==VaultWrite&&exists(&s,cipher)&&!exists(&s,"/ext/files/large.bin"));
    s.fail_write=false;
    s.fail_sync=true;
    CHECK(vault_decrypt(&s,&host_crypto,&session,cipher,out,NULL,NULL)==VaultWrite&&exists(&s,cipher)&&!exists(&s,"/ext/files/large.bin"));
    s.fail_sync=false;
    CHECK(vault_decrypt(&s,&host_crypto,&session,cipher,out,cancel_restore,NULL)==VaultCancelled&&!exists(&s,"/ext/files/large.bin")&&exists(&s,cipher));
    cipher_bytes[cn-1]^=1;put(&s,"/ext/files/bad.null",cipher_bytes,cn);
    CHECK(vault_decrypt(&s,&host_crypto,&session,"/ext/files/bad.null",out,NULL,NULL)==VaultCrypto&&!exists(&s,"/ext/files/large.bin")&&exists(&s,"/ext/files/bad.null"));
    free(payload);free(cipher_bytes);
    CHECK(vault_decrypt(&s,&host_crypto,&session,cipher,out,NULL,NULL)==VaultOk&&eqfile(&s,"/ext/files/large.bin",large,big_n)&&!exists(&s,cipher));
    /* Web fixture -> streaming decoder. */
    put(&s,"/ext/files/web.null",test_file,sizeof test_file);
    CHECK(vault_decrypt(&s,&host_crypto,&session,"/ext/files/web.null",out,NULL,NULL)==VaultOk);
    const uint8_t webdata[]={0,255,42,13,10,128,99};CHECK(eqfile(&s,"/ext/files/test-\xc3\xa9.bin",webdata,sizeof webdata)&&!exists(&s,"/ext/files/web.null"));
    /* Failures must retain input and clean any new incomplete output. */
    unsigned before=null_count(&s);
    s.fail_write=true;CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/large.bin",out,NULL,NULL)==VaultWrite);s.fail_write=false;
    s.fail_sync=true;CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/large.bin",out,NULL,NULL)==VaultWrite);s.fail_sync=false;
    s.fail_readback=true;CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/large.bin",out,NULL,NULL)!=VaultOk);s.fail_readback=false;
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/large.bin",out,cancel_verify,NULL)==VaultCancelled);
    CHECK(null_count(&s)==before&&eqfile(&s,"/ext/files/large.bin",large,big_n));
    s.fail_remove=true;CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/large.bin",second,NULL,NULL)==VaultOriginalKept);s.fail_remove=false;
    CHECK(exists(&s,second)&&eqfile(&s,"/ext/files/large.bin",large,big_n));
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/large.bin",out,NULL,NULL)==VaultExists&&exists(&s,second)&&exists(&s,"/ext/files/large.bin"));
    CHECK(storage_common_remove(&s,"/ext/files/large.bin")==FSE_OK);
    s.fail_remove=true;
    CHECK(vault_decrypt(&s,&host_crypto,&session,second,out,NULL,NULL)==VaultOriginalKept);
    s.fail_remove=false;
    CHECK(exists(&s,second)&&eqfile(&s,"/ext/files/large.bin",large,big_n));
    CHECK(storage_common_remove(&s,second)==FSE_OK);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/large.bin",out,NULL,NULL)==VaultOk&&!exists(&s,"/ext/files/large.bin"));
    /* Empty file and single-byte file. */
    const uint8_t single[]={42};
    put(&s,"/ext/files/empty.txt",single,0);put(&s,"/ext/files/one.txt",single,1);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/empty.txt",out,NULL,NULL)==VaultOk);
    CHECK(vault_decrypt(&s,&host_crypto,&session,out,second,NULL,NULL)==VaultOk&&eqfile(&s,"/ext/files/empty.txt",single,0)&&!exists(&s,out));
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/one.txt",out,NULL,NULL)==VaultOk);
    CHECK(vault_decrypt(&s,&host_crypto,&session,out,second,NULL,NULL)==VaultOk&&eqfile(&s,"/ext/files/one.txt",single,1)&&!exists(&s,out));
    /* Filename rules: last extension only, no extension, and old random
       ciphertext names remain recoverable from the authenticated payload. */
    put(&s,"/ext/files/card.test.hitag",single,1);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/card.test.hitag",out,NULL,NULL)==VaultOk&&!strcmp(out,"/ext/files/card.test.null"));
    put(&s,"/ext/files/card.test.rfid",single,1);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/card.test.rfid",second,NULL,NULL)==VaultExists&&exists(&s,"/ext/files/card.test.rfid"));
    CHECK(vault_decrypt(&s,&host_crypto,&session,out,second,NULL,NULL)==VaultOk&&eqfile(&s,"/ext/files/card.test.hitag",single,1)&&!exists(&s,out));
    put(&s,"/ext/files/noextension",single,1);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/noextension",out,NULL,NULL)==VaultOk&&!strcmp(out,"/ext/files/noextension.null"));
    CHECK(vault_decrypt(&s,&host_crypto,&session,out,second,NULL,NULL)==VaultOk&&eqfile(&s,"/ext/files/noextension",single,1)&&!exists(&s,out));
    put(&s,"/ext/files/fake.txt",test_recovery,sizeof test_recovery);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/fake.txt",out,NULL,NULL)==VaultInput);
    /* Full 16 MiB boundary; same fixed operation RAM. */
    free(large);large=malloc(VAULT_LIMIT+1);CHECK(large);pattern(large,VAULT_LIMIT+1);
    put(&s,"/ext/files/max.bin",large,VAULT_LIMIT);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/max.bin",out,NULL,NULL)==VaultOk&&!exists(&s,"/ext/files/max.bin"));
    CHECK(vault_decrypt(&s,&host_crypto,&session,out,second,NULL,NULL)==VaultOk&&eqfile(&s,"/ext/files/max.bin",large,VAULT_LIMIT)&&!exists(&s,out));
    put(&s,"/ext/files/too-large.bin",large,VAULT_LIMIT+1);free(large);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/too-large.bin",out,NULL,NULL)==VaultLimit&&exists(&s,"/ext/files/too-large.bin"));
    null_session_lock(&session);
    CHECK(vault_decrypt(&s,&host_crypto,&session,cipher,out,NULL,NULL)==VaultInput&&null_session_is_zero(&session));
    CHECK(storage_common_remove(&s,VAULT_PUBLIC)==FSE_OK);
    CHECK(vault_encrypt(&s,&host_crypto,key,"/ext/files/one.txt",out,NULL,NULL)==VaultKeyChanged&&exists(&s,"/ext/files/one.txt"));
    NullSession created={0};NullCrypto create_crypto=host_crypto;create_crypto.pbkdf2=counted_create_kdf;
    uint8_t created_key[NULL_KEY_FILE],created_pub[NULL_PUBLIC_FILE],priv[32],pub[32];
    char password[65]="a new test passphrase";
    CHECK(null_session_create(&created,&create_crypto,password,sizeof password,created_key));
    CHECK(create_kdf_calls==1&&zero(password,sizeof password)&&created.unlocked);
    CHECK(null_unlock(&host_crypto,created_key,sizeof created_key,"a new test passphrase",priv,pub));
    CHECK(!memcmp(priv,created.priv,32)&&!memcmp(pub,created.pub,32));
    CHECK(vault_valid_recovery(created_key)&&vault_export_keys(&s,created_key)&&vault_export_keys(&s,created_key));
    memcpy(created_pub,"NPUB\1",5);memcpy(created_pub+5,pub,32);
    CHECK(eqfile(&s,VAULT_EXPORT "/null.key",created_key,sizeof created_key));
    CHECK(eqfile(&s,VAULT_EXPORT "/null.pub",created_pub,sizeof created_pub));
    CHECK(!vault_export_keys(&s,key)&&eqfile(&s,VAULT_EXPORT "/null.key",created_key,sizeof created_key));
    memset(password,0,sizeof password);strcpy(password,"a bad ! passphrase");
    CHECK(!null_session_create(&created,&create_crypto,password,sizeof password,created_key));
    CHECK(create_kdf_calls==1&&zero(password,sizeof password)&&zero(created_key,sizeof created_key)&&null_session_is_zero(&created));
    create_crypto.pbkdf2=cancelled_kdf;strcpy(password,"a valid test passphrase");
    CHECK(!null_session_create(&created,&create_crypto,password,sizeof password,created_key));
    CHECK(zero(password,sizeof password)&&zero(created_key,sizeof created_key)&&null_session_is_zero(&created));
    null_wipe(priv,32);null_wipe(pub,32);
    puts("PASS: local key creation with one KDF, independent recovery unlock, export pair, overwrite refusal, invalid password and cancelled creation cleanup");
    puts("PASS: streamed 1 MiB + odd length and 16 MiB, v1 one-shot and web compatibility, verified removal, restore, collision, tamper, cancellation, failed write/sync/readback/remove, empty/1-byte, size cap, key pin and lock");
    return 0;
}
