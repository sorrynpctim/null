#include "null_stream.h"
#include <string.h>
#ifdef NULL_HOST_STREAM
bool stream_start(NullGcm*g,const uint8_t key[32],const uint8_t nonce[12],const uint8_t header[69],bool encrypt){
    stream_clear(g);g->ctx=EVP_CIPHER_CTX_new();g->enc=encrypt;int n=0;
    return g->ctx&&EVP_CipherInit_ex(g->ctx,EVP_aes_256_gcm(),NULL,key,nonce,encrypt?1:0)==1
        &&EVP_CipherUpdate(g->ctx,NULL,&n,header,69)==1;
}
bool stream_update(NullGcm*g,uint8_t*data,size_t n){
    int out=0;return n<=4096&&EVP_CipherUpdate(g->ctx,data,&out,data,(int)n)==1&&(size_t)out==n;
}
bool stream_finish(NullGcm*g,uint8_t tag[16]){
    uint8_t end[16];int n=0;bool ok;
    if(g->enc)ok=EVP_CipherFinal_ex(g->ctx,end,&n)==1&&!n&&EVP_CIPHER_CTX_ctrl(g->ctx,EVP_CTRL_GCM_GET_TAG,16,tag)==1;
    else ok=EVP_CIPHER_CTX_ctrl(g->ctx,EVP_CTRL_GCM_SET_TAG,16,tag)==1&&EVP_CipherFinal_ex(g->ctx,end,&n)==1&&!n;
    null_wipe(end,sizeof end);return ok;
}
void stream_clear(NullGcm*g){EVP_CIPHER_CTX_free(g->ctx);null_wipe(g,sizeof *g);}
#else
bool stream_start(NullGcm*g,const uint8_t key[32],const uint8_t nonce[12],const uint8_t header[69],bool encrypt){
    stream_clear(g);g->enc=encrypt;
    br_aes_ct_ctr_init(&g->aes,key,32);
    br_gcm_init(&g->gcm,&g->aes.vtable,br_ghash_ctmul32);
    br_gcm_reset(&g->gcm,nonce,12);br_gcm_aad_inject(&g->gcm,header,69);br_gcm_flip(&g->gcm);
    return true;
}
bool stream_update(NullGcm*g,uint8_t*data,size_t n){br_gcm_run(&g->gcm,g->enc,data,n);return true;}
bool stream_finish(NullGcm*g,uint8_t tag[16]){
    if(g->enc){br_gcm_get_tag(&g->gcm,tag);return true;}
    return br_gcm_check_tag(&g->gcm,tag)==1;
}
void stream_clear(NullGcm*g){null_wipe(g,sizeof *g);}
#endif
