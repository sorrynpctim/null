#include "null_fast.h"
#include "null_core.h"
#include <string.h>

static const uint32_t sha_iv[8] = {
    0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
    0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
};
typedef struct { uint32_t inner[8],outer[8]; } FastHmac;
static void put32(uint8_t*p,uint32_t x) {p[0]=x>>24;p[1]=x>>16;p[2]=x>>8;p[3]=x;}

static void setup(FastHmac*c,const uint8_t*pw,size_t n) {
    uint8_t pad[64];
    for(unsigned i=0;i<64;i++)pad[i]=(i<n?pw[i]:0)^0x36;
    memcpy(c->inner,sha_iv,32);null_sha256_compress(pad,c->inner);
    for(unsigned i=0;i<64;i++)pad[i]=(i<n?pw[i]:0)^0x5c;
    memcpy(c->outer,sha_iv,32);null_sha256_compress(pad,c->outer);
    null_wipe(pad,sizeof pad);
}
/* Only called with 20 bytes (salt + block number) or a 32-byte previous U. */
static void prf(const FastHmac*c,const uint8_t*msg,size_t n,uint8_t out[32]) {
    uint8_t block[64]={0};uint32_t v[8];
    memcpy(block,msg,n);block[n]=0x80;
    unsigned bits=(unsigned)(64+n)*8;block[62]=bits>>8;block[63]=bits;
    memcpy(v,c->inner,sizeof v);null_sha256_compress(block,v);
    memset(block,0,sizeof block);
    for(unsigned i=0;i<8;i++)put32(block+4*i,v[i]);
    block[32]=0x80;block[62]=3;
    memcpy(v,c->outer,sizeof v);null_sha256_compress(block,v);
    for(unsigned i=0;i<8;i++)put32(out+4*i,v[i]);
    null_wipe(block,sizeof block);null_wipe(v,sizeof v);
}
int null_fast_pbkdf2(const char*pw,size_t n,const uint8_t salt[16],uint32_t rounds,
                     uint8_t out[32],int (*yield_cpu)(void)) {
    if(!out)return 0;
    if(!pw||!salt||n>64||!rounds){null_wipe(out,32);return 0;}
    int ok=1;FastHmac c;uint8_t first[20]={0},u[32],next[32];
    setup(&c,(const uint8_t*)pw,n);
    memcpy(first,salt,16);first[19]=1;prf(&c,first,20,u);memcpy(out,u,32);
    for(uint32_t i=1;i<rounds;i++){
        prf(&c,u,32,next);
        for(size_t j=0;j<32;j++)out[j]^=next[j];
        memcpy(u,next,32);
        if(yield_cpu&&(i&1023u)==0&&!yield_cpu()){ok=0;break;}
    }
    null_wipe(&c,sizeof c);null_wipe(first,sizeof first);
    null_wipe(u,sizeof u);null_wipe(next,sizeof next);
    if(!ok)null_wipe(out,32);
    return ok;
}
