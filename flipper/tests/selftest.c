#include "selftest.h"
#include "test_fixture.h"
#include <string.h>

static int matches(const uint8_t* data, const char* hex, size_t n) {
    static const char digits[] = "0123456789abcdef";
    for(size_t i = 0; i < n; ++i)
        if(digits[data[i] >> 4] != hex[2*i] || digits[data[i] & 15] != hex[2*i+1]) return 0;
    return hex[2*n] == 0;
}
static const uint8_t alice[32] = {0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a};
static const uint8_t bob_pub[32] = {0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f};
static const uint8_t name[] = "test-\xc3\xa9.bin", data[] = {0,255,42,13,10,128,99};
#define REQUIRE(x) do { if(!(x)) goto done; } while(0)
#define STEP(s) do { failed = (s); if(progress) progress(s); } while(0)
const char* null_selftest(const NullCrypto* c, void (*progress)(const char*)) {
    const char* failed;
    uint8_t zero[32]={0}, out[32], pub[32], priv[32], tag[16], plain[32], ct[32];
    uint8_t file[160], scratch[64], payload[64];
    size_t n=0, nl=0, dl=0;
    STEP("X25519");
    REQUIRE(c->public_key(alice, out));
    REQUIRE(matches(out,"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",32));
    REQUIRE(c->dh(alice, bob_pub, out));
    REQUIRE(matches(out,"4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",32));
    REQUIRE(!c->dh(alice, zero, out));
    STEP("SHA256");
    REQUIRE(c->sha256((const uint8_t*)"abc",3,out));
    REQUIRE(matches(out,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",32));
    STEP("HMAC");
    uint8_t hkey[20]; memset(hkey,0x0b,sizeof hkey);
    REQUIRE(c->hmac(hkey,sizeof hkey,(const uint8_t*)"Hi There",8,out));
    REQUIRE(matches(out,"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",32));
    STEP("AES-GCM");
    REQUIRE(c->seal(zero,zero,NULL,0,zero,16,ct,tag));
    REQUIRE(matches(ct,"cea7403d4d606b6e074ec5d3baf39d18",16));
    REQUIRE(matches(tag,"d0d1c8a799996bf0265b98b5d48ab919",16));
    REQUIRE(c->open(zero,zero,NULL,0,ct,16,tag,plain));
    REQUIRE(!memcmp(plain,zero,16));
    tag[0]^=1; REQUIRE(!c->open(zero,zero,NULL,0,ct,16,tag,plain));
    STEP("Random generator");
    REQUIRE(c->random(out,32) && c->random(pub,32));
    REQUIRE(memcmp(out,zero,32) && memcmp(pub,zero,32) && memcmp(out,pub,32));
    STEP("Recovery file");
    REQUIRE(null_unlock(c,test_recovery,sizeof test_recovery,"test only random words",priv,pub));
    STEP("Web file");
    REQUIRE(null_open(c,priv,pub,test_file,sizeof test_file,payload,sizeof payload,&nl,&dl));
    REQUIRE(nl==sizeof(name)-1 && dl==sizeof(data) && !memcmp(payload+2,name,nl) && !memcmp(payload+2+nl,data,dl));
    STEP("File encryption");
    REQUIRE(null_seal(c,pub,name,sizeof(name)-1,data,sizeof(data),scratch,sizeof scratch,file,sizeof file,&n));
    REQUIRE(null_open(c,priv,pub,file,n,payload,sizeof payload,&nl,&dl));
    REQUIRE(nl==sizeof(name)-1 && dl==sizeof(data) && !memcmp(payload+2,name,nl) && !memcmp(payload+2+nl,data,dl));
    STEP("Tamper rejection");
    file[n-1]^=1; REQUIRE(!null_open(c,priv,pub,file,n,payload,sizeof payload,&nl,&dl));
    file[n-1]^=1; file[5]^=1; REQUIRE(!null_open(c,priv,pub,file,n,payload,sizeof payload,&nl,&dl));
    failed=NULL;
done:
    null_wipe(out,sizeof out); null_wipe(pub,sizeof pub); null_wipe(priv,sizeof priv);
    null_wipe(plain,sizeof plain); null_wipe(ct,sizeof ct); null_wipe(tag,sizeof tag);
    null_wipe(file,sizeof file); null_wipe(scratch,sizeof scratch); null_wipe(payload,sizeof payload);
    return failed;
}
