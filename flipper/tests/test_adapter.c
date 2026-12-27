/* Actual BearSSL adapter on host, with only device-specific HAL operations substituted.
 * This does not emulate Flipper hardware or verify firmware compatibility. */
#include "furi_hal_crypto.h"
#include "furi_hal_random.h"
#include "host_crypto.h"
#include "flipper_crypto.h"
#include "selftest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void furi_hal_random_fill_buf(uint8_t* p,uint32_t n) { if(!host_crypto.random(p,n)) abort(); }
FuriHalCryptoGCMState furi_hal_crypto_gcm_encrypt_and_tag(const uint8_t* k,const uint8_t* iv,const uint8_t* a,size_t an,const uint8_t* p,uint8_t* out,size_t n,uint8_t* tag) {
    return host_crypto.seal(k,iv,a,an,p,n,out,tag)?FuriHalCryptoGCMStateOk:FuriHalCryptoGCMStateError;
}
FuriHalCryptoGCMState furi_hal_crypto_gcm_decrypt_and_verify(const uint8_t* k,const uint8_t* iv,const uint8_t* a,size_t an,const uint8_t* p,uint8_t* out,size_t n,const uint8_t* tag) {
    return host_crypto.open(k,iv,a,an,p,n,tag,out)?FuriHalCryptoGCMStateOk:FuriHalCryptoGCMStateAuthFailure;
}
static void progress(const char* s) { printf("Checking adapter: %s\n",s); }
int main(void) {
    const char* failed=null_selftest(&flipper_crypto,progress);
    if(failed) { fprintf(stderr,"FAIL adapter: %s\n",failed); return 1; }
    uint8_t a[32],b[32],salt[16]={0};
    const char* pw="test only random words";
    if(!flipper_crypto.pbkdf2(pw,strlen(pw),salt,a)||!host_crypto.pbkdf2(pw,strlen(pw),salt,b)||memcmp(a,b,32)) return 1;
    puts("PASS BearSSL adapter with substituted desktop AES/RNG (not hardware)");
    return 0;
}
