#include "flipper_crypto.h"
#include "null_fast.h"
#include <furi.h>
#include <furi_hal_crypto.h>
#include <furi_hal_random.h>
#include "null_bearssl.h"
#include <string.h>

static int rng(uint8_t* out, size_t n) {
    if(n > UINT32_MAX) return 0;
    furi_hal_random_fill_buf(out, (uint32_t)n);
    return 1;
}
/* Scalar order confirmed against RFC 7748 vectors on the device. */
static int dh(const uint8_t* sk, const uint8_t* pk, uint8_t* out) {
    uint8_t scalar[32];
    memcpy(scalar, sk, sizeof scalar);
    memcpy(out, pk, 32);
    unsigned ok = br_ec_c25519_m31.mul(out, 32, scalar, 32, BR_EC_curve25519);
    uint8_t nonzero = 0;
    for(size_t i = 0; i < 32; ++i) nonzero |= out[i];
    null_wipe(scalar, sizeof scalar);
    if(!ok || !nonzero) { null_wipe(out, 32); return 0; }
    return 1;
}
static int pub(const uint8_t* sk, uint8_t* pk) {
    static const uint8_t base[32] = {9};
    return dh(sk, base, pk);
}
static int sha(const uint8_t* p, size_t n, uint8_t* out) {
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    if(n) br_sha256_update(&ctx, p, n);
    br_sha256_out(&ctx, out);
    null_wipe(&ctx, sizeof ctx);
    return 1;
}
static int prf(void* opaque, const uint8_t* p, size_t n, uint8_t out[32]) {
    br_hmac_context ctx;
    br_hmac_init(&ctx, (const br_hmac_key_context*)opaque, 32);
    if(n) br_hmac_update(&ctx, p, n);
    size_t written = br_hmac_out(&ctx, out);
    null_wipe(&ctx, sizeof ctx);
    return written == 32;
}
static int mac(const uint8_t* k, size_t kn, const uint8_t* p, size_t n, uint8_t* out) {
    br_hmac_key_context ctx;
    br_hmac_key_init(&ctx, &br_sha256_vtable, k, kn);
    int ok = prf(&ctx, p, n, out);
    null_wipe(&ctx, sizeof ctx);
    return ok;
}
static int (*yield_hook)(void*);
static void* yield_context;
void null_crypto_set_yield_hook(int (*hook)(void*),void* context) {
    yield_hook=hook;yield_context=context;
}
static int yield_cpu(void) {
    furi_delay_tick(1);
    return !yield_hook||yield_hook(yield_context);
}
static int pbkdf(const char* pw, size_t n, const uint8_t* salt, uint8_t* out) {
    return null_fast_pbkdf2(pw, n, salt, NULL_PBKDF2_ROUNDS, out, yield_cpu);
}
static int seal(const uint8_t* k, const uint8_t* iv, const uint8_t* aad, size_t an,
                const uint8_t* p, size_t n, uint8_t* out, uint8_t* tag) {
    int ok = furi_hal_crypto_gcm_encrypt_and_tag(k, iv, aad, an, p, out, n, tag) ==
             FuriHalCryptoGCMStateOk;
    if(!ok) { null_wipe(out, n); null_wipe(tag, 16); }
    return ok;
}
static int open_(const uint8_t* k, const uint8_t* iv, const uint8_t* aad, size_t an,
                 const uint8_t* p, size_t n, const uint8_t* tag, uint8_t* out) {
    int ok = furi_hal_crypto_gcm_decrypt_and_verify(k, iv, aad, an, p, out, n, tag) ==
             FuriHalCryptoGCMStateOk;
    if(!ok) null_wipe(out, n);
    return ok;
}
const NullCrypto flipper_crypto = {rng, pub, dh, sha, mac, pbkdf, seal, open_};
