#ifndef NULL_FAST_H
#define NULL_FAST_H
#include <stddef.h>
#include <stdint.h>
#define NULL_PBKDF2_ROUNDS 600000u
/* Null v1 accepts at most 64 printable ASCII bytes. This specialized KDF
 * A yield callback can return zero to cancel. It intentionally only supports a single 32-byte PBKDF2 output and 16-byte salt. */
int null_fast_pbkdf2(const char* pw,size_t n,const uint8_t salt[16],uint32_t rounds,
                     uint8_t out[32],int (*yield_cpu)(void));
void null_sha256_compress(const uint8_t block[64],uint32_t state[8]);
#endif
