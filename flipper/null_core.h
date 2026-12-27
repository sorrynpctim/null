#ifndef NULL_CORE_H
#define NULL_CORE_H
#include <stddef.h>
#include <stdint.h>
#define NULL_HEADER 69u
#define NULL_TAG 16u
#define NULL_KEY_FILE 117u
#define NULL_PUBLIC_FILE 37u
#define NULL_MAX_NAME 255u
#define NULL_MAX_FILE (16u*1024u*1024u)
/* Backend functions return 1 on success, 0 on failure. Buffers do not overlap. */
typedef struct {
 int (*random)(uint8_t *, size_t);
 int (*public_key)(const uint8_t *, uint8_t *);
 int (*dh)(const uint8_t *, const uint8_t *, uint8_t *);
 int (*sha256)(const uint8_t *, size_t, uint8_t *);
 int (*hmac)(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
 int (*pbkdf2)(const char *, size_t, const uint8_t *, uint8_t *);
 int (*seal)(const uint8_t *,const uint8_t *,const uint8_t *,size_t,const uint8_t *,size_t,uint8_t *,uint8_t *);
 int (*open)(const uint8_t *,const uint8_t *,const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,uint8_t *);
} NullCrypto;
void null_wipe(void *p, size_t n);
/* Exact Stage 9 recovery format. Output key material wiped on failure. */
int null_unlock(const NullCrypto *, const uint8_t *,size_t,const char *,uint8_t priv[32],uint8_t pub[32]);
int null_create(const NullCrypto *, const char *,uint8_t recovery[117],uint8_t public_file[37]);
/* Create a verified recovery file and return its session keys with one KDF.
   All outputs are wiped on failure. The caller must wipe the private key. */
int null_create_unlocked(const NullCrypto *,const char *,uint8_t recovery[117],
                         uint8_t public_file[37],uint8_t priv[32],uint8_t pub[32]);
/* RFC 9180 base-mode key schedule, sequence 0. info limited to 64 bytes here. */
int null_hpke(const NullCrypto *,const uint8_t priv[32],const uint8_t other[32],const uint8_t ep[32],const uint8_t recipient[32],const uint8_t *info,size_t info_len,uint8_t key[32],uint8_t nonce[12]);
/* Caller provides distinct buffers. Scratch is always wiped by seal.
   On success open returns authenticated payload (2-byte name length, name, data).
   Caller must wipe payload after use. No I/O or deletion is performed. */
int null_seal(const NullCrypto *,const uint8_t pub[32],const uint8_t *name,size_t name_len,const uint8_t *data,size_t len,uint8_t *scratch,size_t scratch_cap,uint8_t *out,size_t cap,size_t *written);
int null_open(const NullCrypto *,const uint8_t priv[32],const uint8_t pub[32],const uint8_t *file,size_t len,uint8_t *payload,size_t cap,size_t *name_len,size_t *data_len);
int null_safe_name(const uint8_t *,size_t);
#endif
