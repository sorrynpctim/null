#ifndef NULL_STREAM_H
#define NULL_STREAM_H
#include "null_core.h"
#include <stdbool.h>
#ifdef NULL_HOST_STREAM
#include <openssl/evp.h>
typedef struct {EVP_CIPHER_CTX*ctx;bool enc;} NullGcm;
#else
#include "null_bearssl.h"
typedef struct {br_aes_ct_ctr_keys aes;br_gcm_context gcm;bool enc;} NullGcm;
#endif
/* A single GCM record, not individually encrypted chunks. */
bool stream_start(NullGcm*g,const uint8_t key[32],const uint8_t nonce[12],const uint8_t header[69],bool encrypt);
bool stream_update(NullGcm*g,uint8_t*data,size_t n);
bool stream_finish(NullGcm*g,uint8_t tag[16]);
void stream_clear(NullGcm*g);
#endif
