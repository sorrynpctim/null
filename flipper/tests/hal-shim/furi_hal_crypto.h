#ifndef TEST_CRYPTO_H
#define TEST_CRYPTO_H
#include <stdint.h>
#include <stddef.h>
typedef enum { FuriHalCryptoGCMStateOk, FuriHalCryptoGCMStateError, FuriHalCryptoGCMStateAuthFailure } FuriHalCryptoGCMState;
FuriHalCryptoGCMState furi_hal_crypto_gcm_encrypt_and_tag(const uint8_t*,const uint8_t*,const uint8_t*,size_t,const uint8_t*,uint8_t*,size_t,uint8_t*);
FuriHalCryptoGCMState furi_hal_crypto_gcm_decrypt_and_verify(const uint8_t*,const uint8_t*,const uint8_t*,size_t,const uint8_t*,uint8_t*,size_t,const uint8_t*);
#endif
