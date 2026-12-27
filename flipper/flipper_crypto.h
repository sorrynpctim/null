#ifndef NULL_FLIPPER_CRYPTO_H
#define NULL_FLIPPER_CRYPTO_H
#include "null_core.h"
extern const NullCrypto flipper_crypto;
/* Optional app-thread callback; zero cancels unlock. Clear before exit. */
void null_crypto_set_yield_hook(int (*hook)(void*),void* context);
#endif
