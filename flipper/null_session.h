#ifndef NULL_SESSION_H
#define NULL_SESSION_H
#include "null_core.h"
#include <stdbool.h>

typedef struct {
    uint8_t priv[32];
    uint8_t pub[32];
    bool unlocked;
} NullSession;
/* All functions run on the app thread. Initialize with {0}.
 * Password buffer is consumed and wiped, even after a failed unlock.
 * No persistence. Caller owns all data buffers. */
void null_session_lock(NullSession*s);
bool null_session_unlock(NullSession*s,const NullCrypto*c,const uint8_t*recovery,
                         size_t recovery_size,char*password,size_t password_capacity);
bool null_session_create(NullSession*s,const NullCrypto*c,char*password,size_t password_capacity,
                         uint8_t recovery[NULL_KEY_FILE]);
bool null_session_open(NullSession*s,const NullCrypto*c,const uint8_t*file,size_t file_size,
                       uint8_t*payload,size_t capacity,size_t*name_len,size_t*data_len);
bool null_session_is_zero(const NullSession*s);
#endif
