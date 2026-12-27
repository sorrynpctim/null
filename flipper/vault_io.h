#ifndef VAULT_IO_H
#define VAULT_IO_H
#include "null_session.h"
#include <storage/storage.h>
#define VAULT_DIR "/ext/apps_data/null"
#define VAULT_KEY VAULT_DIR "/null.key"
#define VAULT_PUBLIC VAULT_DIR "/null.pub"
#define VAULT_EXPORT "/ext/null-export"
#define VAULT_LIMIT NULL_MAX_FILE
#define VAULT_PATH 512u
#define VAULT_CIPHER_LIMIT (VAULT_LIMIT+NULL_MAX_NAME+87u)
typedef enum {
    VaultOk,VaultInput,VaultLimit,VaultMemory,VaultCrypto,VaultExists,VaultWrite,VaultWrongKey,
    VaultOriginalKept,VaultKeyChanged,VaultCancelled
} VaultResult;
typedef bool (*VaultProgress)(void*context,const char*phase,uint32_t done,uint32_t total);
bool vault_valid_recovery(const uint8_t key[NULL_KEY_FILE]);
bool vault_read_key(Storage*s,const char*path,uint8_t key[NULL_KEY_FILE]);
bool vault_save_key(Storage*s,const uint8_t key[NULL_KEY_FILE]);
bool vault_export_keys(Storage*s,const uint8_t key[NULL_KEY_FILE]);
bool vault_pin_key(Storage*s,const uint8_t key[NULL_KEY_FILE]);
bool vault_key_ready(Storage*s,const uint8_t key[NULL_KEY_FILE]);
bool vault_path_ok(const char*path);
bool vault_encryptable(const char*path);
bool vault_cipher_path(const char*path);
const char* vault_basename(const char*path);
VaultResult vault_check_cipher(Storage*s,const NullCrypto*c,const uint8_t pub[32],const char*path);
VaultResult vault_encrypt(Storage*s,const NullCrypto*c,const uint8_t recovery[NULL_KEY_FILE],
    const char*path,char out[VAULT_PATH],VaultProgress progress,void*ctx);
VaultResult vault_decrypt(Storage*s,const NullCrypto*c,NullSession*session,
    const char*path,char out[VAULT_PATH],VaultProgress progress,void*ctx);
#endif
