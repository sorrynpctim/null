#include "host_crypto.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <limits.h>
static int rng(uint8_t *p,size_t n){return n<=INT_MAX&&RAND_bytes(p,(int)n)==1;}
static int pub(const uint8_t *sk,uint8_t *pk){EVP_PKEY *p=EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,NULL,sk,32);size_t n=32;int ok=p&&EVP_PKEY_get_raw_public_key(p,pk,&n)==1&&n==32;EVP_PKEY_free(p);return ok;}
static int dh(const uint8_t *sk,const uint8_t *pk,uint8_t *out){EVP_PKEY *a=EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,NULL,sk,32),*b=EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,NULL,pk,32);EVP_PKEY_CTX *c=a?EVP_PKEY_CTX_new(a,NULL):NULL;size_t n=32;int ok=c&&b&&EVP_PKEY_derive_init(c)==1&&EVP_PKEY_derive_set_peer(c,b)==1&&EVP_PKEY_derive(c,out,&n)==1&&n==32;EVP_PKEY_CTX_free(c);EVP_PKEY_free(a);EVP_PKEY_free(b);return ok;}
static int sha(const uint8_t *p,size_t n,uint8_t *out){unsigned int l=0;return EVP_Digest(p,n,out,&l,EVP_sha256(),NULL)==1&&l==32;}
static int mac(const uint8_t *k,size_t kn,const uint8_t *p,size_t n,uint8_t *out){unsigned int l=0;return kn<=INT_MAX&&HMAC(EVP_sha256(),k,(int)kn,p,n,out,&l)!=NULL&&l==32;}
static int pbkdf(const char *pw,size_t n,const uint8_t *salt,uint8_t *out){return n<=INT_MAX&&PKCS5_PBKDF2_HMAC(pw,(int)n,salt,16,600000,EVP_sha256(),32,out)==1;}
static int seal(const uint8_t *k,const uint8_t *iv,const uint8_t *aad,size_t an,const uint8_t *p,size_t n,uint8_t *out,uint8_t *tag){EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();int l=0,m=0,ok=0;if(c&&n<=INT_MAX&&an<=INT_MAX&&EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,k,iv)==1&&EVP_EncryptUpdate(c,NULL,&l,aad,(int)an)==1&&EVP_EncryptUpdate(c,out,&l,p,(int)n)==1&&EVP_EncryptFinal_ex(c,out+l,&m)==1&&(size_t)(l+m)==n&&EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag)==1)ok=1;EVP_CIPHER_CTX_free(c);return ok;}
static int open_(const uint8_t *k,const uint8_t *iv,const uint8_t *aad,size_t an,const uint8_t *p,size_t n,const uint8_t *tag,uint8_t *out){EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();int l=0,m=0,ok=0;if(c&&n<=INT_MAX&&an<=INT_MAX&&EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),NULL,k,iv)==1&&EVP_DecryptUpdate(c,NULL,&l,aad,(int)an)==1&&EVP_DecryptUpdate(c,out,&l,p,(int)n)==1&&EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,(void *)tag)==1&&EVP_DecryptFinal_ex(c,out+l,&m)==1&&(size_t)(l+m)==n)ok=1;EVP_CIPHER_CTX_free(c);if(!ok)null_wipe(out,n);return ok;}
const NullCrypto host_crypto={rng,pub,dh,sha,mac,pbkdf,seal,open_};
