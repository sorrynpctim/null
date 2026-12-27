#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
if [ "${1:-}" != "--openssl" ]; then
    lib="../lib/bearssl"
    ${CC:-cc} -std=c11 -O3 -Wall -Wextra -I.. -Imock -I"$lib/inc" -I"$lib/src" \
        ../null_core.c ../null_session.c ../null_stream.c ../vault_io.c \
        "$lib/src/symcipher/aes_ct.c" "$lib/src/symcipher/aes_ct_enc.c" "$lib/src/symcipher/aes_ct_ctr.c" \
        "$lib/src/hash/ghash_ctmul32.c" "$lib/src/aead/gcm.c" "$lib"/src/codec/*.c \
        host_crypto.c mock_storage.c test_io.c $(pkg-config --cflags --libs openssl) -o "$tmp/test"
else
    ${CC:-cc} -std=c11 -O3 -Wall -Wextra -Werror -DNULL_HOST_STREAM -I.. -Imock \
        ../null_core.c ../null_session.c ../null_stream.c ../vault_io.c \
        host_crypto.c mock_storage.c test_io.c $(pkg-config --cflags --libs openssl) -o "$tmp/test"
fi
"$tmp/test" "$tmp"
