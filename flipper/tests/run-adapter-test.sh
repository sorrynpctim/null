#!/bin/sh
set -eu
cd "$(dirname "$0")"
lib=../lib/bearssl
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
${CC:-cc} -std=c11 -O3 -Wall -Wextra -I.. -Ihal-shim -I"$lib/inc" -I"$lib/src" \
  ../null_core.c ../null_fast.c ../sha_unrolled.c ../flipper_crypto.c selftest.c \
  "$lib/src/ec/ec_c25519_m31.c" "$lib/src/hash/sha2small.c" "$lib/src/mac/hmac.c" "$lib"/src/codec/*.c \
  host_crypto.c test_adapter.c $(pkg-config --cflags --libs openssl) -o "$tmp/test-adapter"
"$tmp/test-adapter"
