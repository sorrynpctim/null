# Null binary format v1

All offsets are zero-based; integers are big-endian; lengths are bytes. Text filenames use strict UTF-8. Passphrases use ASCII (new passwords: letters, digits, space, underscore, 12–64 characters; legacy unlock accepts printable ASCII 12–64). No normalization. All formats have version byte 01.

## Public key — 37 bytes

| Offset | Length | Value |
|---|---:|---|
| 0 | 4 | ASCII NPUB |
| 4 | 1 | version |
| 5 | 32 | raw X25519 public key |

## Recovery file — 117 bytes

| Offset | Length | Value |
|---|---:|---|
| 0 | 4 | ASCII NKEY |
| 4 | 1 | version |
| 5 | 4 | PBKDF2 iteration count (600000; 00 09 27 c0) |
| 9 | 16 | random salt |
| 25 | 12 | random AES-GCM nonce |
| 37 | 32 | raw public key |
| 69 | 32 | encrypted raw X25519 private key |
| 101 | 16 | GCM authentication tag |

Derive 32-byte wrapping key with PBKDF2-HMAC-SHA256, encrypt with AES-256-GCM; AAD is bytes 0–68 inclusive. Upon unlock, derive public key from private and compare to header. Passphrase change uses fresh salt and nonce and retains same key pair (web implements this; C change operation still pending).

## Encrypted file — .null

| Offset | Length | Value |
|---|---:|---|
| 0 | 4 | ASCII NULL |
| 4 | 1 | version |
| 5 | 32 | SHA-256 of raw recipient public key |
| 37 | 32 | HPKE encapsulated X25519 public key |
| 69 | variable | encrypted payload |
| end − 16 | 16 | GCM authentication tag |

RFC 9180 base mode (0), KEM 0x0020, KDF 0x0001, AEAD 0x0002. HPKE info is exactly ASCII `null.file.v1` (12 bytes, no terminator), sequence number zero. AAD is bytes 0–68 inclusive. Payload: 2-byte filename length, filename bytes (1–255), file contents (0–16 MiB in web prototype). Never release unauthenticated plaintext. Reject nonportable names, separators, control characters, invalid UTF-8, reserved device names and trailing dot/space. Length overhead 87 + filename bytes. The Flipper replaces the final extension with .null; the web app generates a random outer filename. Neither naming convention affects the encrypted contents. The file size and recipient fingerprint are public. Base-mode HPKE does not authenticate the identity of the sender.
