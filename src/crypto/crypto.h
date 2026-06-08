/* crypto.h - self-contained crypto primitives for SignVM (pure C, no deps).
 *
 * All hash functions write raw (binary) digests. Encoding (hex/base64) is a
 * separate step, exposed as its own opcodes in the VM.
 */
#ifndef SIGNVM_CRYPTO_H
#define SIGNVM_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* ---- digest sizes ---- */
#define MD5_DIGEST_LEN     16
#define SHA1_DIGEST_LEN    20
#define SHA256_DIGEST_LEN  32
#define SHA512_DIGEST_LEN  64

/* ---- MD5 (RFC 1321) ---- */
void md5(const uint8_t *msg, size_t len, uint8_t out[MD5_DIGEST_LEN]);

/* ---- SHA-1 (FIPS 180-4) ---- */
void sha1(const uint8_t *msg, size_t len, uint8_t out[SHA1_DIGEST_LEN]);

/* ---- SHA-256 (FIPS 180-4) ---- */
void sha256(const uint8_t *msg, size_t len, uint8_t out[SHA256_DIGEST_LEN]);

/* ---- SHA-512 (FIPS 180-4) - also used internally by Ed25519 ---- */
void sha512(const uint8_t *msg, size_t len, uint8_t out[SHA512_DIGEST_LEN]);

/* ---- HMAC (RFC 2104) ---- */
void hmac_sha256(const uint8_t *key, size_t keylen,
                 const uint8_t *msg, size_t msglen,
                 uint8_t out[SHA256_DIGEST_LEN]);
void hmac_md5(const uint8_t *key, size_t keylen,
              const uint8_t *msg, size_t msglen,
              uint8_t out[MD5_DIGEST_LEN]);
void hmac_sha1(const uint8_t *key, size_t keylen,
               const uint8_t *msg, size_t msglen,
               uint8_t out[SHA1_DIGEST_LEN]);

/* ---- CRC-32 (IEEE 802.3, reflected) ---- */
uint32_t crc32_ieee(const uint8_t *data, size_t len);

/* ---- Base64 (RFC 4648) ----
 * *_url variants use the URL/filename-safe alphabet ('-' '_') and no padding.
 * Encoders return a malloc'd NUL-terminated string (caller frees) and set
 * *outlen to the length excluding the NUL, or NULL on allocation failure.
 * The decoder returns a malloc'd buffer (caller frees) or NULL on bad input.
 */
char    *base64_encode(const uint8_t *in, size_t inlen, size_t *outlen, int url_safe);
uint8_t *base64_decode(const char *in, size_t inlen, size_t *outlen);

/* ---- Hex ----
 * hex_encode returns lowercase, malloc'd, NUL-terminated (caller frees).
 * hex_decode returns malloc'd bytes (caller frees) or NULL on bad input.
 */
char    *hex_encode(const uint8_t *in, size_t inlen, size_t *outlen);
uint8_t *hex_decode(const char *in, size_t inlen, size_t *outlen);

/* ---- URL percent-encoding (RFC 3986) ----
 * Unreserved bytes (A-Z a-z 0-9 - . _ ~) pass through; all others become %XX
 * (uppercase). url_encode returns malloc'd NUL-terminated text. url_decode
 * reverses %XX (returns NULL on a malformed escape).
 */
char    *url_encode(const uint8_t *in, size_t inlen, size_t *outlen);
uint8_t *url_decode(const char *in, size_t inlen, size_t *outlen);

/* ---- AES-CBC with PKCS#7 padding ----
 * keylen must be 16, 24, or 32 (AES-128/192/256); iv is 16 bytes. Both return
 * a malloc'd buffer (caller frees) and set *outlen, or NULL on bad arguments
 * (and, for decrypt, bad length or padding).
 */
uint8_t *aes_cbc_encrypt(const uint8_t *key, size_t keylen, const uint8_t iv[16],
                         const uint8_t *pt, size_t ptlen, size_t *outlen);
uint8_t *aes_cbc_decrypt(const uint8_t *key, size_t keylen, const uint8_t iv[16],
                         const uint8_t *ct, size_t ctlen, size_t *outlen);

/* ---- Ed25519 (RFC 8032), ported from TweetNaCl (public domain) ----
 * Signing is deterministic. A "seed" is the 32-byte private key.
 */
#define ED25519_SEED_LEN   32
#define ED25519_PUBKEY_LEN 32
#define ED25519_SIG_LEN    64

/* Derive the 32-byte public key from a 32-byte seed. */
void ed25519_pubkey_from_seed(const uint8_t seed[ED25519_SEED_LEN],
                              uint8_t pk[ED25519_PUBKEY_LEN]);

/* Produce a 64-byte detached signature over msg using the 32-byte seed. */
void ed25519_sign(const uint8_t *msg, size_t msglen,
                  const uint8_t seed[ED25519_SEED_LEN],
                  uint8_t sig[ED25519_SIG_LEN]);

/* Verify a detached signature. Returns 1 on success, 0 on failure. */
int ed25519_verify(const uint8_t *msg, size_t msglen,
                   const uint8_t sig[ED25519_SIG_LEN],
                   const uint8_t pk[ED25519_PUBKEY_LEN]);

#endif /* SIGNVM_CRYPTO_H */
