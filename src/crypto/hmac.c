/* hmac.c - HMAC (RFC 2104) over SHA-256 and MD5 (both 64-byte block). */
#include "crypto.h"
#include <string.h>
#include <stdlib.h>

#define HMAC_BLOCK 64  /* block size of MD5 and SHA-256 */

static void hmac_generic(void (*hashfn)(const uint8_t *, size_t, uint8_t *),
                         size_t digestlen,
                         const uint8_t *key, size_t keylen,
                         const uint8_t *msg, size_t msglen,
                         uint8_t *out) {
    uint8_t k[HMAC_BLOCK];
    uint8_t khash[SHA512_DIGEST_LEN]; /* big enough for any digest used here */
    uint8_t ipad[HMAC_BLOCK], opad[HMAC_BLOCK];
    uint8_t inner[SHA512_DIGEST_LEN];

    if (keylen > HMAC_BLOCK) {
        hashfn(key, keylen, khash);
        key = khash;
        keylen = digestlen;
    }
    memset(k, 0, HMAC_BLOCK);
    memcpy(k, key, keylen);
    for (size_t i = 0; i < HMAC_BLOCK; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    /* inner = H(ipad || msg) */
    uint8_t *buf = (uint8_t *)malloc(HMAC_BLOCK + msglen);
    if (!buf) { memset(out, 0, digestlen); return; }
    memcpy(buf, ipad, HMAC_BLOCK);
    if (msglen) memcpy(buf + HMAC_BLOCK, msg, msglen);
    hashfn(buf, HMAC_BLOCK + msglen, inner);
    free(buf);

    /* out = H(opad || inner) */
    uint8_t outer[HMAC_BLOCK + SHA512_DIGEST_LEN];
    memcpy(outer, opad, HMAC_BLOCK);
    memcpy(outer + HMAC_BLOCK, inner, digestlen);
    hashfn(outer, HMAC_BLOCK + digestlen, out);
}

void hmac_sha256(const uint8_t *key, size_t keylen,
                 const uint8_t *msg, size_t msglen,
                 uint8_t out[SHA256_DIGEST_LEN]) {
    hmac_generic(sha256, SHA256_DIGEST_LEN, key, keylen, msg, msglen, out);
}

void hmac_md5(const uint8_t *key, size_t keylen,
              const uint8_t *msg, size_t msglen,
              uint8_t out[MD5_DIGEST_LEN]) {
    hmac_generic(md5, MD5_DIGEST_LEN, key, keylen, msg, msglen, out);
}

void hmac_sha1(const uint8_t *key, size_t keylen,
               const uint8_t *msg, size_t msglen,
               uint8_t out[SHA1_DIGEST_LEN]) {
    hmac_generic(sha1, SHA1_DIGEST_LEN, key, keylen, msg, msglen, out);
}
