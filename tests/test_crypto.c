/* test_crypto.c - known-answer tests for the crypto primitives. */
#include "../src/crypto/crypto.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int fails = 0;

static char *hx(const uint8_t *b, size_t n) {
    static char buf[4][512];
    static int k = 0;
    char *o = buf[k++ & 3];
    for (size_t i = 0; i < n; i++) snprintf(o + i*2, 3, "%02x", b[i]);
    o[n*2] = 0;
    return o;
}

static void eq(const char *name, const char *got, const char *want) {
    if (strcmp(got, want) != 0) {
        printf("FAIL %s\n  got : %s\n  want: %s\n", name, got, want);
        fails++;
    } else {
        printf("ok   %s\n", name);
    }
}

int main(void) {
    uint8_t d[64];

    md5((const uint8_t*)"abc", 3, d);
    eq("md5(abc)", hx(d, 16), "900150983cd24fb0d6963f7d28e17f72");
    md5((const uint8_t*)"", 0, d);
    eq("md5('')", hx(d, 16), "d41d8cd98f00b204e9800998ecf8427e");

    sha256((const uint8_t*)"abc", 3, d);
    eq("sha256(abc)", hx(d, 32), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    sha256((const uint8_t*)"", 0, d);
    eq("sha256('')", hx(d, 32), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    sha512((const uint8_t*)"abc", 3, d);
    eq("sha512(abc)", hx(d, 64),
       "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
       "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    const char *m = "The quick brown fox jumps over the lazy dog";
    hmac_sha256((const uint8_t*)"key", 3, (const uint8_t*)m, strlen(m), d);
    eq("hmac_sha256", hx(d, 32), "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
    hmac_md5((const uint8_t*)"key", 3, (const uint8_t*)m, strlen(m), d);
    eq("hmac_md5", hx(d, 16), "80070713463e7749b90c2dc24911e275");

    size_t ol;
    char *b = base64_encode((const uint8_t*)"hello world!!", 13, &ol, 0);
    eq("b64_std", b, "aGVsbG8gd29ybGQhIQ==");  free(b);
    b = base64_encode((const uint8_t*)"hello world!!", 13, &ol, 1);
    eq("b64_url", b, "aGVsbG8gd29ybGQhIQ");    free(b);
    uint8_t *db = base64_decode("aGVsbG8gd29ybGQhIQ==", 20, &ol);
    eq("b64_dec", hx(db, ol), hx((const uint8_t*)"hello world!!", 13)); free(db);

    /* Ed25519: seed = 00..1f, reference from OpenSSL. */
    uint8_t seed[32]; for (int i = 0; i < 32; i++) seed[i] = (uint8_t)i;
    uint8_t pk[32], sig[64];
    ed25519_pubkey_from_seed(seed, pk);
    eq("ed25519_pubkey", hx(pk, 32),
       "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
    ed25519_sign((const uint8_t*)"abc", 3, seed, sig);
    eq("ed25519_sign(abc)", hx(sig, 64),
       "cc46d62d3754f41754b27b6ea2cb2c272bafa7a5a1f6062bd060f414e50caaea"
       "c2da66ad39cef4424a90236ea907b7d8057e3443dc5abfc9986967ee7213a407");

    int v = ed25519_verify((const uint8_t*)"abc", 3, sig, pk);
    eq("ed25519_verify ok", v ? "1" : "0", "1");
    sig[0] ^= 1;
    v = ed25519_verify((const uint8_t*)"abc", 3, sig, pk);
    eq("ed25519_verify tamper", v ? "1" : "0", "0");

    /* SHA-1 / HMAC-SHA1 */
    sha1((const uint8_t*)"abc", 3, d);
    eq("sha1(abc)", hx(d, 20), "a9993e364706816aba3e25717850c26c9cd0d89d");
    hmac_sha1((const uint8_t*)"key", 3, (const uint8_t*)m, strlen(m), d);
    eq("hmac_sha1", hx(d, 20), "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");

    /* CRC-32 (4-byte big-endian) */
    uint32_t cc = crc32_ieee((const uint8_t*)"123456789", 9);
    uint8_t cb[4] = { (uint8_t)(cc>>24),(uint8_t)(cc>>16),(uint8_t)(cc>>8),(uint8_t)cc };
    eq("crc32(123456789)", hx(cb, 4), "cbf43926");

    /* URL percent-encoding */
    char *u = url_encode((const uint8_t*)"a b/c?=&", 8, &ol);
    eq("url_encode", u, "a%20b%2Fc%3F%3D%26"); free(u);

    /* AES-CBC + PKCS7 (vs OpenSSL) */
    uint8_t k16[16], k32[32], iv[16];
    for (int i=0;i<16;i++){ k16[i]=(uint8_t)i; iv[i]=(uint8_t)(0x10+i); }
    for (int i=0;i<32;i++) k32[i]=(uint8_t)i;
    const char *pt = "Hello, SignVM!!"; size_t ptl = 15;
    uint8_t *ct = aes_cbc_encrypt(k16, 16, iv, (const uint8_t*)pt, ptl, &ol);
    eq("aes128_cbc", hx(ct, ol), "cee7157dd785d872218a16b940911e82");
    size_t pl; uint8_t *dec = aes_cbc_decrypt(k16, 16, iv, ct, ol, &pl);
    eq("aes128 roundtrip", hx(dec, pl), hx((const uint8_t*)pt, ptl));
    free(ct); free(dec);
    ct = aes_cbc_encrypt(k32, 32, iv, (const uint8_t*)pt, ptl, &ol);
    eq("aes256_cbc", hx(ct, ol), "da9c08df3aed8e2596cc4372a5253bea"); free(ct);

    printf("\n%s (%d failure%s)\n", fails ? "FAILED" : "ALL PASS", fails, fails==1?"":"s");
    return fails ? 1 : 0;
}
