/* hex.c - lowercase hex encode/decode. */
#include "crypto.h"
#include <stdlib.h>

char *hex_encode(const uint8_t *in, size_t inlen, size_t *outlen) {
    static const char d[] = "0123456789abcdef";
    char *out = (char *)malloc(inlen * 2 + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < inlen; i++) {
        out[i*2]   = d[in[i] >> 4];
        out[i*2+1] = d[in[i] & 0x0f];
    }
    out[inlen * 2] = '\0';
    if (outlen) *outlen = inlen * 2;
    return out;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

uint8_t *hex_decode(const char *in, size_t inlen, size_t *outlen) {
    if (inlen % 2 != 0) return NULL;
    uint8_t *out = (uint8_t *)malloc(inlen / 2 + 1);
    if (!out) return NULL;
    for (size_t i = 0; i < inlen; i += 2) {
        int hi = hexval(in[i]), lo = hexval(in[i+1]);
        if (hi < 0 || lo < 0) { free(out); return NULL; }
        out[i/2] = (uint8_t)((hi << 4) | lo);
    }
    if (outlen) *outlen = inlen / 2;
    return out;
}
