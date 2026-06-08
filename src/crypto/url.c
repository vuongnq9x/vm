/* url.c - RFC 3986 percent-encoding. */
#include "crypto.h"
#include <stdlib.h>

static int unreserved(uint8_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
}

char *url_encode(const uint8_t *in, size_t inlen, size_t *outlen) {
    static const char hexd[] = "0123456789ABCDEF";
    size_t n = 0;
    for (size_t i = 0; i < inlen; i++) n += unreserved(in[i]) ? 1 : 3;
    char *out = (char *)malloc(n + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        if (unreserved(in[i])) {
            out[o++] = (char)in[i];
        } else {
            out[o++] = '%';
            out[o++] = hexd[in[i] >> 4];
            out[o++] = hexd[in[i] & 0x0f];
        }
    }
    out[o] = '\0';
    if (outlen) *outlen = o;
    return out;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

uint8_t *url_decode(const char *in, size_t inlen, size_t *outlen) {
    uint8_t *out = (uint8_t *)malloc(inlen ? inlen : 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        if (in[i] == '%') {
            if (i + 2 >= inlen) { free(out); return NULL; }
            int hi = hexval(in[i+1]), lo = hexval(in[i+2]);
            if (hi < 0 || lo < 0) { free(out); return NULL; }
            out[o++] = (uint8_t)((hi << 4) | lo);
            i += 2;
        } else {
            out[o++] = (uint8_t)in[i];
        }
    }
    if (outlen) *outlen = o;
    return out;
}
