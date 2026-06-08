/* base64.c - Base64 standard + URL-safe (RFC 4648). */
#include "crypto.h"
#include <stdlib.h>

static const char ENC_STD[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char ENC_URL[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

char *base64_encode(const uint8_t *in, size_t inlen, size_t *outlen, int url_safe) {
    const char *alpha = url_safe ? ENC_URL : ENC_STD;
    /* URL-safe variant emits no padding. */
    size_t groups = inlen / 3, rem = inlen % 3;
    size_t n = groups * 4;
    if (rem) n += url_safe ? (rem + 1) : 4;
    char *out = (char *)malloc(n + 1);
    if (!out) return NULL;

    size_t o = 0, i = 0;
    for (; i + 3 <= inlen; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i+1] << 8) | in[i+2];
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        out[o++] = alpha[(v >> 6) & 63];
        out[o++] = alpha[v & 63];
    }
    if (rem == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        if (!url_safe) { out[o++] = '='; out[o++] = '='; }
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i+1] << 8);
        out[o++] = alpha[(v >> 18) & 63];
        out[o++] = alpha[(v >> 12) & 63];
        out[o++] = alpha[(v >> 6) & 63];
        if (!url_safe) out[o++] = '=';
    }
    out[o] = '\0';
    if (outlen) *outlen = o;
    return out;
}

static int b64val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1; /* '=' and anything else */
}

uint8_t *base64_decode(const char *in, size_t inlen, size_t *outlen) {
    /* Accepts both standard and URL-safe alphabets; padding optional. */
    uint8_t *out = (uint8_t *)malloc(inlen / 4 * 3 + 3);
    if (!out) return NULL;

    int quad[4], qn = 0;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        char c = in[i];
        if (c == '=' || c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        int v = b64val(c);
        if (v < 0) { free(out); return NULL; }
        quad[qn++] = v;
        if (qn == 4) {
            out[o++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
            out[o++] = (uint8_t)((quad[1] << 4) | (quad[2] >> 2));
            out[o++] = (uint8_t)((quad[2] << 6) | quad[3]);
            qn = 0;
        }
    }
    if (qn == 1) { free(out); return NULL; } /* impossible length */
    if (qn == 2) {
        out[o++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
    } else if (qn == 3) {
        out[o++] = (uint8_t)((quad[0] << 2) | (quad[1] >> 4));
        out[o++] = (uint8_t)((quad[1] << 4) | (quad[2] >> 2));
    }
    if (outlen) *outlen = o;
    return out;
}
