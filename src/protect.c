/* protect.c - keyed hardening codec for SignVM containers.
 *
 * Pitaya-style protection, layered on top of a plain container so the VM core
 * stays untouched and testable. Everything is derived from a key and fully
 * reversible:
 *   1. opcode permutation  - each opcode byte b becomes perm[b], where perm is
 *      a key-derived permutation of 0..255. Operand bytes are left intact, so
 *      the instruction stream still decodes once the inverse map is applied.
 *   2. constant obfuscation - each constant's data is XORed with a key-derived
 *      keystream (per-constant domain separation by index).
 *   3. integrity tag - a trailing HMAC-SHA256(key, container) detects tampering.
 *
 * The container structure (lengths/offsets) is preserved; only opcode bytes and
 * constant *data* bytes change, so a hardened file still parses positionally.
 */
#include "signvm.h"
#include "crypto/crypto.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int perr(char *err, size_t errlen, const char *fmt, ...) {
    if (err && errlen) {
        va_list ap; va_start(ap, fmt); vsnprintf(err, errlen, fmt, ap); va_end(ap);
    }
    return -1;
}

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* ---- key-derived material ---- */

/* HMAC-SHA256 CTR keystream, domain-separated by (label, index). */
static void sv_prf(const uint8_t *key, size_t keylen, const char *label,
                   uint32_t index, uint8_t *out, size_t outlen) {
    size_t llen = strlen(label);
    uint8_t msg[64];
    size_t base = 0;
    if (llen > sizeof(msg) - 8) llen = sizeof(msg) - 8; /* labels are short */
    memcpy(msg, label, llen); base = llen;
    msg[base++] = (uint8_t)(index >> 24); msg[base++] = (uint8_t)(index >> 16);
    msg[base++] = (uint8_t)(index >> 8);  msg[base++] = (uint8_t)index;

    uint32_t ctr = 0;
    size_t off = 0;
    while (off < outlen) {
        msg[base]   = (uint8_t)(ctr >> 24); msg[base+1] = (uint8_t)(ctr >> 16);
        msg[base+2] = (uint8_t)(ctr >> 8);  msg[base+3] = (uint8_t)ctr;
        uint8_t blk[SHA256_DIGEST_LEN];
        hmac_sha256(key, keylen, msg, base + 4, blk);
        size_t n = outlen - off; if (n > sizeof blk) n = sizeof blk;
        memcpy(out + off, blk, n);
        off += n; ctr++;
    }
}

/* Build a key-derived permutation of 0..255 and its inverse (Fisher-Yates). */
static void sv_opcode_perm(const uint8_t *key, size_t keylen,
                           uint8_t perm[256], uint8_t inv[256]) {
    uint8_t ks[256 * 4];
    sv_prf(key, keylen, "svm-opperm", 0, ks, sizeof ks);
    for (int i = 0; i < 256; i++) perm[i] = (uint8_t)i;
    for (int i = 255; i > 0; i--) {
        uint32_t r = rd32(ks + (255 - i) * 4);
        int j = (int)(r % (uint32_t)(i + 1));
        uint8_t t = perm[i]; perm[i] = perm[j]; perm[j] = t;
    }
    for (int i = 0; i < 256; i++) inv[perm[i]] = (uint8_t)i;
}

static void sv_integrity_tag(const uint8_t *key, size_t keylen,
                             const uint8_t *data, size_t len, uint8_t tag[32]) {
    hmac_sha256(key, keylen, data, len, tag);
}

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

/* ---- operand widths (keyed by *logical* opcode) ---- */

/* On success sets *operand_len (bytes after the opcode) and returns 0;
 * returns -1 for an unknown opcode or truncated operand. */
static int operand_len(uint8_t op, const uint8_t *operands, size_t avail, size_t *operand_len_out) {
    size_t n;
    switch (op) {
        case OP_PUSH_CONST: case OP_JMP: case OP_JZ: n = 2; break;
        case OP_PUSH_INPUT: n = 1; break;
        case OP_SUBSTR:     n = 8; break;
        case OP_PUSH_IMM:
            if (avail < 2) return -1;
            n = 2 + (size_t)rd16(operands);
            break;
        /* word/register sub-layer operand widths */
        case OP_RSET:   n = 5; break;
        case OP_RADDI:  n = 6; break;
        case OP_RADD: case OP_RXOR: case OP_RAND: case OP_ROR:
        case OP_RROTR: case OP_RSHR: n = 3; break;
        case OP_RMOV: case OP_RNOT: case OP_MLDBE: case OP_MSTBE: case OP_MPUSH: n = 2; break;
        case OP_MLOAD: case OP_PAD64BE: n = 1; break;
        case OP_RJLT:   n = 4; break;
        case OP_HALT: case OP_DUP: case OP_SWAP: case OP_DROP: case OP_CONCAT:
        case OP_MD5: case OP_SHA1: case OP_SHA256: case OP_SHA512:
        case OP_HMAC_SHA256: case OP_HMAC_MD5: case OP_HMAC_SHA1:
        case OP_ED25519_SIGN: case OP_ED25519_PUB:
        case OP_BASE64: case OP_BASE64URL: case OP_BASE64DEC:
        case OP_HEX: case OP_HEXDEC: case OP_URLENC: case OP_URLDEC:
        case OP_CRC32: case OP_AES_CBC_ENC: case OP_AES_CBC_DEC:
        case OP_LEN: case OP_EQ: case OP_OUTPUT:
            n = 0; break;
        default: return -1;
    }
    if (n > avail) return -1;
    *operand_len_out = n;
    return 0;
}

/* Walk the code, replacing each opcode byte using map[]. When `inverse` is
 * non-zero the code is permuted (apply inv to recover the logical opcode used
 * for width lookup); otherwise the code is logical (use the byte directly). */
static int remap_code(uint8_t *code, size_t len, const uint8_t map[256], int inverse) {
    size_t p = 0;
    while (p < len) {
        uint8_t b = code[p];
        uint8_t logical = inverse ? map[b] : b;
        size_t olen;
        if (operand_len(logical, code + p + 1, len - p - 1, &olen) != 0) return -1;
        code[p] = inverse ? logical : map[b];
        p += 1 + olen;
    }
    return 0;
}

/* ---- read-only offset map of a container ---- */

typedef struct {
    size_t   nconsts;
    size_t  *const_off;   /* offset of each const's data within the buffer */
    uint32_t *const_len;
    size_t   code_off;
    uint32_t code_len;
} layout_t;

static int parse_layout(const uint8_t *buf, size_t len, layout_t *L, char *err, size_t errlen) {
    memset(L, 0, sizeof *L);
    if (len < 8 || memcmp(buf, SIGNVM_MAGIC, 4) != 0) return perr(err, errlen, "bad magic");
    if (buf[4] != SIGNVM_VERSION) return perr(err, errlen, "unsupported version %u", buf[4]);
    size_t pos = 6;
    uint16_t nc = rd16(buf + pos); pos += 2;
    if (nc) {
        L->const_off = (size_t *)calloc(nc, sizeof(size_t));
        L->const_len = (uint32_t *)calloc(nc, sizeof(uint32_t));
        if (!L->const_off || !L->const_len) { free(L->const_off); free(L->const_len); return perr(err, errlen, "oom"); }
    }
    L->nconsts = nc;
    for (uint16_t i = 0; i < nc; i++) {
        if (pos + 4 > len) { free(L->const_off); free(L->const_len); return perr(err, errlen, "truncated consts"); }
        uint32_t cl = rd32(buf + pos); pos += 4;
        if (pos + cl > len) { free(L->const_off); free(L->const_len); return perr(err, errlen, "const overruns"); }
        L->const_off[i] = pos; L->const_len[i] = cl; pos += cl;
    }
    if (pos + 4 > len) { free(L->const_off); free(L->const_len); return perr(err, errlen, "missing code length"); }
    L->code_len = rd32(buf + pos); pos += 4;
    if (pos + L->code_len > len) { free(L->const_off); free(L->const_len); return perr(err, errlen, "code overruns"); }
    L->code_off = pos;
    return 0;
}

static void free_layout(layout_t *L) { free(L->const_off); free(L->const_len); }

/* XOR the code section with a key-derived keystream (its own inverse). */
static void whiten_code(uint8_t *buf, const layout_t *L, const uint8_t *key, size_t keylen) {
    if (!L->code_len) return;
    uint8_t *ks = (uint8_t *)malloc(L->code_len);
    if (!ks) return;
    sv_prf(key, keylen, "svm-code", 0, ks, L->code_len);
    uint8_t *d = buf + L->code_off;
    for (uint32_t i = 0; i < L->code_len; i++) d[i] ^= ks[i];
    free(ks);
}

static void xor_consts(uint8_t *buf, const layout_t *L, const uint8_t *key, size_t keylen) {
    for (size_t i = 0; i < L->nconsts; i++) {
        uint32_t cl = L->const_len[i];
        if (!cl) continue;
        uint8_t *ks = (uint8_t *)malloc(cl);
        if (!ks) continue; /* leaves that const in clear; caller treats as best-effort */
        sv_prf(key, keylen, "svm-const", (uint32_t)i, ks, cl);
        uint8_t *d = buf + L->const_off[i];
        for (uint32_t j = 0; j < cl; j++) d[j] ^= ks[j];
        free(ks);
    }
}

/* ---- public API ---- */

int signvm_protect(const uint8_t *plain, size_t plainlen,
                   const uint8_t *key, size_t keylen,
                   uint8_t **out, size_t *outlen, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    if (!key || !keylen) return perr(err, errlen, "key required");
    layout_t L;
    if (parse_layout(plain, plainlen, &L, err, errlen)) return -1;
    if (plain[5] != 0) { free_layout(&L); return perr(err, errlen, "input is already protected"); }

    uint8_t *buf = (uint8_t *)malloc(plainlen + 32);
    if (!buf) { free_layout(&L); return perr(err, errlen, "oom"); }
    memcpy(buf, plain, plainlen);

    /* obfuscate constants, permute opcodes */
    xor_consts(buf, &L, key, keylen);
    uint8_t perm[256], inv[256];
    sv_opcode_perm(key, keylen, perm, inv);
    if (remap_code(buf + L.code_off, L.code_len, perm, 0) != 0) {
        free(buf); free_layout(&L);
        return perr(err, errlen, "malformed code (cannot permute)");
    }
    whiten_code(buf, &L, key, keylen); /* opaque the whole code section, operands included */
    buf[5] = (uint8_t)(SVF_OPCODE_PERM | SVF_CONST_OBF | SVF_CODE_WHITEN | SVF_INTEGRITY);

    /* integrity tag over the finished bytes */
    uint8_t tag[32];
    sv_integrity_tag(key, keylen, buf, plainlen, tag);
    memcpy(buf + plainlen, tag, 32);

    *out = buf; *outlen = plainlen + 32;
    free_layout(&L);
    return 0;
}

int signvm_deprotect(const uint8_t *in, size_t len,
                     const uint8_t *key, size_t keylen,
                     uint8_t **out, size_t *outlen, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    if (len < 8 || memcmp(in, SIGNVM_MAGIC, 4) != 0) return perr(err, errlen, "bad magic");
    uint8_t flags = in[5];

    size_t eff = len;
    if (flags & SVF_INTEGRITY) {
        if (!key || !keylen) return perr(err, errlen, "key required");
        if (len < 32 + 8) return perr(err, errlen, "truncated (no integrity tag)");
        uint8_t want[32];
        sv_integrity_tag(key, keylen, in, len - 32, want);
        if (!ct_eq(want, in + len - 32, 32)) return perr(err, errlen, "integrity check failed (wrong key or tampered)");
        eff = len - 32;
    }
    if ((flags & (SVF_OPCODE_PERM | SVF_CONST_OBF)) && (!key || !keylen))
        return perr(err, errlen, "key required");

    uint8_t *buf = (uint8_t *)malloc(eff ? eff : 1);
    if (!buf) return perr(err, errlen, "oom");
    memcpy(buf, in, eff);

    layout_t L;
    if (parse_layout(buf, eff, &L, err, errlen)) { free(buf); return -1; }

    if (flags & SVF_CODE_WHITEN)
        whiten_code(buf, &L, key, keylen); /* must come before unpermute */
    if (flags & SVF_OPCODE_PERM) {
        uint8_t perm[256], inv[256];
        sv_opcode_perm(key, keylen, perm, inv);
        if (remap_code(buf + L.code_off, L.code_len, inv, 1) != 0) {
            free(buf); free_layout(&L);
            return perr(err, errlen, "malformed code (cannot unpermute -- wrong key?)");
        }
    }
    if (flags & SVF_CONST_OBF)
        xor_consts(buf, &L, key, keylen); /* XOR is its own inverse */

    buf[5] = 0; /* now plain */
    *out = buf; *outlen = eff;
    free_layout(&L);
    return 0;
}
