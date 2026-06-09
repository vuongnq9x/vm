/* vm.c - SignVM bytecode loader and stack-machine interpreter. */
#include "signvm.h"
#include "crypto/crypto.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct signvm_program {
    sv_bytes *consts;
    size_t    nconsts;
    uint8_t  *code;
    size_t    code_len;
};

/* ---------- helpers ---------- */

static void errf(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

const char *signvm_strerror(int s) {
    switch (s) {
        case SV_OK:             return "ok";
        case SV_ERR_FORMAT:     return "bad bytecode format";
        case SV_ERR_VERSION:    return "unsupported version";
        case SV_ERR_OPCODE:     return "unknown opcode";
        case SV_ERR_STACK:      return "stack error";
        case SV_ERR_BOUNDS:     return "index/range out of bounds";
        case SV_ERR_OOM:        return "out of memory";
        case SV_ERR_LIMIT:      return "execution limit exceeded";
        case SV_ERR_DECODE:     return "decode failed";
        case SV_ERR_OUTPUT_CAP: return "too many outputs";
        default:                return "unknown error";
    }
}

void sv_bytes_free_all(sv_bytes *v, size_t n) {
    if (!v) return;
    for (size_t i = 0; i < n; i++) { free(v[i].data); v[i].data = NULL; v[i].len = 0; }
}

/* ---------- loader ---------- */

signvm_program *signvm_load(const uint8_t *buf, size_t len, char *err, size_t errlen) {
    if (len < 8 || memcmp(buf, SIGNVM_MAGIC, 4) != 0) {
        errf(err, errlen, "bad magic or too short");
        return NULL;
    }
    uint8_t version = buf[4];
    if (version != SIGNVM_VERSION) {
        errf(err, errlen, "unsupported version %u", version);
        return NULL;
    }
    if (buf[5] & (SVF_OPCODE_PERM | SVF_CONST_OBF | SVF_INTEGRITY | SVF_CODE_WHITEN)) {
        errf(err, errlen, "program is protected: key required (use signvm_load_keyed)");
        return NULL;
    }
    size_t pos = 6;
    uint16_t nconsts = rd16(buf + pos); pos += 2;

    signvm_program *p = (signvm_program *)calloc(1, sizeof *p);
    if (!p) { errf(err, errlen, "oom"); return NULL; }

    if (nconsts) {
        p->consts = (sv_bytes *)calloc(nconsts, sizeof(sv_bytes));
        if (!p->consts) { errf(err, errlen, "oom"); signvm_free(p); return NULL; }
    }
    p->nconsts = nconsts;

    for (uint16_t i = 0; i < nconsts; i++) {
        if (pos + 4 > len) { errf(err, errlen, "truncated const table"); signvm_free(p); return NULL; }
        uint32_t clen = rd32(buf + pos); pos += 4;
        if (pos + clen > len) { errf(err, errlen, "const %u overruns buffer", i); signvm_free(p); return NULL; }
        p->consts[i].len = clen;
        p->consts[i].data = (uint8_t *)malloc(clen ? clen : 1);
        if (!p->consts[i].data) { errf(err, errlen, "oom"); signvm_free(p); return NULL; }
        memcpy(p->consts[i].data, buf + pos, clen);
        pos += clen;
    }

    if (pos + 4 > len) { errf(err, errlen, "missing code length"); signvm_free(p); return NULL; }
    uint32_t code_len = rd32(buf + pos); pos += 4;
    if (pos + code_len > len) { errf(err, errlen, "code overruns buffer"); signvm_free(p); return NULL; }
    p->code = (uint8_t *)malloc(code_len ? code_len : 1);
    if (!p->code) { errf(err, errlen, "oom"); signvm_free(p); return NULL; }
    memcpy(p->code, buf + pos, code_len);
    p->code_len = code_len;
    return p;
}

signvm_program *signvm_load_keyed(const uint8_t *buf, size_t len,
                                  const uint8_t *key, size_t keylen,
                                  char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    if (len < 8 || memcmp(buf, SIGNVM_MAGIC, 4) != 0) { errf(err, errlen, "bad magic or too short"); return NULL; }
    uint8_t flags = buf[5];
    if (flags & (SVF_OPCODE_PERM | SVF_CONST_OBF | SVF_INTEGRITY | SVF_CODE_WHITEN)) {
        if (!key || !keylen) { errf(err, errlen, "program is protected: key required"); return NULL; }
        uint8_t *plain; size_t plen;
        if (signvm_deprotect(buf, len, key, keylen, &plain, &plen, err, errlen) != 0) return NULL;
        signvm_program *p = signvm_load(plain, plen, err, errlen);
        free(plain);
        return p;
    }
    return signvm_load(buf, len, err, errlen);
}

void signvm_free(signvm_program *p) {
    if (!p) return;
    if (p->consts) {
        for (size_t i = 0; i < p->nconsts; i++) free(p->consts[i].data);
        free(p->consts);
    }
    free(p->code);
    free(p);
}

/* ---------- interpreter ---------- */

typedef struct {
    sv_bytes *s;
    size_t    sp;
    size_t    cap;
    size_t    max_value;
} sv_stack;

static int st_push_take(sv_stack *st, uint8_t *data, size_t len) {
    if (len > st->max_value) { free(data); return SV_ERR_LIMIT; }
    if (st->sp >= st->cap) { free(data); return SV_ERR_STACK; }
    st->s[st->sp].data = data;
    st->s[st->sp].len  = len;
    st->sp++;
    return SV_OK;
}

static int st_push_copy(sv_stack *st, const uint8_t *data, size_t len) {
    if (len > st->max_value) return SV_ERR_LIMIT;
    uint8_t *d = (uint8_t *)malloc(len ? len : 1);
    if (!d) return SV_ERR_OOM;
    if (len) memcpy(d, data, len);
    int r = st_push_take(st, d, len);
    return r;
}

static int st_pop(sv_stack *st, sv_bytes *out) {
    if (st->sp == 0) return SV_ERR_STACK;
    *out = st->s[--st->sp];
    st->s[st->sp].data = NULL;
    st->s[st->sp].len = 0;
    return SV_OK;
}

static int is_zero(const sv_bytes *v) {
    if (v->len == 0) return 1;
    for (size_t i = 0; i < v->len; i++) if (v->data[i]) return 0;
    return 1;
}

int signvm_run(const signvm_program *p,
               const sv_bytes *inputs, size_t ninputs,
               const sv_limits *limits,
               sv_bytes *out, size_t out_cap, size_t *nout,
               char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    sv_limits L = { 256, 1u << 22, 64u * 1024 * 1024 };
    if (limits) {
        if (limits->max_stack) L.max_stack = limits->max_stack;
        if (limits->max_steps) L.max_steps = limits->max_steps;
        if (limits->max_value) L.max_value = limits->max_value;
    }

    sv_stack st;
    st.s = (sv_bytes *)calloc(L.max_stack, sizeof(sv_bytes));
    st.sp = 0; st.cap = L.max_stack; st.max_value = L.max_value;
    if (!st.s) { errf(err, errlen, "oom"); return SV_ERR_OOM; }

    size_t outn = 0;
    int status = SV_OK;
    size_t pc = 0, steps = 0;
    const uint8_t *code = p->code;
    size_t clen = p->code_len;

    /* scratch for popped values */
    sv_bytes a = {0}, b = {0};
    uint8_t digest[64];

    /* word/register sub-layer state */
    uint32_t R[256];
    memset(R, 0, sizeof R);
    uint64_t R64[256];
    memset(R64, 0, sizeof R64);
    uint8_t *mem = NULL;
    size_t   mem_cap = 0;

#define NEED(n) do { if (pc + (n) > clen) { status = SV_ERR_FORMAT; goto done; } } while (0)
#define POP(v)  do { status = st_pop(&st, &(v)); if (status) goto done; } while (0)
#define PUSHC(d,n) do { status = st_push_copy(&st,(d),(n)); if (status) goto done; } while (0)
#define PUSHT(d,n) do { status = st_push_take(&st,(d),(n)); if (status) goto done; } while (0)
#define FREEAB() do { free(a.data); a.data=NULL; free(b.data); b.data=NULL; } while (0)

    while (pc < clen) {
        if (++steps > L.max_steps) { status = SV_ERR_LIMIT; goto done; }
        uint8_t op = code[pc++];
        switch (op) {
        case OP_HALT:
            goto done;

        case OP_PUSH_CONST: {
            NEED(2);
            uint16_t idx = rd16(code + pc); pc += 2;
            if (idx >= p->nconsts) { status = SV_ERR_BOUNDS; goto done; }
            PUSHC(p->consts[idx].data, p->consts[idx].len);
            break;
        }
        case OP_PUSH_INPUT: {
            NEED(1);
            uint8_t idx = code[pc++];
            if (idx >= ninputs) { status = SV_ERR_BOUNDS; goto done; }
            PUSHC(inputs[idx].data, inputs[idx].len);
            break;
        }
        case OP_PUSH_IMM: {
            NEED(2);
            uint16_t n = rd16(code + pc); pc += 2;
            NEED(n);
            PUSHC(code + pc, n); pc += n;
            break;
        }
        case OP_DUP: {
            if (st.sp == 0) { status = SV_ERR_STACK; goto done; }
            sv_bytes *t = &st.s[st.sp - 1];
            PUSHC(t->data, t->len);
            break;
        }
        case OP_SWAP: {
            if (st.sp < 2) { status = SV_ERR_STACK; goto done; }
            sv_bytes t = st.s[st.sp - 1];
            st.s[st.sp - 1] = st.s[st.sp - 2];
            st.s[st.sp - 2] = t;
            break;
        }
        case OP_DROP: {
            POP(a); free(a.data); a.data = NULL;
            break;
        }
        case OP_CONCAT: {
            POP(b); POP(a);
            size_t n = a.len + b.len;
            if (n < a.len) { FREEAB(); status = SV_ERR_LIMIT; goto done; } /* overflow */
            uint8_t *d = (uint8_t *)malloc(n ? n : 1);
            if (!d) { FREEAB(); status = SV_ERR_OOM; goto done; }
            if (a.len) memcpy(d, a.data, a.len);
            if (b.len) memcpy(d + a.len, b.data, b.len);
            FREEAB();
            PUSHT(d, n);
            break;
        }

        case OP_MD5:    POP(a); md5(a.data, a.len, digest);    free(a.data); a.data=NULL; PUSHC(digest, 16); break;
        case OP_SHA1:   POP(a); sha1(a.data, a.len, digest);   free(a.data); a.data=NULL; PUSHC(digest, 20); break;
        case OP_SHA256: POP(a); sha256(a.data, a.len, digest); free(a.data); a.data=NULL; PUSHC(digest, 32); break;
        case OP_SHA512: POP(a); sha512(a.data, a.len, digest); free(a.data); a.data=NULL; PUSHC(digest, 64); break;

        case OP_HMAC_SHA256: {
            POP(b); POP(a); /* b=key, a=msg */
            hmac_sha256(b.data, b.len, a.data, a.len, digest);
            FREEAB(); PUSHC(digest, 32);
            break;
        }
        case OP_HMAC_MD5: {
            POP(b); POP(a);
            hmac_md5(b.data, b.len, a.data, a.len, digest);
            FREEAB(); PUSHC(digest, 16);
            break;
        }
        case OP_HMAC_SHA1: {
            POP(b); POP(a);
            hmac_sha1(b.data, b.len, a.data, a.len, digest);
            FREEAB(); PUSHC(digest, 20);
            break;
        }

        case OP_ED25519_SIGN: {
            POP(b); POP(a); /* b=seed, a=msg */
            if (b.len != ED25519_SEED_LEN) { FREEAB(); status = SV_ERR_BOUNDS; goto done; }
            uint8_t sig[ED25519_SIG_LEN];
            ed25519_sign(a.data, a.len, b.data, sig);
            FREEAB(); PUSHC(sig, ED25519_SIG_LEN);
            break;
        }
        case OP_ED25519_PUB: {
            POP(a); /* a=seed */
            if (a.len != ED25519_SEED_LEN) { free(a.data); a.data=NULL; status = SV_ERR_BOUNDS; goto done; }
            uint8_t pk[ED25519_PUBKEY_LEN];
            ed25519_pubkey_from_seed(a.data, pk);
            free(a.data); a.data=NULL; PUSHC(pk, ED25519_PUBKEY_LEN);
            break;
        }

        case OP_BASE64:
        case OP_BASE64URL: {
            POP(a);
            size_t ol;
            char *e = base64_encode(a.data, a.len, &ol, op == OP_BASE64URL);
            free(a.data); a.data = NULL;
            if (!e) { status = SV_ERR_OOM; goto done; }
            PUSHT((uint8_t *)e, ol);
            break;
        }
        case OP_BASE64DEC: {
            POP(a);
            size_t ol;
            uint8_t *d = base64_decode((const char *)a.data, a.len, &ol);
            free(a.data); a.data = NULL;
            if (!d) { status = SV_ERR_DECODE; goto done; }
            PUSHT(d, ol);
            break;
        }
        case OP_HEX: {
            POP(a);
            size_t ol;
            char *e = hex_encode(a.data, a.len, &ol);
            free(a.data); a.data = NULL;
            if (!e) { status = SV_ERR_OOM; goto done; }
            PUSHT((uint8_t *)e, ol);
            break;
        }
        case OP_HEXDEC: {
            POP(a);
            size_t ol;
            uint8_t *d = hex_decode((const char *)a.data, a.len, &ol);
            free(a.data); a.data = NULL;
            if (!d) { status = SV_ERR_DECODE; goto done; }
            PUSHT(d, ol);
            break;
        }
        case OP_URLENC: {
            POP(a);
            size_t ol;
            char *e = url_encode(a.data, a.len, &ol);
            free(a.data); a.data = NULL;
            if (!e) { status = SV_ERR_OOM; goto done; }
            PUSHT((uint8_t *)e, ol);
            break;
        }
        case OP_URLDEC: {
            POP(a);
            size_t ol;
            uint8_t *d = url_decode((const char *)a.data, a.len, &ol);
            free(a.data); a.data = NULL;
            if (!d) { status = SV_ERR_DECODE; goto done; }
            PUSHT(d, ol);
            break;
        }

        case OP_SUBSTR: {
            NEED(8);
            uint32_t off = rd32(code + pc); pc += 4;
            uint32_t l   = rd32(code + pc); pc += 4;
            POP(a);
            if (off > a.len || l > a.len - off) { free(a.data); a.data=NULL; status = SV_ERR_BOUNDS; goto done; }
            uint8_t *d = (uint8_t *)malloc(l ? l : 1);
            if (!d) { free(a.data); a.data=NULL; status = SV_ERR_OOM; goto done; }
            if (l) memcpy(d, a.data + off, l);
            free(a.data); a.data = NULL;
            PUSHT(d, l);
            break;
        }
        case OP_LEN: {
            POP(a);
            char num[24];
            int k = snprintf(num, sizeof num, "%zu", a.len);
            free(a.data); a.data = NULL;
            PUSHC((const uint8_t *)num, (size_t)k);
            break;
        }
        case OP_CRC32: {
            POP(a);
            uint32_t c = crc32_ieee(a.data, a.len);
            free(a.data); a.data = NULL;
            uint8_t be[4] = { (uint8_t)(c>>24),(uint8_t)(c>>16),(uint8_t)(c>>8),(uint8_t)c };
            PUSHC(be, 4);
            break;
        }

        case OP_EQ: {
            POP(b); POP(a);
            uint8_t r = (a.len == b.len && memcmp(a.data, b.data, a.len) == 0) ? 1 : 0;
            FREEAB();
            PUSHC(&r, 1);
            break;
        }
        case OP_JMP: {
            NEED(2);
            uint16_t addr = rd16(code + pc); pc += 2;
            if (addr >= clen) { status = SV_ERR_BOUNDS; goto done; }
            pc = addr;
            break;
        }
        case OP_JZ: {
            NEED(2);
            uint16_t addr = rd16(code + pc); pc += 2;
            POP(a);
            int z = is_zero(&a);
            free(a.data); a.data = NULL;
            if (z) {
                if (addr >= clen) { status = SV_ERR_BOUNDS; goto done; }
                pc = addr;
            }
            break;
        }

        case OP_OUTPUT: {
            POP(a);
            if (outn >= out_cap) { free(a.data); a.data=NULL; status = SV_ERR_OUTPUT_CAP; goto done; }
            out[outn++] = a; /* transfer ownership to caller */
            a.data = NULL;
            break;
        }

        case OP_AES_CBC_ENC:
        case OP_AES_CBC_DEC: {
            if (st.sp < 3) { status = SV_ERR_STACK; goto done; }
            sv_bytes iv, key, data;
            st_pop(&st, &iv); st_pop(&st, &key); st_pop(&st, &data); /* [data,key,iv] */
            if (iv.len != 16 || (key.len != 16 && key.len != 24 && key.len != 32)) {
                free(iv.data); free(key.data); free(data.data);
                status = SV_ERR_BOUNDS; goto done;
            }
            size_t ol;
            uint8_t *r = (op == OP_AES_CBC_ENC)
                ? aes_cbc_encrypt(key.data, key.len, iv.data, data.data, data.len, &ol)
                : aes_cbc_decrypt(key.data, key.len, iv.data, data.data, data.len, &ol);
            free(iv.data); free(key.data); free(data.data);
            if (!r) { status = (op == OP_AES_CBC_DEC) ? SV_ERR_DECODE : SV_ERR_OOM; goto done; }
            PUSHT(r, ol);
            break;
        }

        /* ---- word/register sub-layer ---- */
        case OP_RSET:  { NEED(5); uint8_t d=code[pc]; uint32_t v=rd32(code+pc+1); pc+=5; R[d]=v; break; }
        case OP_RMOV:  { NEED(2); R[code[pc]] = R[code[pc+1]]; pc+=2; break; }
        case OP_RADD:  { NEED(3); R[code[pc]] = R[code[pc+1]] + R[code[pc+2]]; pc+=3; break; }
        case OP_RXOR:  { NEED(3); R[code[pc]] = R[code[pc+1]] ^ R[code[pc+2]]; pc+=3; break; }
        case OP_RAND:  { NEED(3); R[code[pc]] = R[code[pc+1]] & R[code[pc+2]]; pc+=3; break; }
        case OP_ROR:   { NEED(3); R[code[pc]] = R[code[pc+1]] | R[code[pc+2]]; pc+=3; break; }
        case OP_RNOT:  { NEED(2); R[code[pc]] = ~R[code[pc+1]]; pc+=2; break; }
        case OP_RROTR: { NEED(3); uint8_t d=code[pc],s=code[pc+1],n=(uint8_t)(code[pc+2]&31); pc+=3;
                         R[d] = n ? ((R[s] >> n) | (R[s] << (32 - n))) : R[s]; break; }
        case OP_RSHR:  { NEED(3); uint8_t d=code[pc],s=code[pc+1],n=code[pc+2]; pc+=3;
                         R[d] = (n >= 32) ? 0u : (R[s] >> n); break; }
        case OP_RADDI: { NEED(6); uint8_t d=code[pc],s=code[pc+1]; uint32_t v=rd32(code+pc+2); pc+=6;
                         R[d] = R[s] + v; break; }

        case OP_MLOAD: {
            NEED(1); uint8_t lr = code[pc++];
            POP(a);
            /* the register memory layer addresses MEM with 32-bit offsets, so a
             * buffer longer than 4 GiB cannot be represented; reject it rather
             * than truncate R[lr]. */
            if (a.len > 0xffffffffu) { free(a.data); a.data=NULL; status = SV_ERR_LIMIT; goto done; }
            free(mem);
            mem_cap = (size_t)a.len + 256;    /* slack for padding + digest store; a.len<=2^32-1 so no overflow */
            mem = (uint8_t *)calloc(mem_cap, 1);
            if (!mem) { free(a.data); a.data=NULL; status = SV_ERR_OOM; goto done; }
            if (a.len) memcpy(mem, a.data, a.len);
            R[lr] = (uint32_t)a.len;
            free(a.data); a.data = NULL;
            break;
        }
        case OP_MLDBE: {
            NEED(2); uint8_t d=code[pc], orr=code[pc+1]; pc+=2;
            size_t off = R[orr];
            if (!mem || off > mem_cap || mem_cap - off < 4) { status = SV_ERR_BOUNDS; goto done; }
            R[d] = ((uint32_t)mem[off]<<24)|((uint32_t)mem[off+1]<<16)|((uint32_t)mem[off+2]<<8)|mem[off+3];
            break;
        }
        case OP_MSTBE: {
            NEED(2); uint8_t orr=code[pc], s=code[pc+1]; pc+=2;
            size_t off = R[orr];
            if (!mem || off > mem_cap || mem_cap - off < 4) { status = SV_ERR_BOUNDS; goto done; }
            mem[off]=(uint8_t)(R[s]>>24); mem[off+1]=(uint8_t)(R[s]>>16);
            mem[off+2]=(uint8_t)(R[s]>>8); mem[off+3]=(uint8_t)R[s];
            break;
        }
        case OP_MPUSH: {
            NEED(2); uint8_t orr=code[pc], lr=code[pc+1]; pc+=2;
            size_t off = R[orr], len = R[lr];
            if (!mem || off > mem_cap || mem_cap - off < len) { status = SV_ERR_BOUNDS; goto done; }
            PUSHC(mem + off, len);
            break;
        }
        case OP_PAD64BE: {
            NEED(1); uint8_t lr = code[pc++];
            size_t L = R[lr];
            uint64_t bits = (uint64_t)L * 8;
            uint64_t total = (((uint64_t)L + 8) / 64 + 1) * 64;   /* room for 0x80 + len; no overflow */
            if (!mem || total > mem_cap || total > 0xffffffffu) { status = SV_ERR_BOUNDS; goto done; }
            mem[L] = 0x80;
            for (size_t i = L + 1; i < total - 8; i++) mem[i] = 0;
            for (int i = 0; i < 8; i++) mem[total - 8 + i] = (uint8_t)(bits >> (56 - 8*i));
            R[lr] = (uint32_t)total;
            break;
        }
        case OP_MLDLE: {
            NEED(2); uint8_t d=code[pc], orr=code[pc+1]; pc+=2;
            size_t off = R[orr];
            if (!mem || off > mem_cap || mem_cap - off < 4) { status = SV_ERR_BOUNDS; goto done; }
            R[d] = (uint32_t)mem[off] | ((uint32_t)mem[off+1]<<8) | ((uint32_t)mem[off+2]<<16) | ((uint32_t)mem[off+3]<<24);
            break;
        }
        case OP_MSTLE: {
            NEED(2); uint8_t orr=code[pc], s=code[pc+1]; pc+=2;
            size_t off = R[orr];
            if (!mem || off > mem_cap || mem_cap - off < 4) { status = SV_ERR_BOUNDS; goto done; }
            mem[off]=(uint8_t)R[s]; mem[off+1]=(uint8_t)(R[s]>>8);
            mem[off+2]=(uint8_t)(R[s]>>16); mem[off+3]=(uint8_t)(R[s]>>24);
            break;
        }
        case OP_PAD64LE: {
            NEED(1); uint8_t lr = code[pc++];
            size_t L = R[lr];
            uint64_t bits = (uint64_t)L * 8;
            uint64_t total = (((uint64_t)L + 8) / 64 + 1) * 64;   /* room for 0x80 + len; no overflow */
            if (!mem || total > mem_cap || total > 0xffffffffu) { status = SV_ERR_BOUNDS; goto done; }
            mem[L] = 0x80;
            for (size_t i = L + 1; i < total - 8; i++) mem[i] = 0;
            for (int i = 0; i < 8; i++) mem[total - 8 + i] = (uint8_t)(bits >> (8*i));   /* little-endian length */
            R[lr] = (uint32_t)total;
            break;
        }
        case OP_RJLT: {
            NEED(4); uint8_t ar=code[pc], br=code[pc+1]; uint16_t addr=rd16(code+pc+2); pc+=4;
            if (R[ar] < R[br]) { if (addr >= clen) { status = SV_ERR_BOUNDS; goto done; } pc = addr; }
            break;
        }

        /* ---- 64-bit register family ---- */
        case OP_RSET64: { NEED(9); uint8_t d=code[pc]; uint64_t v=rd64(code+pc+1); pc+=9; R64[d]=v; break; }
        case OP_RMOV64: { NEED(2); R64[code[pc]] = R64[code[pc+1]]; pc+=2; break; }
        case OP_RADD64: { NEED(3); R64[code[pc]] = R64[code[pc+1]] + R64[code[pc+2]]; pc+=3; break; }
        case OP_RXOR64: { NEED(3); R64[code[pc]] = R64[code[pc+1]] ^ R64[code[pc+2]]; pc+=3; break; }
        case OP_RAND64: { NEED(3); R64[code[pc]] = R64[code[pc+1]] & R64[code[pc+2]]; pc+=3; break; }
        case OP_ROR64:  { NEED(3); R64[code[pc]] = R64[code[pc+1]] | R64[code[pc+2]]; pc+=3; break; }
        case OP_RNOT64: { NEED(2); R64[code[pc]] = ~R64[code[pc+1]]; pc+=2; break; }
        case OP_RROTR64:{ NEED(3); uint8_t d=code[pc],s=code[pc+1],n=(uint8_t)(code[pc+2]&63); pc+=3;
                          R64[d] = n ? ((R64[s] >> n) | (R64[s] << (64 - n))) : R64[s]; break; }
        case OP_RSHR64: { NEED(3); uint8_t d=code[pc],s=code[pc+1],n=code[pc+2]; pc+=3;
                          R64[d] = (n >= 64) ? 0u : (R64[s] >> n); break; }

        case OP_MLDBE64: {
            NEED(2); uint8_t d=code[pc], orr=code[pc+1]; pc+=2;
            size_t off = R[orr];
            if (!mem || off > mem_cap || mem_cap - off < 8) { status = SV_ERR_BOUNDS; goto done; }
            R64[d] = rd64(mem + off);
            break;
        }
        case OP_MSTBE64: {
            NEED(2); uint8_t orr=code[pc], s=code[pc+1]; pc+=2;
            size_t off = R[orr];
            if (!mem || off > mem_cap || mem_cap - off < 8) { status = SV_ERR_BOUNDS; goto done; }
            for (int i = 0; i < 8; i++) mem[off+i] = (uint8_t)(R64[s] >> (56 - 8*i));
            break;
        }
        case OP_PAD128BE: {
            NEED(1); uint8_t lr = code[pc++];
            size_t L = R[lr];
            uint64_t bits = (uint64_t)L * 8;                 /* high 64 bits are 0 for any real input */
            uint64_t total = (((uint64_t)L + 16) / 128 + 1) * 128;   /* room for 0x80 + 128-bit len; no overflow */
            if (!mem || total > mem_cap || total > 0xffffffffu) { status = SV_ERR_BOUNDS; goto done; }
            mem[L] = 0x80;
            for (size_t i = L + 1; i < total - 16; i++) mem[i] = 0;
            for (int i = 0; i < 8; i++) mem[total - 16 + i] = 0;               /* length high 64 bits */
            for (int i = 0; i < 8; i++) mem[total - 8 + i]  = (uint8_t)(bits >> (56 - 8*i));
            R[lr] = (uint32_t)total;
            break;
        }

        default:
            status = SV_ERR_OPCODE;
            errf(err, errlen, "unknown opcode 0x%02x at offset %zu", op, pc - 1);
            goto done;
        }
    }

done:
    if (status != SV_OK && err && errlen && err[0] == '\0')
        errf(err, errlen, "%s (at offset %zu)", signvm_strerror(status), pc);
    /* free remaining stack and the scratch pops that weren't consumed */
    free(a.data);
    free(b.data);
    free(mem);
    for (size_t i = 0; i < st.sp; i++) free(st.s[i].data);
    free(st.s);
    if (status != SV_OK) {
        sv_bytes_free_all(out, outn);
        outn = 0;
    }
    if (nout) *nout = outn;
    return status;

#undef NEED
#undef POP
#undef PUSHC
#undef PUSHT
#undef FREEAB
}
