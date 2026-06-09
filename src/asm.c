/* asm.c - SignVM text assembler. */
#include "signvm_asm.h"
#include "signvm.h"
#include "signvm_internal.h"
#include "crypto/crypto.h"
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_NAME    64
#define MAX_CONSTS  512
#define MAX_LABELS  512
#define MAX_FIXUPS  1024

/* growable byte buffer */
typedef struct { uint8_t *data; size_t len, cap; } gbuf;

static int gb_ensure(gbuf *g, size_t extra) {
    if (g->len + extra <= g->cap) return 0;
    size_t nc = g->cap ? g->cap * 2 : 64;
    while (nc < g->len + extra) nc *= 2;
    uint8_t *d = (uint8_t *)realloc(g->data, nc);
    if (!d) return -1;
    g->data = d; g->cap = nc;
    return 0;
}
static int gb_u8(gbuf *g, uint8_t v)  { if (gb_ensure(g,1)) return -1; g->data[g->len++]=v; return 0; }
static int gb_u16(gbuf *g, uint16_t v){ if (gb_ensure(g,2)) return -1; g->data[g->len++]=(uint8_t)(v>>8); g->data[g->len++]=(uint8_t)v; return 0; }
static int gb_u32(gbuf *g, uint32_t v){ if (gb_ensure(g,4)) return -1;
    g->data[g->len++]=(uint8_t)(v>>24); g->data[g->len++]=(uint8_t)(v>>16);
    g->data[g->len++]=(uint8_t)(v>>8);  g->data[g->len++]=(uint8_t)v; return 0; }
static int gb_u64(gbuf *g, uint64_t v){ if (gb_ensure(g,8)) return -1;
    for (int i = 56; i >= 0; i -= 8) g->data[g->len++] = (uint8_t)(v >> i); return 0; }
static int gb_bytes(gbuf *g, const uint8_t *p, size_t n){ if (gb_ensure(g,n)) return -1; memcpy(g->data+g->len,p,n); g->len+=n; return 0; }

typedef struct { char name[MAX_NAME]; size_t off; } label_t;
typedef struct { char name[MAX_NAME]; size_t pos; int line; } fixup_t;

typedef struct {
    gbuf      code;
    sv_bytes  consts[MAX_CONSTS];
    char      const_names[MAX_CONSTS][MAX_NAME];
    size_t    nconsts;
    label_t   labels[MAX_LABELS];
    size_t    nlabels;
    fixup_t   fixups[MAX_FIXUPS];
    size_t    nfixups;
    char     *err; size_t errlen;
    int       line;
} asm_ctx;

static int fail(asm_ctx *c, const char *fmt, ...) {
    if (c->err && c->errlen) {
        char tmp[256];
        va_list ap; va_start(ap, fmt); vsnprintf(tmp, sizeof tmp, fmt, ap); va_end(ap);
        snprintf(c->err, c->errlen, "line %d: %s", c->line, tmp);
    }
    return -1;
}

/* ---- small string helpers ---- */

static int is_ws(char c) { return c==' '||c=='\t'||c=='\r'; }

/* trim leading/trailing whitespace in place; returns pointer into s */
static char *trim(char *s) {
    while (*s && is_ws(*s)) s++;
    char *e = s + strlen(s);
    while (e > s && is_ws(e[-1])) e--;
    *e = '\0';
    return s;
}

/* return first whitespace-delimited token; advance *p past it */
static char *tok(char **p) {
    char *s = *p;
    while (*s && is_ws(*s)) s++;
    if (!*s) { *p = s; return NULL; }
    char *start = s;
    while (*s && !is_ws(*s)) s++;
    if (*s) { *s = '\0'; s++; }
    *p = s;
    return start;
}

/* decode "str:" escapes into out (out must be >= inlen). returns out length. */
static size_t decode_str(const char *in, size_t inlen, uint8_t *out) {
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        if (in[i] == '\\' && i + 1 < inlen) {
            char n = in[++i];
            switch (n) {
                case 'n': out[o++] = '\n'; break;
                case 'r': out[o++] = '\r'; break;
                case 't': out[o++] = '\t'; break;
                case '0': out[o++] = '\0'; break;
                case '\\': out[o++] = '\\'; break;
                case 'x': {
                    int hi = (i+1<inlen)?in[i+1]:-1, lo=(i+2<inlen)?in[i+2]:-1;
                    int h = (hi>='0'&&hi<='9')?hi-'0':(hi>='a'&&hi<='f')?hi-'a'+10:(hi>='A'&&hi<='F')?hi-'A'+10:-1;
                    int l = (lo>='0'&&lo<='9')?lo-'0':(lo>='a'&&lo<='f')?lo-'a'+10:(lo>='A'&&lo<='F')?lo-'A'+10:-1;
                    if (h>=0 && l>=0) { out[o++] = (uint8_t)((h<<4)|l); i += 2; }
                    else out[o++] = 'x';
                    break;
                }
                default: out[o++] = (uint8_t)n; break;
            }
        } else {
            out[o++] = (uint8_t)in[i];
        }
    }
    return o;
}

/* parse "enc:payload" into a freshly malloc'd buffer. returns 0 on success. */
static int parse_literal(asm_ctx *c, const char *s, uint8_t **out, size_t *outlen) {
    const char *colon = strchr(s, ':');
    if (!colon) return fail(c, "expected enc:payload (str:/hex:/b64:), got '%s'", s);
    size_t enclen = (size_t)(colon - s);
    const char *pl = colon + 1;
    size_t pllen = strlen(pl);

    if (enclen == 3 && strncmp(s, "str", 3) == 0) {
        uint8_t *b = (uint8_t *)malloc(pllen ? pllen : 1);
        if (!b) return fail(c, "oom");
        *outlen = decode_str(pl, pllen, b);
        *out = b;
        return 0;
    } else if (enclen == 3 && strncmp(s, "hex", 3) == 0) {
        uint8_t *b = hex_decode(pl, pllen, outlen);
        if (!b) return fail(c, "invalid hex literal");
        *out = b;
        return 0;
    } else if (enclen == 3 && strncmp(s, "b64", 3) == 0) {
        uint8_t *b = base64_decode(pl, pllen, outlen);
        if (!b) return fail(c, "invalid base64 literal");
        *out = b;
        return 0;
    }
    return fail(c, "unknown encoding prefix in '%s'", s);
}

static int find_const(asm_ctx *c, const char *name) {
    for (size_t i = 0; i < c->nconsts; i++)
        if (strcmp(c->const_names[i], name) == 0) return (int)i;
    return -1;
}

static int add_fixup(asm_ctx *c, const char *name) {
    if (c->nfixups >= MAX_FIXUPS) return fail(c, "too many jumps");
    fixup_t *f = &c->fixups[c->nfixups++];
    snprintf(f->name, MAX_NAME, "%s", name);
    f->pos = c->code.len;   /* the u16 to patch is written next */
    f->line = c->line;
    return 0;
}

/* strip a trailing comment: ';' or '#' at line start or after whitespace. */
static void strip_comment(char *line) {
    int prev_ws = 1;
    for (char *p = line; *p; p++) {
        if ((*p == ';' || *p == '#') && prev_ws) { *p = '\0'; return; }
        prev_ws = is_ws(*p);
    }
}

static int emit_jump(asm_ctx *c, uint8_t op, char **rest) {
    char *lbl = tok(rest);
    if (!lbl) return fail(c, "missing label");
    if (gb_u8(&c->code, op)) return fail(c, "oom");
    if (add_fixup(c, lbl)) return -1;
    if (gb_u16(&c->code, 0)) return fail(c, "oom");
    return 0;
}

static int emit_push_literal(asm_ctx *c, char *rest) {
    char *lit = trim(rest);
    uint8_t *b; size_t bl;
    if (parse_literal(c, lit, &b, &bl)) return -1;
    if (bl > 0xffff) { free(b); return fail(c, "immediate too large (%zu > 65535)", bl); }
    int rc = gb_u8(&c->code, OP_PUSH_IMM) || gb_u16(&c->code, (uint16_t)bl) || gb_bytes(&c->code, b, bl);
    free(b);
    if (rc) return fail(c, "oom");
    return 0;
}

/* strip a single trailing ',' so "r8," and "r8" both parse */
static void strip_comma(char *t) {
    size_t n = strlen(t);
    if (n && t[n - 1] == ',') t[n - 1] = '\0';
}

/* parse a register token: "r12", "R12" or bare "12" -> 0..255 */
static int parse_reg(asm_ctx *c, char **rest, uint8_t *out) {
    char *t = tok(rest);
    if (!t) return fail(c, "missing register operand");
    strip_comma(t);
    const char *p = (t[0] == 'r' || t[0] == 'R') ? t + 1 : t;
    char *end; long v = strtol(p, &end, 0);
    if (end == p || *end || v < 0 || v > 255) return fail(c, "bad register '%s' (expect r0..r255)", t);
    *out = (uint8_t)v;
    return 0;
}

/* parse an unsigned immediate token (base 0: decimal or 0x...) up to 32 bits */
static int parse_uimm(asm_ctx *c, char **rest, uint32_t max, uint32_t *out) {
    char *t = tok(rest);
    if (!t) return fail(c, "missing immediate operand");
    strip_comma(t);
    if (t[0] == '-') return fail(c, "negative immediate '%s'", t);
    errno = 0;
    char *end; unsigned long v = strtoul(t, &end, 0);
    if (end == t || *end) return fail(c, "bad immediate '%s'", t);
    if (errno == ERANGE || v > max) return fail(c, "immediate out of range '%s'", t);
    *out = (uint32_t)v;
    return 0;
}

/* parse an unsigned 64-bit immediate token (base 0) */
static int parse_uimm64(asm_ctx *c, char **rest, uint64_t *out) {
    char *t = tok(rest);
    if (!t) return fail(c, "missing immediate operand");
    strip_comma(t);
    if (t[0] == '-') return fail(c, "negative immediate '%s'", t);
    errno = 0;
    char *end; unsigned long long v = strtoull(t, &end, 0);
    if (end == t || *end) return fail(c, "bad immediate '%s'", t);
    if (errno == ERANGE) return fail(c, "immediate out of range '%s'", t);
    *out = (uint64_t)v;
    return 0;
}

/* Emit a signature-driven instruction (the word/register sub-layer and any
 * other op whose operands are only registers/immediates/labels). Operand kinds
 * come from the shared opcode table: r=register, b=u8 imm, w=u32 imm, q=u64 imm,
 * a=label. */
static int emit_sig_op(asm_ctx *c, uint8_t op, const char *sig, char **rest) {
    if (gb_u8(&c->code, op)) return fail(c, "oom");
    for (const char *s = sig; *s; s++) {
        if (*s == 'r') {
            uint8_t r; if (parse_reg(c, rest, &r)) return -1;
            if (gb_u8(&c->code, r)) return fail(c, "oom");
        } else if (*s == 'b') {
            uint32_t v; if (parse_uimm(c, rest, 0xff, &v)) return -1;
            if (gb_u8(&c->code, (uint8_t)v)) return fail(c, "oom");
        } else if (*s == 'w') {
            uint32_t v; if (parse_uimm(c, rest, 0xffffffffu, &v)) return -1;
            if (gb_u32(&c->code, v)) return fail(c, "oom");
        } else if (*s == 'q') {
            uint64_t v; if (parse_uimm64(c, rest, &v)) return -1;
            if (gb_u64(&c->code, v)) return fail(c, "oom");
        } else if (*s == 'a') {
            char *lbl = tok(rest);
            if (!lbl) return fail(c, "missing label operand");
            strip_comma(lbl);
            if (add_fixup(c, lbl)) return -1;
            if (gb_u16(&c->code, 0)) return fail(c, "oom");
        } else {
            return fail(c, "internal: operand kind '%c' not assemblable here", *s);
        }
    }
    return 0;
}

/* map a zero-operand mnemonic to its opcode, or -1 */
static int simple_op(const char *m) {
    struct { const char *n; int op; } t[] = {
        {"halt",OP_HALT},{"dup",OP_DUP},{"swap",OP_SWAP},{"drop",OP_DROP},
        {"concat",OP_CONCAT},{"md5",OP_MD5},{"sha1",OP_SHA1},{"sha256",OP_SHA256},{"sha512",OP_SHA512},
        {"hmac_sha256",OP_HMAC_SHA256},{"hmac_md5",OP_HMAC_MD5},{"hmac_sha1",OP_HMAC_SHA1},
        {"ed25519_sign",OP_ED25519_SIGN},{"ed25519_pub",OP_ED25519_PUB},
        {"base64",OP_BASE64},{"base64url",OP_BASE64URL},{"base64dec",OP_BASE64DEC},
        {"hex",OP_HEX},{"hexdec",OP_HEXDEC},{"urlenc",OP_URLENC},{"urldec",OP_URLDEC},
        {"crc32",OP_CRC32},{"aes_cbc_enc",OP_AES_CBC_ENC},{"aes_cbc_dec",OP_AES_CBC_DEC},
        {"len",OP_LEN},{"eq",OP_EQ},{"output",OP_OUTPUT},
    };
    for (size_t i = 0; i < sizeof t/sizeof t[0]; i++)
        if (strcmp(m, t[i].n) == 0) return t[i].op;
    return -1;
}

static int process_instruction(asm_ctx *c, char *m, char *rest) {
    int op = simple_op(m);
    if (op >= 0) {
        if (gb_u8(&c->code, (uint8_t)op)) return fail(c, "oom");
        return 0;
    }
    if (strcmp(m, "push_const") == 0) {
        char *arg = tok(&rest);
        if (!arg) return fail(c, "push_const needs a name or index");
        int idx = find_const(c, arg);
        if (idx < 0) {
            char *end; long v = strtol(arg, &end, 0);
            if (*end || v < 0 || v >= (long)c->nconsts)
                return fail(c, "unknown constant '%s'", arg);
            idx = (int)v;
        }
        if (gb_u8(&c->code, OP_PUSH_CONST) || gb_u16(&c->code, (uint16_t)idx)) return fail(c, "oom");
        return 0;
    }
    if (strcmp(m, "push_input") == 0) {
        char *arg = tok(&rest);
        char *end; long v = arg ? strtol(arg, &end, 0) : -1;
        if (!arg || *end || v < 0 || v > 255) return fail(c, "push_input needs index 0..255");
        if (gb_u8(&c->code, OP_PUSH_INPUT) || gb_u8(&c->code, (uint8_t)v)) return fail(c, "oom");
        return 0;
    }
    if (strcmp(m, "push_imm") == 0) return emit_push_literal(c, rest);
    if (strcmp(m, "substr") == 0) {
        char *a = tok(&rest), *b = tok(&rest), *e;
        if (!a || !b) return fail(c, "substr needs <off> <len>");
        long off = strtol(a, &e, 0); if (*e || off < 0) return fail(c, "bad substr offset");
        long ln  = strtol(b, &e, 0); if (*e || ln  < 0) return fail(c, "bad substr length");
        if (gb_u8(&c->code, OP_SUBSTR) || gb_u32(&c->code,(uint32_t)off) || gb_u32(&c->code,(uint32_t)ln))
            return fail(c, "oom");
        return 0;
    }
    if (strcmp(m, "jmp") == 0) return emit_jump(c, OP_JMP, &rest);
    if (strcmp(m, "jz")  == 0) return emit_jump(c, OP_JZ,  &rest);

    /* word/register sub-layer ops: assembled generically from their operand
     * signature (registers / immediates / labels). */
    int rop = sv_op_by_name(m);
    if (rop >= 0) {
        const char *sig = sv_op_sig((uint8_t)rop);
        int simple = 1;
        for (const char *s = sig; *s; s++)
            if (*s != 'r' && *s != 'b' && *s != 'w' && *s != 'q' && *s != 'a') { simple = 0; break; }
        if (simple) return emit_sig_op(c, (uint8_t)rop, sig, &rest);
    }

    return fail(c, "unknown instruction '%s'", m);
}

static int add_label(asm_ctx *c, const char *name) {
    if (c->nlabels >= MAX_LABELS) return fail(c, "too many labels");
    for (size_t i = 0; i < c->nlabels; i++)
        if (strcmp(c->labels[i].name, name) == 0) return fail(c, "duplicate label '%s'", name);
    label_t *l = &c->labels[c->nlabels++];
    snprintf(l->name, MAX_NAME, "%s", name);
    l->off = c->code.len;
    return 0;
}

static int do_const(asm_ctx *c, char *rest) {
    char *name = tok(&rest);
    if (!name) return fail(c, ".const needs a NAME");
    if (c->nconsts >= MAX_CONSTS) return fail(c, "too many constants");
    if (find_const(c, name) >= 0) return fail(c, "duplicate constant '%s'", name);
    char *lit = trim(rest);
    uint8_t *b; size_t bl;
    if (parse_literal(c, lit, &b, &bl)) return -1;
    snprintf(c->const_names[c->nconsts], MAX_NAME, "%s", name);
    c->consts[c->nconsts].data = b;
    c->consts[c->nconsts].len  = bl;
    c->nconsts++;
    return 0;
}

static int process_line(asm_ctx *c, char *line) {
    strip_comment(line);
    char *s = trim(line);
    if (!*s) return 0;

    /* leading label? token ending in ':' */
    char *p = s;
    char *first = tok(&p);
    size_t flen = strlen(first);
    if (flen > 1 && first[flen-1] == ':') {
        first[flen-1] = '\0';
        if (add_label(c, first)) return -1;
        s = trim(p);
        if (!*s) return 0;
        p = s;
        first = tok(&p);
    }

    if (strcmp(first, ".const") == 0) return do_const(c, p);
    return process_instruction(c, first, p);
}

static int patch_fixups(asm_ctx *c) {
    for (size_t i = 0; i < c->nfixups; i++) {
        fixup_t *f = &c->fixups[i];
        size_t off = (size_t)-1;
        for (size_t j = 0; j < c->nlabels; j++)
            if (strcmp(c->labels[j].name, f->name) == 0) { off = c->labels[j].off; break; }
        if (off == (size_t)-1) { c->line = f->line; return fail(c, "undefined label '%s'", f->name); }
        if (off > 0xffff) { c->line = f->line; return fail(c, "label '%s' beyond 64KB", f->name); }
        c->code.data[f->pos]   = (uint8_t)(off >> 8);
        c->code.data[f->pos+1] = (uint8_t)off;
    }
    return 0;
}

static int serialize(asm_ctx *c, uint8_t **out, size_t *outlen) {
    gbuf o = {0};
    if (gb_bytes(&o, (const uint8_t *)SIGNVM_MAGIC, 4)) goto oom;
    if (gb_u8(&o, SIGNVM_VERSION)) goto oom;
    if (gb_u8(&o, 0)) goto oom; /* flags */
    if (gb_u16(&o, (uint16_t)c->nconsts)) goto oom;
    for (size_t i = 0; i < c->nconsts; i++) {
        if (gb_u32(&o, (uint32_t)c->consts[i].len)) goto oom;
        if (c->consts[i].len && gb_bytes(&o, c->consts[i].data, c->consts[i].len)) goto oom;
    }
    if (gb_u32(&o, (uint32_t)c->code.len)) goto oom;
    if (c->code.len && gb_bytes(&o, c->code.data, c->code.len)) goto oom;
    *out = o.data; *outlen = o.len;
    return 0;
oom:
    free(o.data);
    return fail(c, "oom");
}

int signvm_assemble(const char *src, size_t srclen,
                    uint8_t **out, size_t *outlen,
                    char *err, size_t errlen) {
    asm_ctx c;
    memset(&c, 0, sizeof c);
    c.err = err; c.errlen = errlen;
    if (err && errlen) err[0] = '\0';

    /* iterate over lines */
    int rc = 0;
    size_t start = 0;
    c.line = 0;
    for (size_t i = 0; i <= srclen; i++) {
        if (i == srclen || src[i] == '\n') {
            c.line++;
            size_t llen = i - start;
            char *line = (char *)malloc(llen + 1);
            if (!line) { rc = fail(&c, "oom"); break; }
            memcpy(line, src + start, llen);
            line[llen] = '\0';
            rc = process_line(&c, line);
            free(line);
            if (rc) break;
            start = i + 1;
        }
    }
    if (!rc) rc = patch_fixups(&c);
    if (!rc) rc = serialize(&c, out, outlen);

    for (size_t i = 0; i < c.nconsts; i++) free(c.consts[i].data);
    free(c.code.data);
    return rc;
}
