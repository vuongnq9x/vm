/* disasm.c - turn a plain bytecode container back into re-assemblable SignVM
 * assembly. Decoding is driven entirely by the shared opcode table (opmeta.c),
 * so the whole instruction set - including the word/register sub-layer - stays
 * in sync automatically. Jump targets are recovered as labels so the emitted
 * text, fed back through signvm_assemble, reproduces the same code bytes. */
#include "signvm.h"
#include "signvm_internal.h"
#include "crypto/crypto.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static uint64_t rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

/* tiny growable string builder; tracks OOM in `err` so callers check once */
typedef struct { char *d; size_t len, cap; int err; } sb;

static void sb_add(sb *s, const char *p, size_t n) {
    if (s->err) return;
    if (s->len + n + 1 > s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 512;
        while (nc < s->len + n + 1) nc *= 2;
        char *x = (char *)realloc(s->d, nc);
        if (!x) { s->err = 1; return; }
        s->d = x; s->cap = nc;
    }
    memcpy(s->d + s->len, p, n);
    s->len += n;
    s->d[s->len] = '\0';
}
static void sb_puts(sb *s, const char *p) { sb_add(s, p, strlen(p)); }

/* Dynamically sized printf-append: measure with vsnprintf(NULL, 0, ...) then
 * format straight into the buffer. No fixed cap, so long operands (a big
 * .const or push_imm hex literal) are never truncated -- the round-trip
 * promise depends on this. */
static void sb_printf(sb *s, const char *fmt, ...) {
    if (s->err) return;
    va_list ap; va_start(ap, fmt);
    va_list ap2; va_copy(ap2, ap);
    int k = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (k < 0) { va_end(ap2); s->err = 1; return; }
    if (s->len + (size_t)k + 1 > s->cap) {
        size_t nc = s->cap ? s->cap * 2 : 512;
        while (nc < s->len + (size_t)k + 1) nc *= 2;
        char *x = (char *)realloc(s->d, nc);
        if (!x) { va_end(ap2); s->err = 1; return; }
        s->d = x; s->cap = nc;
    }
    vsnprintf(s->d + s->len, (size_t)k + 1, fmt, ap2);
    va_end(ap2);
    s->len += (size_t)k;
}

int signvm_disasm_text(const uint8_t *bc, size_t len,
                       char **out, size_t *outlen, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
#define FAIL(msg) do { if (err && errlen) snprintf(err, errlen, "%s", (msg)); \
                       free(is_target); free(s.d); return -1; } while (0)
    uint8_t *is_target = NULL;
    sb s = {0};

    if (len < 8 || memcmp(bc, SIGNVM_MAGIC, 4) != 0) FAIL("bad magic");
    if (bc[4] != SIGNVM_VERSION) FAIL("unsupported version");
    if (bc[5] != 0) FAIL("hardened container: deprotect with the key first");

    size_t pos = 6;
    uint16_t nc = rd16(bc + pos); pos += 2;
    for (uint16_t i = 0; i < nc; i++) {
        if (pos + 4 > len) FAIL("truncated const table");
        uint32_t cl = rd32(bc + pos); pos += 4;
        if (pos + cl > len) FAIL("const overruns buffer");
        if (cl == 0) {
            sb_printf(&s, ".const c%u str:\n", i);
        } else {
            size_t hl; char *hx = hex_encode(bc + pos, cl, &hl);
            if (!hx) FAIL("oom");
            sb_printf(&s, ".const c%u hex:%s\n", i, hx);
            free(hx);
        }
        pos += cl;
    }
    if (nc) sb_puts(&s, "\n");

    if (pos + 4 > len) FAIL("missing code length");
    uint32_t clen = rd32(bc + pos); pos += 4;
    if (pos + clen > len) FAIL("code overruns buffer");
    const uint8_t *C = bc + pos;

    /* pass 1: walk instructions, flag every byte that is a jump target */
    is_target = clen ? (uint8_t *)calloc(clen, 1) : NULL;
    if (clen && !is_target) FAIL("oom");
    for (uint32_t i = 0; i < clen; ) {
        uint8_t op = C[i];
        const char *sig = sv_op_sig(op);
        size_t olen;
        if (!sig || sv_operand_len(op, C + i + 1, clen - i - 1, &olen) != 0)
            FAIL("undecodable opcode (corrupt or hardened bytecode)");
        size_t q = i + 1;
        for (const char *p = sig; *p; p++) {
            if (*p == 'a') { uint16_t t = rd16(C + q); if (t < clen) is_target[t] = 1; q += 2; }
            else if (*p == 'm') { q += 2 + (size_t)rd16(C + q); }
            else q += sv_sig_width(*p);
        }
        i += 1 + olen;
    }

    /* pass 2: emit labels + instructions */
    for (uint32_t i = 0; i < clen; ) {
        if (is_target[i]) sb_printf(&s, "L_%u:\n", i);
        uint8_t op = C[i];
        const char *sig  = sv_op_sig(op);
        const char *name = sv_op_name(op);
        size_t olen; sv_operand_len(op, C + i + 1, clen - i - 1, &olen);
        sb_printf(&s, "    %s", name);
        size_t q = i + 1;
        for (const char *p = sig; *p; p++) {
            if (*p == 'r')      { sb_printf(&s, " r%u", C[q]); q += 1; }
            else if (*p == 'b') { sb_printf(&s, " %u", C[q]); q += 1; }
            else if (*p == 'h') { sb_printf(&s, " %u", rd16(C + q)); q += 2; }
            else if (*p == 'a') { sb_printf(&s, " L_%u", rd16(C + q)); q += 2; }
            else if (*p == 'w') { sb_printf(&s, " 0x%08x", rd32(C + q)); q += 4; }
            else if (*p == 'q') { sb_printf(&s, " 0x%016llx", (unsigned long long)rd64(C + q)); q += 8; }
            else if (*p == 'm') {
                uint16_t n = rd16(C + q); q += 2;
                if (n == 0) { sb_puts(&s, " str:"); }
                else {
                    size_t hl; char *hx = hex_encode(C + q, n, &hl);
                    if (hx) { sb_printf(&s, " hex:%s", hx); free(hx); } else s.err = 1;
                    q += n;
                }
            }
        }
        sb_puts(&s, "\n");
        i += 1 + olen;
    }

    free(is_target); is_target = NULL;
    if (s.err) FAIL("oom");
    if (!s.d) { s.d = (char *)calloc(1, 1); if (!s.d) FAIL("oom"); }
    *out = s.d; *outlen = s.len;
    return 0;
#undef FAIL
}
