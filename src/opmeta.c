/* opmeta.c - opcode metadata derived from signvm_ops.def. Centralizes the
 * mapping opcode <-> mnemonic and the per-opcode operand layout so the
 * assembler, disassembler and hardening codec stay in lockstep with the
 * interpreter. */
#include "signvm.h"
#include "signvm_internal.h"
#include <string.h>

typedef struct { uint8_t op; const char *name; const char *sig; } sv_opinfo;

static const sv_opinfo OPS[] = {
#define OP(ENUM, NAME, SIG) { (uint8_t)(ENUM), NAME, SIG },
#include "signvm_ops.def"
#undef OP
};
static const size_t NOPS = sizeof OPS / sizeof OPS[0];

static const sv_opinfo *lookup(uint8_t op) {
    for (size_t i = 0; i < NOPS; i++)
        if (OPS[i].op == op) return &OPS[i];
    return NULL;
}

const char *sv_op_name(uint8_t op) { const sv_opinfo *o = lookup(op); return o ? o->name : NULL; }
const char *sv_op_sig(uint8_t op)  { const sv_opinfo *o = lookup(op); return o ? o->sig  : NULL; }

int sv_op_by_name(const char *name) {
    for (size_t i = 0; i < NOPS; i++)
        if (strcmp(OPS[i].name, name) == 0) return OPS[i].op;
    return -1;
}

/* fixed byte width of a single signature operand ('m' is variable; callers
 * that encounter it read the u16 length prefix themselves) */
size_t sv_sig_width(char c) {
    switch (c) {
        case 'r': case 'b': return 1;
        case 'h': case 'a': return 2;
        case 'w':           return 4;
        case 'q':           return 8;
        default:            return 0;
    }
}

int sv_operand_len(uint8_t op, const uint8_t *operands, size_t avail, size_t *out) {
    const sv_opinfo *o = lookup(op);
    if (!o) return -1;
    size_t n = 0;
    for (const char *s = o->sig; *s; s++) {
        if (*s == 'm') {
            /* push_imm: u16 length prefix + that many literal bytes */
            if (avail < 2) return -1;
            n += 2 + (size_t)(((uint16_t)operands[0] << 8) | operands[1]);
        } else {
            n += sv_sig_width(*s);
        }
    }
    if (n > avail) return -1;
    *out = n;
    return 0;
}
