/* vhmac_emit.h - emit SignVM bytecode that computes HMAC-SHA256 with no native
 * hmac or sha256 opcode: it composes the virtualized SHA-256 (vsha256_emit.h).
 *
 *   HMAC(K, m) = H( (K0 ^ opad) || H( (K0 ^ ipad) || m ) )
 *   K0 = key padded with zeros to the 64-byte block, or H(key) (zero-padded)
 *        when the key is longer than the block.
 *
 * Inputs: input[0] = message, input[1] = key. Output: 32-byte MAC.
 *
 * The key-block XOR is done word-wise in MEM (ipad/opad bytes are uniform, so
 * byte order is irrelevant); the K0^ipad and K0^opad blocks are staged on the
 * value stack, concatenated with the message / inner digest, and hashed by two
 * inlined SHA-256 fragments. A key longer than the block is hashed via a third
 * inlined fragment behind an rjlt branch.
 *
 * emit_hmac_sha256(code) returns the code length (allow >= 48 KiB: three SHA-256
 * bodies). Shared by tools/gen_hmac_sha256.c and the test suite.
 */
#ifndef VHMAC_EMIT_H
#define VHMAC_EMIT_H

#include "signvm.h"
#include "vsha256_emit.h"
#include <stddef.h>
#include <stdint.h>

static size_t emit_hmac_sha256(uint8_t *code) {
    enum { B = 64 };                 /* SHA-256 block size */
    /* plumbing registers, kept clear of the inlined SHA-256 map (<=127, 30..41) */
    enum { KLEN=200, BREG=201, OFF=202, WREG=203, PAD=204, DOFF=205, DLEN=206 };

    size_t n = 0;
#define U8(v)        (code[n++] = (uint8_t)(v))
#define U32(v)       do { uint32_t v_=(uint32_t)(v); U8(v_>>24); U8(v_>>16); U8(v_>>8); U8(v_); } while (0)
#define RSET(d,v)    do { U8(OP_RSET);  U8(d); U32(v); } while (0)
#define RADDI(d,s,v) do { U8(OP_RADDI); U8(d); U8(s); U32(v); } while (0)
#define MLDBE(d,o)   do { U8(OP_MLDBE); U8(d); U8(o); } while (0)
#define MSTBE(o,s)   do { U8(OP_MSTBE); U8(o); U8(s); } while (0)
#define RXOR(d,a,b)  do { U8(OP_RXOR);  U8(d); U8(a); U8(b); } while (0)

    /* --- K0 (64 bytes) in MEM. mload zero-fills the slack, so a short key is
     *     already zero-padded to the block; a longer key is hashed first. --- */
    U8(OP_PUSH_INPUT); U8(1);            /* key */
    U8(OP_MLOAD); U8(KLEN);
    RSET(BREG, B);
    U8(OP_RJLT); U8(BREG); U8(KLEN); size_t fix_rjlt = n; U8(0); U8(0);  /* if B < keylen -> hashkey */
    U8(OP_JMP); size_t fix_jmp = n; U8(0); U8(0);                        /* else -> havek0 */

    size_t L_hashkey = n;
    RSET(DOFF, 0);
    U8(OP_MPUSH); U8(DOFF); U8(KLEN);    /* push the key bytes onto the stack */
    emit_sha256_at(code, &n, SHA256_FROM_STACK, SHA256_TO_STACK);  /* -> 32-byte digest on stack */
    U8(OP_MLOAD); U8(KLEN);              /* MEM = H(key), zero-padded to the block */

    size_t L_havek0 = n;
    code[fix_rjlt] = (uint8_t)(L_hashkey>>8); code[fix_rjlt+1] = (uint8_t)L_hashkey;
    code[fix_jmp]  = (uint8_t)(L_havek0>>8);  code[fix_jmp+1]  = (uint8_t)L_havek0;

    /* --- opad block = K0 ^ 0x5c.. ; push 64 bytes --- */
    RSET(OFF, 0); RSET(PAD, 0x5c5c5c5c);
    for (int w = 0; w < B/4; w++) { MLDBE(WREG, OFF); RXOR(WREG, WREG, PAD); MSTBE(OFF, WREG); RADDI(OFF, OFF, 4); }
    RSET(DOFF, 0); RSET(DLEN, B); U8(OP_MPUSH); U8(DOFF); U8(DLEN);   /* stack: [opad] */

    /* --- ipad block = (K0^opad) ^ 0x6a.. = K0 ^ 0x36.. ; push 64 bytes --- */
    RSET(OFF, 0); RSET(PAD, 0x6a6a6a6a);
    for (int w = 0; w < B/4; w++) { MLDBE(WREG, OFF); RXOR(WREG, WREG, PAD); MSTBE(OFF, WREG); RADDI(OFF, OFF, 4); }
    RSET(DOFF, 0); RSET(DLEN, B); U8(OP_MPUSH); U8(DOFF); U8(DLEN);   /* stack: [opad, ipad] */

    /* --- inner = H(ipad || msg) --- */
    U8(OP_PUSH_INPUT); U8(0);            /* msg; stack: [opad, ipad, msg] */
    U8(OP_CONCAT);                       /* [opad, ipad||msg] */
    emit_sha256_at(code, &n, SHA256_FROM_STACK, SHA256_TO_STACK);  /* [opad, inner] */

    /* --- hmac = H(opad || inner) --- */
    U8(OP_CONCAT);                       /* [opad||inner] */
    emit_sha256_at(code, &n, SHA256_FROM_STACK, SHA256_TO_STACK);  /* [hmac] */
    U8(OP_OUTPUT);
    U8(OP_HALT);

#undef U8
#undef U32
#undef RSET
#undef RADDI
#undef MLDBE
#undef MSTBE
#undef RXOR
    return n;
}

#endif /* VHMAC_EMIT_H */
