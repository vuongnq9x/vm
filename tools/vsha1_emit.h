/* vsha1_emit.h - emit a SignVM bytecode program that computes SHA-1 of input[0]
 * using only the 32-bit register ISA (no native sha1 opcode).
 *
 * Mirrors src/crypto/sha1.c: 80 rounds, 64-byte blocks, big-endian words. SHA-1
 * rotates left; the ISA only has rotate-right, so rotl(x,n) is emitted as
 * rrotr(x, 32-n). No new opcodes are needed - this reuses the same 32-bit layer
 * as the virtualized SHA-256.
 *
 * emit_sha1(code) writes the code bytes and returns their count (allow >= 16 KiB).
 * Shared by tools/gen_sha1.c and the test suite.
 */
#ifndef VSHA1_EMIT_H
#define VSHA1_EMIT_H

#include "signvm.h"
#include <stddef.h>
#include <stdint.h>

static size_t emit_sha1(uint8_t *code) {
    enum { rA=8,rB=9,rC=10,rD=11,rE=12, T=16,F=17,X=18,K=20,
           BLK=200, TOTL=201, OFF=202, DOFF=203, DLEN=204 };
    static const uint32_t H0[5] = { 0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0 };

    size_t n = 0;
#define U8(v)        (code[n++] = (uint8_t)(v))
#define U32(v)       do { uint32_t v_=(uint32_t)(v); U8(v_>>24); U8(v_>>16); U8(v_>>8); U8(v_); } while (0)
#define RSET(d,v)    do { U8(OP_RSET);  U8(d); U32(v); } while (0)
#define RMOV(d,s)    do { U8(OP_RMOV);  U8(d); U8(s); } while (0)
#define RADD(d,a,b)  do { U8(OP_RADD);  U8(d); U8(a); U8(b); } while (0)
#define RXOR(d,a,b)  do { U8(OP_RXOR);  U8(d); U8(a); U8(b); } while (0)
#define RAND(d,a,b)  do { U8(OP_RAND);  U8(d); U8(a); U8(b); } while (0)
#define ROR(d,a,b)   do { U8(OP_ROR);   U8(d); U8(a); U8(b); } while (0)   /* bitwise OR */
#define RNOT(d,s)    do { U8(OP_RNOT);  U8(d); U8(s); } while (0)
#define RROTL(d,s,k) do { U8(OP_RROTR); U8(d); U8(s); U8((32 - (k)) & 31); } while (0)  /* rotate left */
#define RADDI(d,s,v) do { U8(OP_RADDI); U8(d); U8(s); U32(v); } while (0)
#define MLDBE(d,o)   do { U8(OP_MLDBE); U8(d); U8(o); } while (0)
#define MSTBE(o,s)   do { U8(OP_MSTBE); U8(o); U8(s); } while (0)
#define Wr(i)        (64 + (i))

    U8(OP_PUSH_INPUT); U8(0);
    U8(OP_MLOAD); U8(TOTL);
    U8(OP_PAD64BE); U8(TOTL);
    for (int i = 0; i < 5; i++) RSET(i, H0[i]);
    RSET(BLK, 0);

    size_t loop_top = n;

    /* load W[0..15] big-endian */
    RMOV(OFF, BLK);
    MLDBE(Wr(0), OFF);
    for (int i = 1; i < 16; i++) { RADDI(OFF, OFF, 4); MLDBE(Wr(i), OFF); }

    /* W[i] = rotl(W[i-3]^W[i-8]^W[i-14]^W[i-16], 1) */
    for (int i = 16; i < 80; i++) {
        RXOR(X, Wr(i-3), Wr(i-8)); RXOR(X, X, Wr(i-14)); RXOR(X, X, Wr(i-16));
        RROTL(Wr(i), X, 1);
    }

    /* working vars a..e = state */
    for (int i = 0; i < 5; i++) RMOV(rA + i, i);

    for (int i = 0; i < 80; i++) {
        if (i < 20)      { RAND(F, rB, rC); RNOT(X, rB); RAND(X, X, rD); ROR(F, F, X); RSET(K, 0x5A827999); }
        else if (i < 40) { RXOR(F, rB, rC); RXOR(F, F, rD);                            RSET(K, 0x6ED9EBA1); }
        else if (i < 60) { RAND(F, rB, rC); RAND(X, rB, rD); ROR(F, F, X);
                           RAND(X, rC, rD); ROR(F, F, X);                              RSET(K, 0x8F1BBCDC); }
        else             { RXOR(F, rB, rC); RXOR(F, F, rD);                            RSET(K, 0xCA62C1D6); }
        /* t = rotl(a,5) + f + e + k + w[i] */
        RROTL(T, rA, 5);
        RADD(T, T, F); RADD(T, T, rE); RADD(T, T, K); RADD(T, T, Wr(i));
        /* e=d; d=c; c=rotl(b,30); b=a; a=t */
        RMOV(rE, rD); RMOV(rD, rC); RROTL(rC, rB, 30); RMOV(rB, rA); RMOV(rA, T);
    }

    for (int i = 0; i < 5; i++) RADD(i, i, rA + i);

    RADDI(BLK, BLK, 64);
    U8(OP_RJLT); U8(BLK); U8(TOTL); U8((uint8_t)(loop_top>>8)); U8((uint8_t)loop_top);

    /* digest: 5 words big-endian -> 20 bytes */
    RSET(OFF, 0);
    MSTBE(OFF, 0);
    for (int i = 1; i < 5; i++) { RADDI(OFF, OFF, 4); MSTBE(OFF, i); }
    RSET(DOFF, 0); RSET(DLEN, 20);
    U8(OP_MPUSH); U8(DOFF); U8(DLEN);
    U8(OP_OUTPUT);
    U8(OP_HALT);

#undef U8
#undef U32
#undef RSET
#undef RMOV
#undef RADD
#undef RXOR
#undef RAND
#undef ROR
#undef RNOT
#undef RROTL
#undef RADDI
#undef MLDBE
#undef MSTBE
#undef Wr
    return n;
}

#endif /* VSHA1_EMIT_H */
