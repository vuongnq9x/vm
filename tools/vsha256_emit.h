/* vsha256_emit.h - emit SignVM bytecode that computes SHA-256 using ONLY the
 * word/register sub-layer (no native sha256 opcode).
 *
 * The SHA-256 round function and K-table become VM bytecode (which can then be
 * hardened/whitened), so a native FindCrypt-style scan of the .so finds no
 * SHA-256. The emitter is split so it can be reused as a building block:
 *
 *   emit_sha256_at(code, &n, from, to)  - append SHA-256 at offset n.
 *       from = SHA256_FROM_INPUT0  hash input[0]
 *            = SHA256_FROM_STACK   hash the top-of-stack buffer (consumed)
 *       to   = SHA256_TO_OUTPUT    finish with output + halt
 *            = SHA256_TO_STACK     leave the 32-byte digest on the stack
 *   emit_sha256(code)                    - standalone program: input[0] -> output.
 *
 * The TO_STACK / FROM_STACK forms let higher primitives (e.g. HMAC) compose the
 * hash without a native call. Shared by tools/gen_sha256.c and the test suite.
 */
#ifndef VSHA256_EMIT_H
#define VSHA256_EMIT_H

#include "signvm.h"
#include <stddef.h>
#include <stdint.h>

enum { SHA256_FROM_INPUT0, SHA256_FROM_STACK };
enum { SHA256_TO_OUTPUT,   SHA256_TO_STACK  };

static void emit_sha256_at(uint8_t *code, size_t *pn, int from, int to) {
    /* register map (mirrors the C reference) */
    enum { rA=8,rB=9,rC=10,rD=11,rE=12,rF=13,rG=14,rH=15,
           T1=16,T2=17,S0=18,S1=19,CH=20,MAJ=21,X=22,Y=23,Z=24,
           BLK=30, TOTL=31, OFF=32, DOFF=40, DLEN=41 };
    static const uint32_t H0[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };

    size_t n = *pn;
#define U8(v)        (code[n++] = (uint8_t)(v))
#define U32(v)       do { uint32_t v_=(uint32_t)(v); U8(v_>>24); U8(v_>>16); U8(v_>>8); U8(v_); } while (0)
#define RSET(d,v)    do { U8(OP_RSET);  U8(d); U32(v); } while (0)
#define RMOV(d,s)    do { U8(OP_RMOV);  U8(d); U8(s); } while (0)
#define RADD(d,a,b)  do { U8(OP_RADD);  U8(d); U8(a); U8(b); } while (0)
#define RXOR(d,a,b)  do { U8(OP_RXOR);  U8(d); U8(a); U8(b); } while (0)
#define RAND(d,a,b)  do { U8(OP_RAND);  U8(d); U8(a); U8(b); } while (0)
#define RNOT(d,s)    do { U8(OP_RNOT);  U8(d); U8(s); } while (0)
#define RROTR(d,s,k) do { U8(OP_RROTR); U8(d); U8(s); U8(k); } while (0)
#define RSHR(d,s,k)  do { U8(OP_RSHR);  U8(d); U8(s); U8(k); } while (0)
#define RADDI(d,s,v) do { U8(OP_RADDI); U8(d); U8(s); U32(v); } while (0)
#define MLDBE(d,o)   do { U8(OP_MLDBE); U8(d); U8(o); } while (0)
#define MSTBE(o,s)   do { U8(OP_MSTBE); U8(o); U8(s); } while (0)
#define Wr(i)        (64 + (i))

    /* source buffer -> MEM, then SHA-256 (MD) padding */
    if (from == SHA256_FROM_INPUT0) { U8(OP_PUSH_INPUT); U8(0); }
    U8(OP_MLOAD); U8(TOTL);
    U8(OP_PAD64BE); U8(TOTL);
    for (int i = 0; i < 8; i++) RSET(i, H0[i]);
    RSET(BLK, 0);

    size_t loop_top = n;

    RMOV(OFF, BLK);
    MLDBE(Wr(0), OFF);
    for (int i = 1; i < 16; i++) { RADDI(OFF, OFF, 4); MLDBE(Wr(i), OFF); }

    for (int i = 16; i < 64; i++) {
        RROTR(X, Wr(i-15), 7);  RROTR(Y, Wr(i-15), 18); RXOR(X, X, Y);
        RSHR (Y, Wr(i-15), 3);  RXOR(X, X, Y);
        RROTR(Y, Wr(i-2), 17);  RROTR(Z, Wr(i-2), 19);  RXOR(Y, Y, Z);
        RSHR (Z, Wr(i-2), 10);  RXOR(Y, Y, Z);
        RADD(Wr(i), Wr(i-16), X); RADD(Wr(i), Wr(i), Wr(i-7)); RADD(Wr(i), Wr(i), Y);
    }

    for (int i = 0; i < 8; i++) RMOV(rA + i, i);

    for (int i = 0; i < 64; i++) {
        RROTR(S1, rE, 6); RROTR(X, rE, 11); RXOR(S1, S1, X); RROTR(X, rE, 25); RXOR(S1, S1, X);
        RAND(CH, rE, rF); RNOT(X, rE); RAND(X, X, rG); RXOR(CH, CH, X);
        RADD(T1, rH, S1); RADD(T1, T1, CH); RSET(X, K[i]); RADD(T1, T1, X); RADD(T1, T1, Wr(i));
        RROTR(S0, rA, 2); RROTR(X, rA, 13); RXOR(S0, S0, X); RROTR(X, rA, 22); RXOR(S0, S0, X);
        RAND(MAJ, rA, rB); RAND(X, rA, rC); RXOR(MAJ, MAJ, X); RAND(X, rB, rC); RXOR(MAJ, MAJ, X);
        RADD(T2, S0, MAJ);
        RMOV(rH, rG); RMOV(rG, rF); RMOV(rF, rE); RADD(rE, rD, T1);
        RMOV(rD, rC); RMOV(rC, rB); RMOV(rB, rA); RADD(rA, T1, T2);
    }

    for (int i = 0; i < 8; i++) RADD(i, i, rA + i);

    RADDI(BLK, BLK, 64);
    U8(OP_RJLT); U8(BLK); U8(TOTL); U8((uint8_t)(loop_top>>8)); U8((uint8_t)loop_top);

    RSET(OFF, 0);
    MSTBE(OFF, 0);
    for (int i = 1; i < 8; i++) { RADDI(OFF, OFF, 4); MSTBE(OFF, i); }
    RSET(DOFF, 0); RSET(DLEN, 32);
    U8(OP_MPUSH); U8(DOFF); U8(DLEN);
    if (to == SHA256_TO_OUTPUT) { U8(OP_OUTPUT); U8(OP_HALT); }

    *pn = n;
#undef U8
#undef U32
#undef RSET
#undef RMOV
#undef RADD
#undef RXOR
#undef RAND
#undef RNOT
#undef RROTR
#undef RSHR
#undef RADDI
#undef MLDBE
#undef MSTBE
#undef Wr
}

static size_t emit_sha256(uint8_t *code) {
    size_t n = 0;
    emit_sha256_at(code, &n, SHA256_FROM_INPUT0, SHA256_TO_OUTPUT);
    return n;
}

#endif /* VSHA256_EMIT_H */
