/* vmd5_emit.h - emit a SignVM bytecode program that computes MD5 of input[0]
 * using the 32-bit register ISA plus the little-endian memory ops (no native
 * md5 opcode).
 *
 * Mirrors src/crypto/md5.c: 64 rounds, 64-byte blocks. MD5 is little-endian -
 * message words are read with mldle, the length is appended little-endian by
 * pad64le, and the digest is stored with mstle. The per-round message index g
 * is a compile-time constant (the loop is fully unrolled). MD5 rotates left, so
 * rotl(x,s) is emitted as rrotr(x, 32-s).
 *
 * emit_md5(code) writes the code bytes and returns their count (allow >= 16 KiB).
 * Shared by tools/gen_md5.c and the test suite.
 */
#ifndef VMD5_EMIT_H
#define VMD5_EMIT_H

#include "signvm.h"
#include <stddef.h>
#include <stdint.h>

static size_t emit_md5(uint8_t *code) {
    enum { rA=8,rB=9,rC=10,rD=11, F=16,T=17,X=18,K=20,
           BLK=200, TOTL=201, OFF=202, DOFF=203, DLEN=204 };
    static const uint32_t Kt[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
    static const uint8_t S[64] = {
        7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
        5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
        4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
        6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21 };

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
#define MLDLE(d,o)   do { U8(OP_MLDLE); U8(d); U8(o); } while (0)
#define MSTLE(o,s)   do { U8(OP_MSTLE); U8(o); U8(s); } while (0)
#define Mr(i)        (64 + (i))   /* M[i] lives in R[64+i] */

    U8(OP_PUSH_INPUT); U8(0);
    U8(OP_MLOAD); U8(TOTL);
    U8(OP_PAD64LE); U8(TOTL);
    RSET(0, 0x67452301); RSET(1, 0xefcdab89); RSET(2, 0x98badcfe); RSET(3, 0x10325476);
    RSET(BLK, 0);

    size_t loop_top = n;

    /* load M[0..15] little-endian */
    RMOV(OFF, BLK);
    MLDLE(Mr(0), OFF);
    for (int i = 1; i < 16; i++) { RADDI(OFF, OFF, 4); MLDLE(Mr(i), OFF); }

    /* working vars a,b,c,d = state */
    RMOV(rA, 0); RMOV(rB, 1); RMOV(rC, 2); RMOV(rD, 3);

    for (int i = 0; i < 64; i++) {
        int g;
        if (i < 16)      { RAND(F, rB, rC); RNOT(X, rB); RAND(X, X, rD); ROR(F, F, X); g = i; }
        else if (i < 32) { RAND(F, rD, rB); RNOT(X, rD); RAND(X, X, rC); ROR(F, F, X); g = (5*i + 1) & 15; }
        else if (i < 48) { RXOR(F, rB, rC); RXOR(F, F, rD);                            g = (3*i + 5) & 15; }
        else             { RNOT(X, rD); ROR(X, rB, X); RXOR(F, rC, X);                 g = (7*i) & 15; }
        /* f = f + a + K[i] + M[g] */
        RADD(F, F, rA); RSET(K, Kt[i]); RADD(F, F, K); RADD(F, F, Mr(g));
        /* a=d; d=c; c=b; b = b + rotl(f, S[i]) */
        RMOV(rA, rD); RMOV(rD, rC); RMOV(rC, rB);
        RROTL(T, F, S[i]); RADD(rB, rB, T);
    }

    /* state += working */
    for (int i = 0; i < 4; i++) RADD(i, i, rA + i);

    RADDI(BLK, BLK, 64);
    U8(OP_RJLT); U8(BLK); U8(TOTL); U8((uint8_t)(loop_top>>8)); U8((uint8_t)loop_top);

    /* digest: a,b,c,d little-endian -> 16 bytes */
    RSET(OFF, 0);
    MSTLE(OFF, 0);
    for (int i = 1; i < 4; i++) { RADDI(OFF, OFF, 4); MSTLE(OFF, i); }
    RSET(DOFF, 0); RSET(DLEN, 16);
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
#undef MLDLE
#undef MSTLE
#undef Mr
    return n;
}

#endif /* VMD5_EMIT_H */
