/* vsha512_emit.h - emit a SignVM bytecode program that computes SHA-512 of
 * input[0] using only the 64-bit register family (no native sha512 opcode).
 *
 * Mirrors src/crypto/sha512.c: 80 rounds, 128-byte blocks, 64-bit words. The
 * 64-bit data lives in R64[]; memory offsets and the block counter live in the
 * 32-bit R[] (so mldbe64/mstbe64 take a 32-bit offset register). pad128be
 * applies the Merkle-Damgard padding with a 128-bit length field.
 *
 * emit_sha512(code) writes the code bytes and returns their count (allow at
 * least 16 KiB). Shared by tools/gen_sha512.c and the test suite.
 */
#ifndef VSHA512_EMIT_H
#define VSHA512_EMIT_H

#include "signvm.h"
#include <stddef.h>
#include <stdint.h>

static size_t emit_sha512(uint8_t *code) {
    /* 64-bit data registers */
    enum { rA=8,rB=9,rC=10,rD=11,rE=12,rF=13,rG=14,rH=15,
           T1=16,T2=17,S0=18,S1=19,CH=20,MAJ=21,X=22,Y=23,Z=24 };
    /* 32-bit registers: block counter, padded length, and a memory cursor */
    enum { BLK=200, TOTL=201, OFF=202, DOFF=203, DLEN=204 };

    static const uint64_t H0[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL };
    static const uint64_t K[80] = {
        0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
        0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
        0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
        0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL };

    size_t n = 0;
#define U8(v)          (code[n++] = (uint8_t)(v))
#define U32(v)         do { uint32_t v_=(uint32_t)(v); U8(v_>>24); U8(v_>>16); U8(v_>>8); U8(v_); } while (0)
#define U64(v)         do { uint64_t w_=(uint64_t)(v); for (int b_=56; b_>=0; b_-=8) U8(w_>>b_); } while (0)
/* 32-bit ops (offsets / loop counter) */
#define RSET(d,v)      do { U8(OP_RSET);  U8(d); U32(v); } while (0)
#define RMOV(d,s)      do { U8(OP_RMOV);  U8(d); U8(s); } while (0)
#define RADDI(d,s,v)   do { U8(OP_RADDI); U8(d); U8(s); U32(v); } while (0)
/* 64-bit ops (data) */
#define RSET64(d,v)    do { U8(OP_RSET64);  U8(d); U64(v); } while (0)
#define RMOV64(d,s)    do { U8(OP_RMOV64);  U8(d); U8(s); } while (0)
#define RADD64(d,a,b)  do { U8(OP_RADD64);  U8(d); U8(a); U8(b); } while (0)
#define RXOR64(d,a,b)  do { U8(OP_RXOR64);  U8(d); U8(a); U8(b); } while (0)
#define RAND64(d,a,b)  do { U8(OP_RAND64);  U8(d); U8(a); U8(b); } while (0)
#define RNOT64(d,s)    do { U8(OP_RNOT64);  U8(d); U8(s); } while (0)
#define RROTR64(d,s,k) do { U8(OP_RROTR64); U8(d); U8(s); U8(k); } while (0)
#define RSHR64(d,s,k)  do { U8(OP_RSHR64);  U8(d); U8(s); U8(k); } while (0)
#define MLDBE64(d,o)   do { U8(OP_MLDBE64); U8(d); U8(o); } while (0)
#define MSTBE64(o,s)   do { U8(OP_MSTBE64); U8(o); U8(s); } while (0)
#define Wr(i)          (64 + (i))   /* W[i] lives in R64[64+i] */

    /* load input[0] into MEM, then apply SHA-512 padding (128-bit length) */
    U8(OP_PUSH_INPUT); U8(0);
    U8(OP_MLOAD); U8(TOTL);
    U8(OP_PAD128BE); U8(TOTL);
    for (int i = 0; i < 8; i++) RSET64(i, H0[i]);   /* state h0..h7 -> R64[0..7] */
    RSET(BLK, 0);

    size_t loop_top = n;                            /* do { ... } while (BLK < TOTL) */

    /* load W[0..15] from MEM at BLK + 8*i */
    RMOV(OFF, BLK);
    MLDBE64(Wr(0), OFF);
    for (int i = 1; i < 16; i++) { RADDI(OFF, OFF, 8); MLDBE64(Wr(i), OFF); }

    /* extend W[16..79] */
    for (int i = 16; i < 80; i++) {
        RROTR64(X, Wr(i-15), 1);  RROTR64(Y, Wr(i-15), 8);  RXOR64(X, X, Y);
        RSHR64 (Y, Wr(i-15), 7);  RXOR64(X, X, Y);                  /* X = s0 */
        RROTR64(Y, Wr(i-2), 19);  RROTR64(Z, Wr(i-2), 61);  RXOR64(Y, Y, Z);
        RSHR64 (Z, Wr(i-2), 6);   RXOR64(Y, Y, Z);                  /* Y = s1 */
        RADD64(Wr(i), Wr(i-16), X); RADD64(Wr(i), Wr(i), Wr(i-7)); RADD64(Wr(i), Wr(i), Y);
    }

    /* working vars a..h = state */
    for (int i = 0; i < 8; i++) RMOV64(rA + i, i);

    /* 80 rounds */
    for (int i = 0; i < 80; i++) {
        RROTR64(S1, rE, 14); RROTR64(X, rE, 18); RXOR64(S1, S1, X); RROTR64(X, rE, 41); RXOR64(S1, S1, X);
        RAND64(CH, rE, rF); RNOT64(X, rE); RAND64(X, X, rG); RXOR64(CH, CH, X);
        RADD64(T1, rH, S1); RADD64(T1, T1, CH); RSET64(X, K[i]); RADD64(T1, T1, X); RADD64(T1, T1, Wr(i));
        RROTR64(S0, rA, 28); RROTR64(X, rA, 34); RXOR64(S0, S0, X); RROTR64(X, rA, 39); RXOR64(S0, S0, X);
        RAND64(MAJ, rA, rB); RAND64(X, rA, rC); RXOR64(MAJ, MAJ, X); RAND64(X, rB, rC); RXOR64(MAJ, MAJ, X);
        RADD64(T2, S0, MAJ);
        RMOV64(rH, rG); RMOV64(rG, rF); RMOV64(rF, rE); RADD64(rE, rD, T1);
        RMOV64(rD, rC); RMOV64(rC, rB); RMOV64(rB, rA); RADD64(rA, T1, T2);
    }

    /* state += working */
    for (int i = 0; i < 8; i++) RADD64(i, i, rA + i);

    /* next block */
    RADDI(BLK, BLK, 128);
    U8(OP_RJLT); U8(BLK); U8(TOTL); U8((uint8_t)(loop_top>>8)); U8((uint8_t)loop_top);

    /* digest: store h0..h7 big-endian into MEM[0..64), then push */
    RSET(OFF, 0);
    MSTBE64(OFF, 0);
    for (int i = 1; i < 8; i++) { RADDI(OFF, OFF, 8); MSTBE64(OFF, i); }
    RSET(DOFF, 0); RSET(DLEN, 64);
    U8(OP_MPUSH); U8(DOFF); U8(DLEN);
    U8(OP_OUTPUT);
    U8(OP_HALT);

#undef U8
#undef U32
#undef U64
#undef RSET
#undef RMOV
#undef RADDI
#undef RSET64
#undef RMOV64
#undef RADD64
#undef RXOR64
#undef RAND64
#undef RNOT64
#undef RROTR64
#undef RSHR64
#undef MLDBE64
#undef MSTBE64
#undef Wr
    return n;
}

#endif /* VSHA512_EMIT_H */
