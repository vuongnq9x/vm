/* gen_sha256.c - emit a SignVM bytecode program that computes SHA-256 of
 * input[0] using ONLY the word/register sub-layer (no native sha256).
 *
 * This is the "virtualize a primitive" demo: the SHA-256 round function and
 * K-table end up as VM bytecode (which can then be hardened/whitened), so a
 * native FindCrypt-style scan of the .so finds no SHA-256.
 *
 *   usage:  gen_sha256 out.svmb
 *
 * The emitted program mirrors src/crypto/sha256.c: outer loop over 64-byte
 * blocks, message schedule, 64 rounds, final state add; digest pushed as a
 * 32-byte output.
 */
#include "signvm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* register map */
enum { rA=8,rB=9,rC=10,rD=11,rE=12,rF=13,rG=14,rH=15,
       T1=16,T2=17,S0=18,S1=19,CH=20,MAJ=21,X=22,Y=23,Z=24,
       BLK=30, TOTL=31, OFF=32, DOFF=40, DLEN=41 };
#define Wr(i) (64 + (i))   /* W[i] lives in register 64+i */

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

static uint8_t code[1 << 17];
static size_t  n;

static void u8b(uint8_t v)  { code[n++] = v; }
static void u32b(uint32_t v){ u8b((uint8_t)(v>>24)); u8b((uint8_t)(v>>16)); u8b((uint8_t)(v>>8)); u8b((uint8_t)v); }

static void rset(int d,uint32_t v){u8b(OP_RSET);u8b((uint8_t)d);u32b(v);}
static void rmov(int d,int s){u8b(OP_RMOV);u8b((uint8_t)d);u8b((uint8_t)s);}
static void radd(int d,int a,int b){u8b(OP_RADD);u8b((uint8_t)d);u8b((uint8_t)a);u8b((uint8_t)b);}
static void rxor(int d,int a,int b){u8b(OP_RXOR);u8b((uint8_t)d);u8b((uint8_t)a);u8b((uint8_t)b);}
static void rand_(int d,int a,int b){u8b(OP_RAND);u8b((uint8_t)d);u8b((uint8_t)a);u8b((uint8_t)b);}
static void rnot(int d,int s){u8b(OP_RNOT);u8b((uint8_t)d);u8b((uint8_t)s);}
static void rrotr(int d,int s,int k){u8b(OP_RROTR);u8b((uint8_t)d);u8b((uint8_t)s);u8b((uint8_t)k);}
static void rshr(int d,int s,int k){u8b(OP_RSHR);u8b((uint8_t)d);u8b((uint8_t)s);u8b((uint8_t)k);}
static void raddi(int d,int s,uint32_t v){u8b(OP_RADDI);u8b((uint8_t)d);u8b((uint8_t)s);u32b(v);}
static void mldbe(int d,int off){u8b(OP_MLDBE);u8b((uint8_t)d);u8b((uint8_t)off);}
static void mstbe(int off,int s){u8b(OP_MSTBE);u8b((uint8_t)off);u8b((uint8_t)s);}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s out.svmb\n", argv[0]); return 2; }

    /* load input[0] into MEM, then apply SHA-256 (MD) padding */
    u8b(OP_PUSH_INPUT); u8b(0);
    u8b(OP_MLOAD); u8b(TOTL);
    u8b(OP_PAD64BE); u8b(TOTL);
    for (int i = 0; i < 8; i++) rset(i, H0[i]);     /* state h0..h7 -> R0..R7 */
    rset(BLK, 0);

    size_t loop_top = n;                            /* do { ... } while (BLK < TOTL) */

    /* load W[0..15] from MEM at BLK + 4*i */
    rmov(OFF, BLK);
    mldbe(Wr(0), OFF);
    for (int i = 1; i < 16; i++) { raddi(OFF, OFF, 4); mldbe(Wr(i), OFF); }

    /* extend W[16..63] */
    for (int i = 16; i < 64; i++) {
        rrotr(X, Wr(i-15), 7);  rrotr(Y, Wr(i-15), 18); rxor(X, X, Y);
        rshr (Y, Wr(i-15), 3);  rxor(X, X, Y);                 /* X = s0 */
        rrotr(Y, Wr(i-2), 17);  rrotr(Z, Wr(i-2), 19);  rxor(Y, Y, Z);
        rshr (Z, Wr(i-2), 10);  rxor(Y, Y, Z);                 /* Y = s1 */
        radd(Wr(i), Wr(i-16), X); radd(Wr(i), Wr(i), Wr(i-7)); radd(Wr(i), Wr(i), Y);
    }

    /* working vars a..h = state */
    for (int i = 0; i < 8; i++) rmov(rA + i, i);

    /* 64 rounds */
    for (int i = 0; i < 64; i++) {
        rrotr(S1, rE, 6); rrotr(X, rE, 11); rxor(S1, S1, X); rrotr(X, rE, 25); rxor(S1, S1, X);
        rand_(CH, rE, rF); rnot(X, rE); rand_(X, X, rG); rxor(CH, CH, X);
        radd(T1, rH, S1); radd(T1, T1, CH); rset(X, K[i]); radd(T1, T1, X); radd(T1, T1, Wr(i));
        rrotr(S0, rA, 2); rrotr(X, rA, 13); rxor(S0, S0, X); rrotr(X, rA, 22); rxor(S0, S0, X);
        rand_(MAJ, rA, rB); rand_(X, rA, rC); rxor(MAJ, MAJ, X); rand_(X, rB, rC); rxor(MAJ, MAJ, X);
        radd(T2, S0, MAJ);
        rmov(rH, rG); rmov(rG, rF); rmov(rF, rE); radd(rE, rD, T1);
        rmov(rD, rC); rmov(rC, rB); rmov(rB, rA); radd(rA, T1, T2);
    }

    /* state += working */
    for (int i = 0; i < 8; i++) radd(i, i, rA + i);

    /* next block */
    raddi(BLK, BLK, 64);
    u8b(OP_RJLT); u8b(BLK); u8b(TOTL); u8b((uint8_t)(loop_top>>8)); u8b((uint8_t)loop_top);

    /* digest: store h0..h7 big-endian into MEM[0..32), then push */
    rset(OFF, 0);
    mstbe(OFF, 0);
    for (int i = 1; i < 8; i++) { raddi(OFF, OFF, 4); mstbe(OFF, i); }
    rset(DOFF, 0); rset(DLEN, 32);
    u8b(OP_MPUSH); u8b(DOFF); u8b(DLEN);
    u8b(OP_OUTPUT);
    u8b(OP_HALT);

    /* write container: magic, ver, flags=0, 0 consts, code */
    FILE *f = fopen(argv[1], "wb");
    if (!f) { perror("open"); return 1; }
    uint8_t hdr[12];
    memcpy(hdr, SIGNVM_MAGIC, 4);
    hdr[4] = SIGNVM_VERSION; hdr[5] = 0; hdr[6] = 0; hdr[7] = 0;          /* 0 consts */
    hdr[8] = (uint8_t)(n>>24); hdr[9]=(uint8_t)(n>>16); hdr[10]=(uint8_t)(n>>8); hdr[11]=(uint8_t)n;
    fwrite(hdr, 1, 12, f);
    fwrite(code, 1, n, f);
    fclose(f);
    fprintf(stderr, "wrote %s (%zu code bytes)\n", argv[1], n);
    return 0;
}
