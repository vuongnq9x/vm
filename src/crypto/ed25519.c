/* ed25519.c - Ed25519 sign/verify (RFC 8032).
 *
 * Field/group arithmetic and the sign/verify core are ported, essentially
 * verbatim, from TweetNaCl by Bernstein, van Gastel, Janssen, Lange,
 * Schwabe and Smetsers (https://tweetnacl.cr.yp.to/) which is in the public
 * domain. TweetNaCl's internal SHA-512 is replaced by our sha512().
 */
#include "crypto.h"
#include <stdlib.h>
#include <string.h>

typedef uint8_t  u8;
typedef uint64_t u64;
typedef int64_t  i64;
typedef i64 gf[16];

static const gf
    gf0 = {0},
    gf1 = {1},
    D  = {0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,
          0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203},
    D2 = {0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,
          0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406},
    X  = {0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,
          0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169},
    Y  = {0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,
          0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666},
    I  = {0xa0b0,0x4a0e,0x1b27,0xc4ee,0xe478,0xad2f,0x1806,0x2f43,
          0xd7a7,0x3dfb,0x0099,0x2b4d,0xdf0b,0x4fc1,0x2480,0x2b83};

static int vn(const u8 *x, const u8 *y, int n) {
    unsigned int i, d = 0;
    for (i = 0; i < (unsigned)n; i++) d |= x[i] ^ y[i];
    return (1 & ((d - 1) >> 8)) - 1;
}
static int crypto_verify_32(const u8 *x, const u8 *y) { return vn(x, y, 32); }

static void set25519(gf r, const gf a) { int i; for (i=0;i<16;i++) r[i]=a[i]; }

static void car25519(gf o) {
    int i; i64 c;
    for (i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        c = o[i] >> 16;
        o[(i+1)*(i<15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536; /* == c<<16 but defined for negative c */
    }
}

static void sel25519(gf p, gf q, int b) {
    i64 t, i, c = ~(b - 1);
    for (i = 0; i < 16; i++) { t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}

static void pack25519(u8 *o, const gf n) {
    int i, j, b; gf m, t;
    for (i = 0; i < 16; i++) t[i] = n[i];
    car25519(t); car25519(t); car25519(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1);
            m[i-1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) { o[2*i] = t[i] & 0xff; o[2*i+1] = t[i] >> 8; }
}

static int neq25519(const gf a, const gf b) {
    u8 c[32], d[32];
    pack25519(c, a); pack25519(d, b);
    return crypto_verify_32(c, d);
}
static u8 par25519(const gf a) { u8 d[32]; pack25519(d, a); return d[0] & 1; }

static void unpack25519(gf o, const u8 *n) {
    int i;
    for (i = 0; i < 16; i++) o[i] = n[2*i] + ((i64)n[2*i+1] << 8);
    o[15] &= 0x7fff;
}

static void A(gf o, const gf a, const gf b) { int i; for (i=0;i<16;i++) o[i]=a[i]+b[i]; }
static void Z(gf o, const gf a, const gf b) { int i; for (i=0;i<16;i++) o[i]=a[i]-b[i]; }

static void M(gf o, const gf a, const gf b) {
    i64 i, j, t[31];
    for (i = 0; i < 31; i++) t[i] = 0;
    for (i = 0; i < 16; i++) for (j = 0; j < 16; j++) t[i+j] += a[i] * b[j];
    for (i = 0; i < 15; i++) t[i] += 38 * t[i+16];
    for (i = 0; i < 16; i++) o[i] = t[i];
    car25519(o); car25519(o);
}
static void S(gf o, const gf a) { M(o, a, a); }

static void inv25519(gf o, const gf i) {
    gf c; int a;
    for (a = 0; a < 16; a++) c[a] = i[a];
    for (a = 253; a >= 0; a--) { S(c, c); if (a != 2 && a != 4) M(c, c, i); }
    for (a = 0; a < 16; a++) o[a] = c[a];
}

static void pow2523(gf o, const gf i) {
    gf c; int a;
    for (a = 0; a < 16; a++) c[a] = i[a];
    for (a = 250; a >= 0; a--) { S(c, c); if (a != 1) M(c, c, i); }
    for (a = 0; a < 16; a++) o[a] = c[a];
}

static void add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    Z(a, p[1], p[0]); Z(t, q[1], q[0]); M(a, a, t);
    A(b, p[0], p[1]); A(t, q[0], q[1]); M(b, b, t);
    M(c, p[3], q[3]); M(c, c, D2);
    M(d, p[2], q[2]); A(d, d, d);
    Z(e, b, a); Z(f, d, c); A(g, d, c); A(h, b, a);
    M(p[0], e, f); M(p[1], h, g); M(p[2], g, f); M(p[3], e, h);
}

static void cswap(gf p[4], gf q[4], u8 b) { int i; for (i=0;i<4;i++) sel25519(p[i], q[i], b); }

static void pack(u8 *r, gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    M(tx, p[0], zi); M(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= par25519(tx) << 7;
}

static void scalarmult(gf p[4], gf q[4], const u8 *s) {
    int i;
    set25519(p[0], gf0); set25519(p[1], gf1);
    set25519(p[2], gf1); set25519(p[3], gf0);
    for (i = 255; i >= 0; i--) {
        u8 b = (s[i/8] >> (i & 7)) & 1;
        cswap(p, q, b); add(q, p); add(p, p); cswap(p, q, b);
    }
}

static void scalarbase(gf p[4], const u8 *s) {
    gf q[4];
    set25519(q[0], X); set25519(q[1], Y); set25519(q[2], gf1); M(q[3], X, Y);
    scalarmult(p, q, s);
}

static const u64 L[32] = {
    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
};

static void modL(u8 *r, i64 x[64]) {
    i64 carry, i, j;
    for (i = 63; i >= 32; i--) {
        carry = 0;
        for (j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * (i64)L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256; /* == carry<<8 but defined for negative carry */
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (i64)L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++) x[j] -= carry * (i64)L[j];
    for (i = 0; i < 32; i++) { x[i+1] += x[i] >> 8; r[i] = x[i] & 255; }
}

static void reduce(u8 *r) {
    i64 x[64], i;
    for (i = 0; i < 64; i++) x[i] = (u64)r[i];
    for (i = 0; i < 64; i++) r[i] = 0;
    modL(r, x);
}

/* ---- public API ---- */

void ed25519_pubkey_from_seed(const uint8_t seed[ED25519_SEED_LEN],
                              uint8_t pk[ED25519_PUBKEY_LEN]) {
    u8 d[64];
    gf p[4];
    sha512(seed, 32, d);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    scalarbase(p, d);
    pack(pk, p);
}

void ed25519_sign(const uint8_t *msg, size_t msglen,
                  const uint8_t seed[ED25519_SEED_LEN],
                  uint8_t sig[ED25519_SIG_LEN]) {
    u8 d[64], h[64], r[64], pk[32];
    i64 i, j, x[64];
    gf p[4];

    /* a = clamp(SHA512(seed)[0:32]); prefix = SHA512(seed)[32:64] */
    sha512(seed, 32, d);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    ed25519_pubkey_from_seed(seed, pk);

    /* r = SHA512(prefix || msg) */
    u8 *rbuf = (u8 *)malloc(32 + msglen);
    if (!rbuf) { memset(sig, 0, ED25519_SIG_LEN); return; }
    memcpy(rbuf, d + 32, 32);
    if (msglen) memcpy(rbuf + 32, msg, msglen);
    sha512(rbuf, 32 + msglen, r);
    reduce(r);

    /* R = r*B; sig[0:32] = R */
    scalarbase(p, r);
    pack(sig, p);

    /* h = SHA512(R || A || msg) */
    u8 *hbuf = (u8 *)malloc(64 + msglen);
    if (!hbuf) { free(rbuf); memset(sig, 0, ED25519_SIG_LEN); return; }
    memcpy(hbuf, sig, 32);
    memcpy(hbuf + 32, pk, 32);
    if (msglen) memcpy(hbuf + 64, msg, msglen);
    sha512(hbuf, 64 + msglen, h);
    reduce(h);

    /* S = (r + h*a) mod L; sig[32:64] = S */
    for (i = 0; i < 64; i++) x[i] = 0;
    for (i = 0; i < 32; i++) x[i] = (u64)r[i];
    for (i = 0; i < 32; i++) for (j = 0; j < 32; j++) x[i+j] += (i64)h[i] * (i64)d[j];
    modL(sig + 32, x);

    free(rbuf);
    free(hbuf);
}

static int unpackneg(gf r[4], const u8 p[32]) {
    gf t, chk, num, den, den2, den4, den6;
    set25519(r[2], gf1);
    unpack25519(r[1], p);
    S(num, r[1]); M(den, num, D);
    Z(num, num, r[2]); A(den, r[2], den);
    S(den2, den); S(den4, den2); M(den6, den4, den2);
    M(t, den6, num); M(t, t, den);
    pow2523(t, t);
    M(t, t, num); M(t, t, den); M(t, t, den); M(r[0], t, den);
    S(chk, r[0]); M(chk, chk, den);
    if (neq25519(chk, num)) M(r[0], r[0], I);
    S(chk, r[0]); M(chk, chk, den);
    if (neq25519(chk, num)) return -1;
    if (par25519(r[0]) == (p[31] >> 7)) Z(r[0], gf0, r[0]);
    M(r[3], r[0], r[1]);
    return 0;
}

int ed25519_verify(const uint8_t *msg, size_t msglen,
                   const uint8_t sig[ED25519_SIG_LEN],
                   const uint8_t pk[ED25519_PUBKEY_LEN]) {
    u8 t[32], h[64];
    gf p[4], q[4];
    int ok;

    if (unpackneg(q, pk)) return 0;

    /* h = SHA512(R || A || msg) */
    u8 *hbuf = (u8 *)malloc(64 + msglen);
    if (!hbuf) return 0;
    memcpy(hbuf, sig, 32);
    memcpy(hbuf + 32, pk, 32);
    if (msglen) memcpy(hbuf + 64, msg, msglen);
    sha512(hbuf, 64 + msglen, h);
    free(hbuf);
    reduce(h);

    scalarmult(p, q, h);
    scalarbase(q, sig + 32);
    add(p, q);
    pack(t, p);

    ok = (crypto_verify_32(sig, t) == 0);
    return ok ? 1 : 0;
}
