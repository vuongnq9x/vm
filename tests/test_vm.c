/* test_vm.c - end-to-end tests: assemble -> load -> run, plus error paths. */
#include "signvm.h"
#include "signvm_asm.h"
#include "signvm_internal.h"
#include "crypto/crypto.h"
#include "../tools/vsha256_emit.h"
#include "../tools/vsha512_emit.h"
#include "../tools/vsha1_emit.h"
#include "../tools/vmd5_emit.h"
#include "../tools/vhmac_emit.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
static char g_err[256];

static int run_src(const char *src, const sv_bytes *in, size_t nin,
                   sv_bytes *out, size_t cap, size_t *nout) {
    uint8_t *bc; size_t bl;
    int rc = signvm_assemble(src, strlen(src), &bc, &bl, g_err, sizeof g_err);
    if (rc) return rc;
    signvm_program *p = signvm_load(bc, bl, g_err, sizeof g_err);
    free(bc);
    if (!p) return SV_ERR_FORMAT;
    rc = signvm_run(p, in, nin, NULL, out, cap, nout, g_err, sizeof g_err);
    signvm_free(p);
    return rc;
}

static char *tohex(const sv_bytes *v) {
    static char buf[8][512]; static int k = 0;
    char *o = buf[k++ & 7];
    for (size_t i = 0; i < v->len && i < 255; i++) snprintf(o + i*2, 3, "%02x", v->data[i]);
    o[(v->len < 255 ? v->len : 255) * 2] = 0;
    return o;
}

/* run src expecting exactly one output; compare its hex to want_hex */
static void expect_hex(const char *name, const char *src,
                       const sv_bytes *in, size_t nin, const char *want_hex) {
    sv_bytes out[8]; size_t nout = 0;
    int rc = run_src(src, in, nin, out, 8, &nout);
    if (rc != SV_OK) { printf("FAIL %s: error %s (%s)\n", name, signvm_strerror(rc), g_err); fails++; return; }
    if (nout != 1) { printf("FAIL %s: expected 1 output, got %zu\n", name, nout); sv_bytes_free_all(out,nout); fails++; return; }
    const char *got = tohex(&out[0]);
    if (strcmp(got, want_hex) != 0) { printf("FAIL %s\n  got : %s\n  want: %s\n", name, got, want_hex); fails++; }
    else printf("ok   %s\n", name);
    sv_bytes_free_all(out, nout);
}

/* run src expecting one ascii output; compare to want string */
static void expect_str(const char *name, const char *src,
                       const sv_bytes *in, size_t nin, const char *want) {
    sv_bytes out[8]; size_t nout = 0;
    int rc = run_src(src, in, nin, out, 8, &nout);
    if (rc != SV_OK) { printf("FAIL %s: error %s (%s)\n", name, signvm_strerror(rc), g_err); fails++; return; }
    if (nout != 1) { printf("FAIL %s: outputs=%zu\n", name, nout); sv_bytes_free_all(out,nout); fails++; return; }
    int ok = (out[0].len == strlen(want) && memcmp(out[0].data, want, out[0].len) == 0);
    if (!ok) { printf("FAIL %s\n  got : %.*s\n  want: %s\n", name, (int)out[0].len, out[0].data, want); fails++; }
    else printf("ok   %s\n", name);
    sv_bytes_free_all(out, nout);
}

static void expect_err(const char *name, const char *src, int want_status) {
    sv_bytes out[8]; size_t nout = 0;
    int rc = run_src(src, NULL, 0, out, 8, &nout);
    sv_bytes_free_all(out, nout);
    if (rc == want_status) printf("ok   %s (rc=%s)\n", name, signvm_strerror(rc));
    else { printf("FAIL %s: rc=%d want=%d\n", name, rc, want_status); fails++; }
}

static sv_bytes B(const char *s) { sv_bytes b; b.data=(uint8_t*)s; b.len=strlen(s); return b; }

/* wrap raw code bytes into a plain (unhardened) container: caller frees *bc */
static int wrap_container(const uint8_t *code, size_t n, uint8_t **bc, size_t *bclen) {
    uint8_t *b = (uint8_t *)malloc(12 + n);
    if (!b) return -1;
    memcpy(b, SIGNVM_MAGIC, 4);
    b[4] = SIGNVM_VERSION; b[5] = 0; b[6] = 0; b[7] = 0;             /* flags, 0 consts */
    b[8]=(uint8_t)(n>>24); b[9]=(uint8_t)(n>>16); b[10]=(uint8_t)(n>>8); b[11]=(uint8_t)n;
    memcpy(b + 12, code, n);
    *bc = b; *bclen = 12 + n;
    return 0;
}

/* run the virtualized SHA-256 program over msg and compare to native sha256 */
static void vsha256_kat(const char *name, const uint8_t *bc, size_t bclen,
                        const uint8_t *msg, size_t mlen) {
    signvm_program *p = signvm_load(bc, bclen, g_err, sizeof g_err);
    if (!p) { printf("FAIL %s: load %s\n", name, g_err); fails++; return; }
    sv_bytes in = { (uint8_t *)msg, mlen };
    sv_bytes out[4]; size_t nout = 0;
    int rc = signvm_run(p, &in, 1, NULL, out, 4, &nout, g_err, sizeof g_err);
    signvm_free(p);
    if (rc != SV_OK || nout != 1 || out[0].len != 32) {
        printf("FAIL %s: rc=%s nout=%zu\n", name, signvm_strerror(rc), nout);
        sv_bytes_free_all(out, nout); fails++; return;
    }
    uint8_t want[32]; sha256(msg, mlen, want);
    if (memcmp(out[0].data, want, 32) != 0) { printf("FAIL %s: digest mismatch\n", name); fails++; }
    else printf("ok   %s\n", name);
    sv_bytes_free_all(out, nout);
}

/* run the virtualized SHA-512 program over msg and compare to native sha512 */
static void vsha512_kat(const char *name, const uint8_t *bc, size_t bclen,
                        const uint8_t *msg, size_t mlen) {
    signvm_program *p = signvm_load(bc, bclen, g_err, sizeof g_err);
    if (!p) { printf("FAIL %s: load %s\n", name, g_err); fails++; return; }
    sv_bytes in = { (uint8_t *)msg, mlen };
    sv_bytes out[4]; size_t nout = 0;
    int rc = signvm_run(p, &in, 1, NULL, out, 4, &nout, g_err, sizeof g_err);
    signvm_free(p);
    if (rc != SV_OK || nout != 1 || out[0].len != 64) {
        printf("FAIL %s: rc=%s nout=%zu\n", name, signvm_strerror(rc), nout);
        sv_bytes_free_all(out, nout); fails++; return;
    }
    uint8_t want[64]; sha512(msg, mlen, want);
    if (memcmp(out[0].data, want, 64) != 0) { printf("FAIL %s: digest mismatch\n", name); fails++; }
    else printf("ok   %s\n", name);
    sv_bytes_free_all(out, nout);
}

/* generic virtualized-hash KAT: compare program output to a native digest */
static void vhash_kat(const char *name, const uint8_t *bc, size_t bclen,
                      const uint8_t *msg, size_t mlen,
                      void (*native)(const uint8_t*, size_t, uint8_t*), size_t dlen) {
    signvm_program *p = signvm_load(bc, bclen, g_err, sizeof g_err);
    if (!p) { printf("FAIL %s: load %s\n", name, g_err); fails++; return; }
    sv_bytes in = { (uint8_t *)msg, mlen };
    sv_bytes out[4]; size_t nout = 0;
    int rc = signvm_run(p, &in, 1, NULL, out, 4, &nout, g_err, sizeof g_err);
    signvm_free(p);
    if (rc != SV_OK || nout != 1 || out[0].len != dlen) {
        printf("FAIL %s: rc=%s nout=%zu\n", name, signvm_strerror(rc), nout);
        sv_bytes_free_all(out, nout); fails++; return;
    }
    uint8_t want[64]; native(msg, mlen, want);
    if (memcmp(out[0].data, want, dlen) != 0) { printf("FAIL %s: digest mismatch\n", name); fails++; }
    else printf("ok   %s\n", name);
    sv_bytes_free_all(out, nout);
}

/* build container, run KATs over edge-case sizes, and round-trip the program */
static void virtual_hash_suite(const char *tag, size_t (*emit)(uint8_t*),
                               void (*native)(const uint8_t*, size_t, uint8_t*), size_t dlen) {
    static uint8_t code[1 << 17];
    size_t n = emit(code);
    uint8_t *bc; size_t bclen;
    if (wrap_container(code, n, &bc, &bclen) != 0) { printf("FAIL %s: oom\n", tag); fails++; return; }
    char big[200]; for (size_t i = 0; i < sizeof big; i++) big[i] = (char)('a' + i % 26);
    char name[64];
    size_t sizes[] = {0, 3, 55, 56, 64, 200};
    for (size_t i = 0; i < 6; i++) {
        snprintf(name, sizeof name, "%s(%zu)", tag, sizes[i]);
        vhash_kat(name, bc, bclen, (const uint8_t *)big, sizes[i], native, dlen);
    }
    char *txt; size_t tl;
    if (signvm_disasm_text(bc, bclen, &txt, &tl, g_err, sizeof g_err) == 0) {
        uint8_t *bc2; size_t bl2;
        int ra = signvm_assemble(txt, tl, &bc2, &bl2, g_err, sizeof g_err);
        int ok = (ra == 0 && bl2 == bclen && memcmp(bc, bc2, bclen) == 0);
        snprintf(name, sizeof name, "%s asm<->disasm round-trip", tag);
        printf("%s   %s\n", ok ? "ok  " : "FAIL", name);
        if (!ok) fails++;
        if (ra == 0) free(bc2);
        free(txt);
    } else { printf("FAIL %s disasm: %s\n", tag, g_err); fails++; }
    free(bc);
}

/* assemble src -> disassemble -> reassemble, asserting identical bytecode.
 * This is the README's "round-trip is part of the test suite" promise. */
static void roundtrip(const char *name, const char *src) {
    uint8_t *bc1 = NULL, *bc2 = NULL; size_t bl1 = 0, bl2 = 0;
    if (signvm_assemble(src, strlen(src), &bc1, &bl1, g_err, sizeof g_err) != 0) {
        printf("FAIL %s: assemble #1 %s\n", name, g_err); fails++; return;
    }
    char *txt = NULL; size_t tl = 0;
    if (signvm_disasm_text(bc1, bl1, &txt, &tl, g_err, sizeof g_err) != 0) {
        printf("FAIL %s: disasm %s\n", name, g_err); free(bc1); fails++; return;
    }
    if (signvm_assemble(txt, tl, &bc2, &bl2, g_err, sizeof g_err) != 0) {
        printf("FAIL %s: assemble #2 %s\n", name, g_err); free(bc1); free(txt); fails++; return;
    }
    int ok = (bl1 == bl2 && memcmp(bc1, bc2, bl1) == 0);
    printf("%s   %s\n", ok ? "ok  " : "FAIL", name);
    if (!ok) fails++;
    free(bc1); free(bc2); free(txt);
}

/* assert that assembling src fails (parser strictness) */
static void expect_asm_fail(const char *name, const char *src) {
    uint8_t *bc = NULL; size_t bl = 0;
    int rc = signvm_assemble(src, strlen(src), &bc, &bl, g_err, sizeof g_err);
    if (rc != 0) printf("ok   %s\n", name);
    else { printf("FAIL %s: assembled but should be rejected\n", name); free(bc); fails++; }
}

/* HMAC-SHA256 KAT: virtualized program (input[0]=msg, input[1]=key) vs native */
static void vhmac_kat(const char *name, const uint8_t *bc, size_t bclen,
                      const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen) {
    signvm_program *p = signvm_load(bc, bclen, g_err, sizeof g_err);
    if (!p) { printf("FAIL %s: load %s\n", name, g_err); fails++; return; }
    sv_bytes in[2] = { { (uint8_t *)msg, mlen }, { (uint8_t *)key, klen } };
    sv_bytes out[4]; size_t nout = 0;
    int rc = signvm_run(p, in, 2, NULL, out, 4, &nout, g_err, sizeof g_err);
    signvm_free(p);
    if (rc != SV_OK || nout != 1 || out[0].len != 32) {
        printf("FAIL %s: rc=%s nout=%zu\n", name, signvm_strerror(rc), nout);
        sv_bytes_free_all(out, nout); fails++; return;
    }
    uint8_t want[32]; hmac_sha256(key, klen, msg, mlen, want);
    if (memcmp(out[0].data, want, 32) != 0) { printf("FAIL %s: mac mismatch\n", name); fails++; }
    else printf("ok   %s\n", name);
    sv_bytes_free_all(out, nout);
}

int main(void) {
    /* --- hashes & encodings via VM --- */
    expect_hex("md5 via const", ".const M str:abc\npush_const M\nmd5\noutput\n",
               NULL, 0, "900150983cd24fb0d6963f7d28e17f72");
    expect_hex("sha512(abc)", "push_imm str:abc\nsha512\noutput\n", NULL, 0,
               "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
               "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    expect_hex("hmac_md5", "push_imm str:The quick brown fox jumps over the lazy dog\n"
               "push_imm str:key\nhmac_md5\noutput\n", NULL, 0,
               "80070713463e7749b90c2dc24911e275");

    /* --- a realistic signing flow with host inputs --- */
    sv_bytes flow_in[3] = { B("GET"), B("/api/v1/users"), B("secret") };
    expect_str("hmac signing flow",
        "push_input 0\n"
        "push_imm str:\\n\n"
        "concat\n"
        "push_input 1\n"
        "concat\n"
        "push_input 2\n"
        "hmac_sha256\n"
        "base64url\n"
        "output\n",
        flow_in, 3, "I054XFSGqz6vVzm-CtACAB5tPtZHMD-Y-0TfSWGxrIA");

    /* --- ed25519 --- */
    expect_hex("ed25519_pub",
        "push_imm hex:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n"
        "ed25519_pub\noutput\n", NULL, 0,
        "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
    expect_hex("ed25519_sign(sha256(hello))",
        "push_imm str:hello\nsha256\n"
        "push_imm hex:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n"
        "ed25519_sign\noutput\n", NULL, 0,
        "826c8607f6ae250b7642363eb7c7158473f47762781eaaa2b21fcc4e8b180c06"
        "6fc8192324fe3f0b63c60e1b1a5ee51af44e64f1b05bc438395141499ce34f0c");

    /* --- stack ops --- */
    expect_str("dup",   "push_imm str:AB\ndup\nconcat\noutput\n", NULL, 0, "ABAB");
    expect_str("swap",  "push_imm str:A\npush_imm str:B\nswap\nconcat\noutput\n", NULL, 0, "BA");
    expect_str("drop",  "push_imm str:KEEP\npush_imm str:GONE\ndrop\noutput\n", NULL, 0, "KEEP");
    expect_str("substr","push_imm str:hello world\nsubstr 6 5\noutput\n", NULL, 0, "world");
    expect_str("len",   "push_imm str:hello\nlen\noutput\n", NULL, 0, "5");

    /* --- codecs --- */
    expect_str("base64dec", "push_imm str:aGVsbG8=\nbase64dec\noutput\n", NULL, 0, "hello");
    expect_str("hexdec",    "push_imm str:6869\nhexdec\noutput\n", NULL, 0, "hi");
    expect_str("urlenc",    "push_imm str:a b/c\nurlenc\noutput\n", NULL, 0, "a%20b%2Fc");
    expect_str("urldec",    "push_imm str:a%20b\nurldec\noutput\n", NULL, 0, "a b");

    /* --- new algorithms --- */
    expect_hex("sha1(abc)", "push_imm str:abc\nsha1\noutput\n", NULL, 0,
               "a9993e364706816aba3e25717850c26c9cd0d89d");
    expect_hex("hmac_sha1", "push_imm str:The quick brown fox jumps over the lazy dog\n"
               "push_imm str:key\nhmac_sha1\noutput\n", NULL, 0,
               "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9");
    expect_hex("crc32", "push_imm str:123456789\ncrc32\noutput\n", NULL, 0, "cbf43926");
    expect_hex("aes128_cbc",
               "push_imm str:Hello, SignVM!!\n"
               "push_imm hex:000102030405060708090a0b0c0d0e0f\n"
               "push_imm hex:101112131415161718191a1b1c1d1e1f\n"
               "aes_cbc_enc\noutput\n", NULL, 0, "cee7157dd785d872218a16b940911e82");
    expect_str("aes round-trip",
               "push_imm str:secret-payload\n"
               "push_imm hex:000102030405060708090a0b0c0d0e0f\n"
               "push_imm hex:101112131415161718191a1b1c1d1e1f\n"
               "aes_cbc_enc\n"
               "push_imm hex:000102030405060708090a0b0c0d0e0f\n"
               "push_imm hex:101112131415161718191a1b1c1d1e1f\n"
               "aes_cbc_dec\noutput\n", NULL, 0, "secret-payload");

    /* --- virtualized SHA-256: same primitive expressed in the register ISA --- */
    {
        uint8_t code[1 << 17];
        size_t n = emit_sha256(code);
        uint8_t *bc; size_t bclen;
        if (wrap_container(code, n, &bc, &bclen) != 0) { printf("FAIL vsha256: oom\n"); fails++; }
        else {
            /* known-answer over inputs that exercise the MD-padding edge cases:
             * empty, short, exactly one block boundary (55/56/64), and multi-block */
            char big[200]; for (size_t i = 0; i < sizeof big; i++) big[i] = (char)('a' + i % 26);
            vsha256_kat("vsha256(\"\")",     bc, bclen, (const uint8_t *)"", 0);
            vsha256_kat("vsha256(abc)",      bc, bclen, (const uint8_t *)"abc", 3);
            vsha256_kat("vsha256(55 bytes)", bc, bclen, (const uint8_t *)big, 55);
            vsha256_kat("vsha256(56 bytes)", bc, bclen, (const uint8_t *)big, 56);
            vsha256_kat("vsha256(64 bytes)", bc, bclen, (const uint8_t *)big, 64);
            vsha256_kat("vsha256(200 bytes)",bc, bclen, (const uint8_t *)big, 200);

            /* disassemble -> reassemble must reproduce the exact same bytecode,
             * proving asm + disasm agree over the whole register ISA */
            char *txt; size_t tlen;
            int rc = signvm_disasm_text(bc, bclen, &txt, &tlen, g_err, sizeof g_err);
            if (rc != 0) { printf("FAIL vsha256 disasm: %s\n", g_err); fails++; }
            else {
                uint8_t *bc2; size_t bclen2;
                int ra = signvm_assemble(txt, tlen, &bc2, &bclen2, g_err, sizeof g_err);
                int ok = (ra == 0 && bclen2 == bclen && memcmp(bc, bc2, bclen) == 0);
                printf("%s   vsha256 asm<->disasm round-trip\n", ok ? "ok  " : "FAIL");
                if (!ok) { fails++; if (ra != 0) printf("     assemble error: %s\n", g_err); }
                if (ra == 0) free(bc2);
                free(txt);
            }
            free(bc);
        }
    }

    /* --- virtualized SHA-512: same primitive in the 64-bit register family --- */
    {
        uint8_t code[1 << 17];
        size_t n = emit_sha512(code);
        uint8_t *bc; size_t bclen;
        if (wrap_container(code, n, &bc, &bclen) != 0) { printf("FAIL vsha512: oom\n"); fails++; }
        else {
            /* padding edge cases around the 112/128 boundary, plus multi-block */
            char big[300]; for (size_t i = 0; i < sizeof big; i++) big[i] = (char)('a' + i % 26);
            vsha512_kat("vsha512(\"\")",      bc, bclen, (const uint8_t *)"", 0);
            vsha512_kat("vsha512(abc)",       bc, bclen, (const uint8_t *)"abc", 3);
            vsha512_kat("vsha512(111 bytes)", bc, bclen, (const uint8_t *)big, 111);
            vsha512_kat("vsha512(112 bytes)", bc, bclen, (const uint8_t *)big, 112);
            vsha512_kat("vsha512(128 bytes)", bc, bclen, (const uint8_t *)big, 128);
            vsha512_kat("vsha512(300 bytes)", bc, bclen, (const uint8_t *)big, 300);

            char *txt; size_t tlen;
            int rc = signvm_disasm_text(bc, bclen, &txt, &tlen, g_err, sizeof g_err);
            if (rc != 0) { printf("FAIL vsha512 disasm: %s\n", g_err); fails++; }
            else {
                uint8_t *bc2; size_t bclen2;
                int ra = signvm_assemble(txt, tlen, &bc2, &bclen2, g_err, sizeof g_err);
                int ok = (ra == 0 && bclen2 == bclen && memcmp(bc, bc2, bclen) == 0);
                printf("%s   vsha512 asm<->disasm round-trip\n", ok ? "ok  " : "FAIL");
                if (!ok) { fails++; if (ra != 0) printf("     assemble error: %s\n", g_err); }
                if (ra == 0) free(bc2);
                free(txt);
            }
            free(bc);
        }
    }

    /* --- virtualized SHA-1 (32-bit ISA, rotl via rrotr) and MD5 (little-endian
     *     ISA: mldle/mstle/pad64le). 64-byte block -> padding boundary at 56. --- */
    virtual_hash_suite("vsha1", emit_sha1, sha1, 20);
    virtual_hash_suite("vmd5",  emit_md5,  md5,  16);

    /* --- virtualized HMAC-SHA256: composes the inlined SHA-256 twice (no native
     *     hmac/sha256 op). Covers short key, key==block, key>block, empty, long msg. --- */
    {
        static uint8_t code[1 << 17];
        size_t cn = emit_hmac_sha256(code);
        uint8_t *bc; size_t bclen;
        if (wrap_container(code, cn, &bc, &bclen) != 0) { printf("FAIL vhmac: oom\n"); fails++; }
        else {
            char big[200]; for (size_t i = 0; i < sizeof big; i++) big[i] = (char)('A' + i % 26);
            vhmac_kat("vhmac(key, fox)", bc, bclen, (const uint8_t *)"key", 3,
                      (const uint8_t *)"The quick brown fox jumps over the lazy dog", 43);
            vhmac_kat("vhmac(empty key+msg)", bc, bclen, (const uint8_t *)"", 0, (const uint8_t *)"", 0);
            vhmac_kat("vhmac(short key)",     bc, bclen, (const uint8_t *)"abc", 3, (const uint8_t *)"hello", 5);
            vhmac_kat("vhmac(key==block 64)", bc, bclen, (const uint8_t *)big, 64, (const uint8_t *)"msg", 3);
            vhmac_kat("vhmac(key>block 100)", bc, bclen, (const uint8_t *)big, 100, (const uint8_t *)"data", 4);
            vhmac_kat("vhmac(long msg 200)",  bc, bclen, (const uint8_t *)"k", 1, (const uint8_t *)big, 200);
            char *txt; size_t tl;
            if (signvm_disasm_text(bc, bclen, &txt, &tl, g_err, sizeof g_err) == 0) {
                uint8_t *bc2; size_t bl2;
                int ra = signvm_assemble(txt, tl, &bc2, &bl2, g_err, sizeof g_err);
                int ok = (ra == 0 && bl2 == bclen && memcmp(bc, bc2, bclen) == 0);
                printf("%s   vhmac asm<->disasm round-trip\n", ok ? "ok  " : "FAIL");
                if (!ok) { fails++; if (ra != 0) printf("     assemble error: %s\n", g_err); }
                if (ra == 0) free(bc2);
                free(txt);
            } else { printf("FAIL vhmac disasm: %s\n", g_err); fails++; }
            free(bc);
        }
    }

    /* --- tooling contract: disasm<->asm round-trips, incl. long operands that
     *     a fixed-size formatter would silently truncate (>160 chars/line) --- */
    {
        char hexpayload[241];
        for (int i = 0; i < 240; i++) hexpayload[i] = "0123456789abcdef"[i % 16];
        hexpayload[240] = '\0';                 /* 120-byte literal -> 240 hex chars */
        char src[400];
        snprintf(src, sizeof src, "push_imm hex:%s\noutput\n", hexpayload);
        roundtrip("round-trip: long push_imm (120B)", src);
        snprintf(src, sizeof src, ".const BIG hex:%s\npush_const BIG\noutput\n", hexpayload);
        roundtrip("round-trip: long .const (120B)", src);
    }
    roundtrip("round-trip: jump labels",
        "push_imm str:A\njmp skip\npush_imm str:B\nconcat\nskip:\noutput\n");
    roundtrip("round-trip: register ISA",
        "push_input 0\nmload r31\nrset r1 0\nmldbe r2 r1\nraddi r2 r2 1\n"
        "mstbe r1 r2\nrset r5 4\nmpush r1 r5\noutput\n");

    /* parser strictness: malformed register/immediate operands are rejected */
    expect_asm_fail("reject rset r ,",      "rset r ,\n");
    expect_asm_fail("reject rset r1 ,",     "rset r1 ,\n");
    expect_asm_fail("reject rset rfoo 1",   "rset rfoo 1\n");
    expect_asm_fail("reject rset r1 -1",    "rset r1 -1\n");
    expect_asm_fail("reject rrotr r1 r2 ,", "rrotr r1 r2 ,\n");
    expect_asm_fail("reject rset64 >2^64 hex", "rset64 r1 0x10000000000000000\n");
    expect_asm_fail("reject rset64 >2^64 dec", "rset64 r1 18446744073709551616\n");

    /* 64-bit register ISA: store/load round-trip + rotate/shift edges. Each
     * loads an 8-byte MEM scratch, then stores a register big-endian and pushes
     * it back, so the output hex is the register value. */
    expect_hex("r64 store/push",
        "push_imm hex:0000000000000000\nmload r9\nrset r2 0\n"
        "rset64 r1 0x0102030405060708\nmstbe64 r2 r1\nrset r4 8\nmpush r2 r4\noutput\n",
        NULL, 0, "0102030405060708");
    expect_hex("rset64 full-width imm",
        "push_imm hex:0000000000000000\nmload r9\nrset r2 0\n"
        "rset64 r1 0xffffffffffffffff\nmstbe64 r2 r1\nrset r4 8\nmpush r2 r4\noutput\n",
        NULL, 0, "ffffffffffffffff");
    {
        sv_bytes in8 = B("\x01\x02\x03\x04\x05\x06\x07\x08");   /* no NULs in 01..08 */
        expect_hex("mldbe64 load + rrotr64 8",
            "push_input 0\nmload r9\nrset r2 0\nmldbe64 r1 r2\n"
            "rrotr64 r3 r1 8\nmstbe64 r2 r3\nrset r4 8\nmpush r2 r4\noutput\n",
            &in8, 1, "0801020304050607");
    }
    expect_hex("rrotr64 64 masks to identity",
        "push_imm hex:0000000000000000\nmload r9\nrset r2 0\nrset64 r1 0x0102030405060708\n"
        "rrotr64 r3 r1 64\nmstbe64 r2 r3\nrset r4 8\nmpush r2 r4\noutput\n",
        NULL, 0, "0102030405060708");
    expect_hex("rshr64 64 -> zero",
        "push_imm hex:0000000000000000\nmload r9\nrset r2 0\nrset64 r1 0xffffffffffffffff\n"
        "rshr64 r3 r1 64\nmstbe64 r2 r3\nrset r4 8\nmpush r2 r4\noutput\n",
        NULL, 0, "0000000000000000");

    /* little-endian memory ops (mldle/mstle/pad64le): MEM bytes 01 02 03 04 read
     * little-endian = 0x04030201; storing big-endian then shows that value. */
    expect_hex("mldle reads little-endian",
        "push_imm hex:01020304\nmload r9\nrset r2 0\nmldle r1 r2\n"
        "rset r3 0\nmstbe r3 r1\nrset r4 4\nmpush r3 r4\noutput\n",
        NULL, 0, "04030201");
    expect_hex("mstle writes little-endian",
        "push_imm hex:00000000\nmload r9\nrset r1 0x01020304\nrset r2 0\nmstle r2 r1\n"
        "rset r4 4\nmpush r2 r4\noutput\n",
        NULL, 0, "04030201");
    {
        sv_bytes abc = B("abc");   /* 3 bytes -> 24 bits; pad64le writes length LE at offset 56 */
        expect_hex("pad64le little-endian length",
            "push_input 0\nmload r1\npad64le r1\nrset r2 56\nrset r3 8\nmpush r2 r3\noutput\n",
            &abc, 1, "1800000000000000");
    }

    /* --- compare + branches --- */
    expect_hex("eq true",  "push_imm str:x\npush_imm str:x\neq\noutput\n", NULL, 0, "01");
    expect_hex("eq false", "push_imm str:x\npush_imm str:y\neq\noutput\n", NULL, 0, "00");
    expect_str("jmp skips",
        "push_imm str:A\njmp end\npush_imm str:B\nconcat\nend:\noutput\n", NULL, 0, "A");
    expect_str("jz taken on empty",
        "push_imm str:\njz taken\npush_imm str:NO\noutput\nhalt\ntaken:\npush_imm str:YES\noutput\n",
        NULL, 0, "YES");

    /* --- multiple outputs --- */
    {
        sv_bytes out[8]; size_t nout = 0;
        int rc = run_src("push_imm str:one\noutput\npush_imm str:two\noutput\n", NULL, 0, out, 8, &nout);
        int ok = (rc == SV_OK && nout == 2 &&
                  out[0].len==3 && !memcmp(out[0].data,"one",3) &&
                  out[1].len==3 && !memcmp(out[1].data,"two",3));
        printf("%s   two outputs\n", ok ? "ok  " : "FAIL");
        if (!ok) fails++;
        sv_bytes_free_all(out, nout);
    }

    /* --- error paths --- */
    expect_err("stack underflow", "md5\noutput\n", SV_ERR_STACK);
    expect_err("ed25519 bad seed len", "push_imm str:msg\npush_imm str:shortseed\ned25519_sign\noutput\n", SV_ERR_BOUNDS);
    expect_err("substr out of range", "push_imm str:hi\nsubstr 0 99\noutput\n", SV_ERR_BOUNDS);
    expect_err("bad base64 decode", "push_imm str:!!!!\nbase64dec\noutput\n", SV_ERR_DECODE);

    /* --- hardening: protect / load_keyed round trip --- */
    {
        const char *src =
            "push_input 0\npush_imm str:\\n\nconcat\npush_input 1\nconcat\n"
            "push_input 2\nhmac_sha256\nbase64url\noutput\n";
        const uint8_t key[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        const uint8_t badkey[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,17};
        uint8_t *plain = NULL, *prot = NULL; size_t plainlen = 0, protlen = 0;
        int ok = 1;

        if (signvm_assemble(src, strlen(src), &plain, &plainlen, g_err, sizeof g_err) != 0) ok = 0;
        if (ok && signvm_protect(plain, plainlen, key, 16, &prot, &protlen, g_err, sizeof g_err) != 0) ok = 0;

        /* hardened bytes must differ from plain (excluding the appended tag) */
        if (ok && (protlen != plainlen + 32 || memcmp(plain, prot, plainlen) == 0)) ok = 0;
        printf("%s   protect changes bytes + adds tag\n", ok ? "ok  " : "FAIL"); if (!ok) fails++;

        /* run hardened with the right key -> same result as plain flow */
        sv_bytes flow[3] = { B("GET"), B("/api/v1/users"), B("secret") };
        sv_bytes out[4]; size_t nout = 0;
        signvm_program *p = signvm_load_keyed(prot, protlen, key, 16, g_err, sizeof g_err);
        int r1 = p && signvm_run(p, flow, 3, NULL, out, 4, &nout, g_err, sizeof g_err) == SV_OK
                   && nout == 1 && out[0].len == strlen("I054XFSGqz6vVzm-CtACAB5tPtZHMD-Y-0TfSWGxrIA")
                   && memcmp(out[0].data, "I054XFSGqz6vVzm-CtACAB5tPtZHMD-Y-0TfSWGxrIA", out[0].len) == 0;
        printf("%s   hardened run with correct key\n", r1 ? "ok  " : "FAIL"); if (!r1) fails++;
        if (p) signvm_free(p);
        sv_bytes_free_all(out, nout);

        /* wrong key must be rejected by the integrity tag */
        signvm_program *p2 = signvm_load_keyed(prot, protlen, badkey, 16, g_err, sizeof g_err);
        printf("%s   wrong key rejected\n", p2 ? "FAIL" : "ok  "); if (p2) { fails++; signvm_free(p2); }

        /* tampering a code byte must be rejected */
        if (ok) {
            uint8_t save = prot[protlen - 33]; prot[protlen - 33] ^= 0xff;
            signvm_program *p3 = signvm_load_keyed(prot, protlen, key, 16, g_err, sizeof g_err);
            printf("%s   tampered byte rejected\n", p3 ? "FAIL" : "ok  "); if (p3) { fails++; signvm_free(p3); }
            prot[protlen - 33] = save;
        }

        /* loading hardened bytes without a key must fail cleanly */
        signvm_program *p4 = signvm_load(prot, protlen, g_err, sizeof g_err);
        printf("%s   hardened needs key (plain load fails)\n", p4 ? "FAIL" : "ok  "); if (p4) { fails++; signvm_free(p4); }

        free(plain); free(prot);
    }

    /* load rejects garbage */
    {
        uint8_t junk[8] = { 'X','X','X','X', 1, 0, 0, 0 };
        signvm_program *p = signvm_load(junk, sizeof junk, g_err, sizeof g_err);
        printf("%s   load rejects bad magic\n", p ? "FAIL" : "ok  ");
        if (p) { fails++; signvm_free(p); }
    }

    printf("\n%s (%d failure%s)\n", fails ? "FAILED" : "ALL PASS", fails, fails==1?"":"s");
    return fails ? 1 : 0;
}
