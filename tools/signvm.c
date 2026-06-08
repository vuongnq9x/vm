/* signvm.c - command-line driver: assemble, run, and disassemble bytecode. */
#include "signvm.h"
#include "signvm_asm.h"
#include "crypto/crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INPUTS 64

static int read_file(const char *path, uint8_t **buf, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return -1; }
    rewind(f);
    uint8_t *b = (uint8_t *)malloc((size_t)sz + 1);
    if (!b) { fclose(f); return -1; }
    size_t rd = fread(b, 1, (size_t)sz, f);
    fclose(f);
    b[rd] = 0;
    *buf = b; *len = rd;
    return 0;
}

static int write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t wr = fwrite(buf, 1, len, f);
    fclose(f);
    return wr == len ? 0 : -1;
}

static int usage(void) {
    fprintf(stderr,
        "SignVM - bytecode VM for request-signing primitives\n\n"
        "usage:\n"
        "  signvm asm <in.svm> [-o <out.svmb>] [--key HEX]   assemble (+harden)\n"
        "  signvm run <prog.svmb> [inputs] [--key HEX] [--out E]\n"
        "  signvm runasm <in.svm> [inputs] [--key HEX] [--out E]\n"
        "  signvm disasm <prog.svmb> [--key HEX]             dump bytecode\n"
        "  signvm help\n\n"
        "inputs (consumed in order as input[0], input[1], ...):\n"
        "  --str <text>     literal bytes (no escape processing)\n"
        "  --hex <hex>      hex-decoded bytes\n"
        "  --b64 <base64>   base64-decoded bytes\n"
        "  --infile <path>  file contents\n\n"
        "  --out E   output encoding: hex (default) | b64 | b64url | raw\n"
        "  --key HEX hardening key: opcode permutation + constant obfuscation +\n"
        "            integrity tag. The same key is required to run/disasm.\n");
    return 2;
}

enum out_enc { OUT_HEX, OUT_B64, OUT_B64URL, OUT_RAW };

static void print_output(const sv_bytes *v, enum out_enc e) {
    if (e == OUT_RAW) {
        fwrite(v->data, 1, v->len, stdout);
        fputc('\n', stdout);
        return;
    }
    char *s = NULL; size_t ol;
    if (e == OUT_HEX)        s = hex_encode(v->data, v->len, &ol);
    else if (e == OUT_B64)   s = base64_encode(v->data, v->len, &ol, 0);
    else /* B64URL */        s = base64_encode(v->data, v->len, &ol, 1);
    if (s) { fputs(s, stdout); fputc('\n', stdout); free(s); }
}

/* decode a hex key string into a malloc'd buffer */
static int hexkey(const char *s, uint8_t **k, size_t *n) {
    *k = hex_decode(s, strlen(s), n);
    return *k ? 0 : -1;
}

/* parse input flags + --out + --key into the inputs array; returns 0 or -1 */
static int parse_run_args(int argc, char **argv, int start,
                          sv_bytes *inputs, size_t *ninputs, enum out_enc *enc,
                          uint8_t **key, size_t *keylen) {
    for (int i = start; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--key") == 0 && i + 1 < argc) {
            if (hexkey(argv[++i], key, keylen) != 0) { fprintf(stderr, "bad --key hex\n"); return -1; }
            continue;
        }
        if (strcmp(a, "--out") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (!strcmp(m,"hex")) *enc = OUT_HEX;
            else if (!strcmp(m,"b64")) *enc = OUT_B64;
            else if (!strcmp(m,"b64url")) *enc = OUT_B64URL;
            else if (!strcmp(m,"raw")) *enc = OUT_RAW;
            else { fprintf(stderr, "bad --out encoding '%s'\n", m); return -1; }
            continue;
        }
        if (*ninputs >= MAX_INPUTS) { fprintf(stderr, "too many inputs\n"); return -1; }
        sv_bytes *in = &inputs[*ninputs];
        if (strcmp(a, "--str") == 0 && i + 1 < argc) {
            const char *s = argv[++i];
            size_t n = strlen(s);
            in->data = (uint8_t *)malloc(n ? n : 1); if (!in->data) return -1;
            memcpy(in->data, s, n); in->len = n;
        } else if (strcmp(a, "--hex") == 0 && i + 1 < argc) {
            const char *s = argv[++i];
            in->data = hex_decode(s, strlen(s), &in->len);
            if (!in->data) { fprintf(stderr, "bad hex input '%s'\n", s); return -1; }
        } else if (strcmp(a, "--b64") == 0 && i + 1 < argc) {
            const char *s = argv[++i];
            in->data = base64_decode(s, strlen(s), &in->len);
            if (!in->data) { fprintf(stderr, "bad base64 input '%s'\n", s); return -1; }
        } else if (strcmp(a, "--infile") == 0 && i + 1 < argc) {
            if (read_file(argv[++i], &in->data, &in->len) != 0) {
                fprintf(stderr, "cannot read '%s'\n", argv[i]); return -1;
            }
        } else {
            fprintf(stderr, "unexpected argument '%s'\n", a);
            return -1;
        }
        (*ninputs)++;
    }
    return 0;
}

static int run_bytecode(const uint8_t *bc, size_t bclen,
                        sv_bytes *inputs, size_t ninputs, enum out_enc enc,
                        const uint8_t *key, size_t keylen) {
    char err[256] = {0};
    signvm_program *p = signvm_load_keyed(bc, bclen, key, keylen, err, sizeof err);
    if (!p) { fprintf(stderr, "load error: %s\n", err); return 1; }

    sv_bytes out[16];
    size_t nout = 0;
    int rc = signvm_run(p, inputs, ninputs, NULL, out, 16, &nout, err, sizeof err);
    signvm_free(p);
    if (rc != SV_OK) {
        fprintf(stderr, "runtime error: %s\n", err[0] ? err : signvm_strerror(rc));
        return 1;
    }
    for (size_t i = 0; i < nout; i++) print_output(&out[i], enc);
    sv_bytes_free_all(out, nout);
    return 0;
}

/* ---- disassembler (re-parses the documented container format) ---- */

static uint16_t rd16(const uint8_t *p){ return (uint16_t)((p[0]<<8)|p[1]); }
static uint32_t rd32(const uint8_t *p){ return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }

static void hexdump(const uint8_t *d, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", d[i]);
}

static int disasm(const uint8_t *b, size_t len) {
    if (len < 8 || memcmp(b, SIGNVM_MAGIC, 4) != 0) { fprintf(stderr,"not a SignVM file\n"); return 1; }
    printf("magic   SVM%c  version %u  flags 0x%02x\n", b[3], b[4], b[5]);
    size_t pos = 6;
    uint16_t nc = rd16(b + pos); pos += 2;
    printf("consts  %u\n", nc);
    for (uint16_t i = 0; i < nc && pos + 4 <= len; i++) {
        uint32_t cl = rd32(b + pos); pos += 4;
        printf("  [%u] len=%u  ", i, cl);
        if (pos + cl <= len) { hexdump(b + pos, cl > 32 ? 32 : cl); if (cl > 32) printf("..."); }
        printf("\n");
        pos += cl;
    }
    if (pos + 4 > len) { fprintf(stderr,"truncated\n"); return 1; }
    uint32_t code_len = rd32(b + pos); pos += 4;
    const uint8_t *c = b + pos;
    printf("code    %u bytes\n", code_len);

    struct { uint8_t op; const char *n; int operand; } T[] = {
        {OP_HALT,"halt",0},{OP_PUSH_CONST,"push_const",2},{OP_PUSH_INPUT,"push_input",1},
        {OP_PUSH_IMM,"push_imm",-1},{OP_DUP,"dup",0},{OP_SWAP,"swap",0},{OP_DROP,"drop",0},
        {OP_CONCAT,"concat",0},{OP_MD5,"md5",0},{OP_SHA1,"sha1",0},{OP_SHA256,"sha256",0},{OP_SHA512,"sha512",0},
        {OP_HMAC_SHA256,"hmac_sha256",0},{OP_HMAC_MD5,"hmac_md5",0},{OP_HMAC_SHA1,"hmac_sha1",0},
        {OP_ED25519_SIGN,"ed25519_sign",0},{OP_ED25519_PUB,"ed25519_pub",0},
        {OP_BASE64,"base64",0},{OP_BASE64URL,"base64url",0},{OP_BASE64DEC,"base64dec",0},
        {OP_HEX,"hex",0},{OP_HEXDEC,"hexdec",0},{OP_URLENC,"urlenc",0},{OP_URLDEC,"urldec",0},
        {OP_CRC32,"crc32",0},{OP_AES_CBC_ENC,"aes_cbc_enc",0},{OP_AES_CBC_DEC,"aes_cbc_dec",0},
        {OP_SUBSTR,"substr",8},{OP_LEN,"len",0},
        {OP_EQ,"eq",0},{OP_JMP,"jmp",2},{OP_JZ,"jz",2},{OP_OUTPUT,"output",0},
    };
    for (uint32_t i = 0; i < code_len; ) {
        uint8_t op = c[i];
        const char *name = NULL; int operand = 0;
        for (size_t k = 0; k < sizeof T/sizeof T[0]; k++) if (T[k].op == op) { name = T[k].n; operand = T[k].operand; break; }
        printf("  %4u: %-13s", i, name ? name : "???");
        i++;
        if (!name) { printf(" 0x%02x\n", op); continue; }
        if (operand == 1 && i < code_len)      { printf(" %u", c[i]); i += 1; }
        else if (operand == 2 && i+1 < code_len){ printf(" %u", rd16(c+i)); i += 2; }
        else if (operand == 8 && i+7 < code_len){ printf(" off=%u len=%u", rd32(c+i), rd32(c+i+4)); i += 8; }
        else if (operand == -1 && i+1 < code_len){ uint16_t n = rd16(c+i); i += 2; printf(" len=%u ", n);
            if (i + n <= code_len) { hexdump(c+i, n > 24 ? 24 : n); if (n>24) printf("..."); i += n; } }
        printf("\n");
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return usage();
    const char *cmd = argv[1];

    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0)
        return usage();

    if (strcmp(cmd, "asm") == 0) {
        if (argc < 3) return usage();
        const char *in = argv[2], *out = NULL;
        uint8_t *key = NULL; size_t keylen = 0;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out = argv[++i];
            else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
                if (hexkey(argv[++i], &key, &keylen) != 0) { fprintf(stderr, "bad --key hex\n"); return 1; }
            }
        }
        char defout[1024];
        if (!out) {
            size_t n = strlen(in);
            if (n > 4 && strcmp(in + n - 4, ".svm") == 0)
                snprintf(defout, sizeof defout, "%.*s.svmb", (int)(n - 4), in);
            else
                snprintf(defout, sizeof defout, "%s.svmb", in);
            out = defout;
        }

        uint8_t *src; size_t srclen;
        if (read_file(in, &src, &srclen) != 0) { fprintf(stderr, "cannot read '%s'\n", in); return 1; }
        uint8_t *bc; size_t bclen; char err[256] = {0};
        int rc = signvm_assemble((const char *)src, srclen, &bc, &bclen, err, sizeof err);
        free(src);
        if (rc != 0) { fprintf(stderr, "assemble error: %s\n", err); free(key); return 1; }
        if (key) {
            uint8_t *pbc; size_t pblen;
            rc = signvm_protect(bc, bclen, key, keylen, &pbc, &pblen, err, sizeof err);
            free(bc); free(key);
            if (rc != 0) { fprintf(stderr, "protect error: %s\n", err); return 1; }
            bc = pbc; bclen = pblen;
        }
        if (write_file(out, bc, bclen) != 0) { fprintf(stderr, "cannot write '%s'\n", out); free(bc); return 1; }
        free(bc);
        fprintf(stderr, "wrote %s (%zu bytes%s)\n", out, bclen, keylen ? ", protected" : "");
        return 0;
    }

    if (strcmp(cmd, "protect") == 0 || strcmp(cmd, "deprotect") == 0) {
        if (argc < 5) { fprintf(stderr, "usage: signvm %s <in.svmb> <out.svmb> --key HEX\n", cmd); return 2; }
        const char *in = argv[2], *out = argv[3];
        uint8_t *key = NULL; size_t keylen = 0;
        for (int i = 4; i < argc; i++)
            if (strcmp(argv[i], "--key") == 0 && i + 1 < argc)
                if (hexkey(argv[++i], &key, &keylen) != 0) { fprintf(stderr, "bad --key hex\n"); return 1; }
        if (!key) { fprintf(stderr, "--key required\n"); return 1; }
        uint8_t *bc; size_t bclen;
        if (read_file(in, &bc, &bclen) != 0) { fprintf(stderr, "cannot read '%s'\n", in); free(key); return 1; }
        uint8_t *o; size_t ol; char err[256] = {0};
        int rc = (strcmp(cmd, "protect") == 0)
            ? signvm_protect(bc, bclen, key, keylen, &o, &ol, err, sizeof err)
            : signvm_deprotect(bc, bclen, key, keylen, &o, &ol, err, sizeof err);
        free(bc); free(key);
        if (rc != 0) { fprintf(stderr, "%s error: %s\n", cmd, err); return 1; }
        if (write_file(out, o, ol) != 0) { fprintf(stderr, "cannot write '%s'\n", out); free(o); return 1; }
        free(o);
        fprintf(stderr, "wrote %s (%zu bytes)\n", out, ol);
        return 0;
    }

    if (strcmp(cmd, "disasm") == 0) {
        if (argc < 3) return usage();
        uint8_t *key = NULL; size_t keylen = 0;
        for (int i = 3; i < argc; i++)
            if (strcmp(argv[i], "--key") == 0 && i + 1 < argc)
                if (hexkey(argv[++i], &key, &keylen) != 0) { fprintf(stderr, "bad --key hex\n"); return 1; }
        uint8_t *bc; size_t bclen;
        if (read_file(argv[2], &bc, &bclen) != 0) { fprintf(stderr, "cannot read '%s'\n", argv[2]); free(key); return 1; }
        if (key && bclen >= 6 && bc[5] != 0) {
            uint8_t *plain; size_t plen; char err[256] = {0};
            if (signvm_deprotect(bc, bclen, key, keylen, &plain, &plen, err, sizeof err) != 0) {
                fprintf(stderr, "deprotect error: %s\n", err); free(bc); free(key); return 1;
            }
            free(bc); bc = plain; bclen = plen;
        }
        free(key);
        int rc = disasm(bc, bclen);
        free(bc);
        return rc;
    }

    if (strcmp(cmd, "run") == 0 || strcmp(cmd, "runasm") == 0) {
        if (argc < 3) return usage();
        sv_bytes inputs[MAX_INPUTS]; size_t ninputs = 0;
        enum out_enc enc = OUT_HEX;
        uint8_t *key = NULL; size_t keylen = 0;
        if (parse_run_args(argc, argv, 3, inputs, &ninputs, &enc, &key, &keylen) != 0) {
            sv_bytes_free_all(inputs, ninputs); free(key);
            return 1;
        }
        uint8_t *bc; size_t bclen; int rc;
        if (strcmp(cmd, "run") == 0) {
            if (read_file(argv[2], &bc, &bclen) != 0) {
                fprintf(stderr, "cannot read '%s'\n", argv[2]);
                sv_bytes_free_all(inputs, ninputs); free(key); return 1;
            }
        } else {
            uint8_t *src; size_t srclen; char err[256] = {0};
            if (read_file(argv[2], &src, &srclen) != 0) {
                fprintf(stderr, "cannot read '%s'\n", argv[2]);
                sv_bytes_free_all(inputs, ninputs); free(key); return 1;
            }
            rc = signvm_assemble((const char *)src, srclen, &bc, &bclen, err, sizeof err);
            free(src);
            if (rc != 0) { fprintf(stderr, "assemble error: %s\n", err);
                sv_bytes_free_all(inputs, ninputs); free(key); return 1; }
            /* runasm + --key exercises the real hardened path end to end */
            if (key) {
                uint8_t *pbc; size_t pblen;
                rc = signvm_protect(bc, bclen, key, keylen, &pbc, &pblen, err, sizeof err);
                free(bc);
                if (rc != 0) { fprintf(stderr, "protect error: %s\n", err);
                    sv_bytes_free_all(inputs, ninputs); free(key); return 1; }
                bc = pbc; bclen = pblen;
            }
        }
        rc = run_bytecode(bc, bclen, inputs, ninputs, enc, key, keylen);
        free(bc);
        sv_bytes_free_all(inputs, ninputs);
        free(key);
        return rc;
    }

    return usage();
}
