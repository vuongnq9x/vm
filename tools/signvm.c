/* signvm.c - command-line driver: assemble, run, and disassemble bytecode. */
#include "signvm.h"
#include "signvm_asm.h"
#include "signvm_internal.h"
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

/* ---- disassembler ----
 * Decoding is delegated to the shared library dumper (src/disasm.c), which is
 * table-driven and emits re-assemblable assembly (including the word/register
 * sub-layer). The input must already be a plain container; the caller
 * deprotects a hardened file with its key first. */
static int disasm(const uint8_t *b, size_t len) {
    if (len < 8 || memcmp(b, SIGNVM_MAGIC, 4) != 0) { fprintf(stderr, "not a SignVM file\n"); return 1; }
    /* metadata goes to stderr so stdout is pure, re-assemblable assembly:
     *   signvm disasm prog.svmb > out.svm && signvm asm out.svm -o round.svmb */
    fprintf(stderr, "magic   SVM%c  version %u  flags 0x%02x\n", b[3], b[4], b[5]);
    char *txt; size_t tlen; char err[256] = {0};
    if (signvm_disasm_text(b, len, &txt, &tlen, err, sizeof err) != 0) {
        fprintf(stderr, "disasm error: %s\n", err);
        return 1;
    }
    fputs(txt, stdout);
    free(txt);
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
