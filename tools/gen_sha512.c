/* gen_sha512.c - write a SignVM bytecode container that computes SHA-512 of
 * input[0] using only the 64-bit register family (no native sha512 opcode).
 *
 *   usage:  gen_sha512 out.svmb
 *
 * The emitter lives in vsha512_emit.h (shared with the test suite). Disassemble
 * with `signvm disasm` to read it as register-ISA assembly, or harden it with
 * `signvm protect`.
 */
#include "vsha512_emit.h"
#include "signvm.h"
#include <stdio.h>
#include <string.h>

static uint8_t code[1 << 17];

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s out.svmb\n", argv[0]); return 2; }

    size_t n = emit_sha512(code);

    uint8_t hdr[12];
    memcpy(hdr, SIGNVM_MAGIC, 4);
    hdr[4] = SIGNVM_VERSION; hdr[5] = 0; hdr[6] = 0; hdr[7] = 0;          /* 0 consts */
    hdr[8] = (uint8_t)(n>>24); hdr[9]=(uint8_t)(n>>16); hdr[10]=(uint8_t)(n>>8); hdr[11]=(uint8_t)n;

    FILE *f = fopen(argv[1], "wb");
    if (!f) { perror("open"); return 1; }
    fwrite(hdr, 1, 12, f);
    fwrite(code, 1, n, f);
    fclose(f);
    fprintf(stderr, "wrote %s (%zu code bytes)\n", argv[1], n);
    return 0;
}
