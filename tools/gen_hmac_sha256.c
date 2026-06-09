/* gen_hmac_sha256.c - write a SignVM bytecode container that computes
 * HMAC-SHA256 of message=input[0] with key=input[1], with no native hmac or
 * sha256 opcode (it inlines the virtualized SHA-256 twice).
 *
 *   usage:  gen_hmac_sha256 out.svmb
 *
 * The emitter lives in vhmac_emit.h (shared with the test suite).
 */
#include "vhmac_emit.h"
#include "signvm.h"
#include <stdio.h>
#include <string.h>

static uint8_t code[1 << 17];

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s out.svmb\n", argv[0]); return 2; }
    size_t n = emit_hmac_sha256(code);
    uint8_t hdr[12];
    memcpy(hdr, SIGNVM_MAGIC, 4);
    hdr[4] = SIGNVM_VERSION; hdr[5] = 0; hdr[6] = 0; hdr[7] = 0;
    hdr[8] = (uint8_t)(n>>24); hdr[9]=(uint8_t)(n>>16); hdr[10]=(uint8_t)(n>>8); hdr[11]=(uint8_t)n;
    FILE *f = fopen(argv[1], "wb");
    if (!f) { perror("open"); return 1; }
    fwrite(hdr, 1, 12, f);
    fwrite(code, 1, n, f);
    fclose(f);
    fprintf(stderr, "wrote %s (%zu code bytes)\n", argv[1], n);
    return 0;
}
