/* signvm.h - public API for SignVM: a tiny stack-based bytecode VM whose
 * opcodes are cryptographic request-signing primitives.
 *
 * A program is a sequence of opcodes operating on a stack of byte buffers.
 * The host supplies an ordered list of input buffers (e.g. method, path,
 * body, timestamp, key); the program leaves one or more results which the
 * host reads back via OP_OUTPUT.
 *
 * Bytecode container format (all integers big-endian):
 *
 *   offset  size            field
 *   0       4               magic = "SVM1"
 *   4       1               version (=1)
 *   5       1               flags   (=0)
 *   6       2               const_count
 *   8       ...             const_count entries, each: u32 len, len bytes
 *   ...     4               code_len
 *   ...     code_len        code bytes
 */
#ifndef SIGNVM_H
#define SIGNVM_H

#include <stddef.h>
#include <stdint.h>

#define SIGNVM_MAGIC   "SVM1"
#define SIGNVM_VERSION 1

/* Container flag bits (byte at offset 5). A plain container has flags == 0.
 * Hardening (see signvm_protect) is keyed and reversible:
 *   SVF_OPCODE_PERM  opcode bytes are permuted by a key-derived permutation
 *   SVF_CONST_OBF    constant-pool data is XORed with a key-derived keystream
 *   SVF_INTEGRITY    a trailing 32-byte HMAC-SHA256 tag authenticates the file */
#define SVF_OPCODE_PERM 0x01
#define SVF_CONST_OBF   0x02
#define SVF_INTEGRITY   0x04
#define SVF_CODE_WHITEN 0x08  /* whole code section XORed with a key-derived keystream */

/* A length-delimited byte buffer. */
typedef struct {
    uint8_t *data;
    size_t   len;
} sv_bytes;

/* Opcodes. Operand widths are noted; operands are inline, big-endian.
 * Binary opcodes pop the right-hand operand first (it is on top of stack):
 *   "push A; push B; OP" computes OP(A, B). */
typedef enum {
    OP_HALT         = 0x00, /*           stop execution                       */
    OP_PUSH_CONST   = 0x01, /* u16 idx   push const pool[idx]                 */
    OP_PUSH_INPUT   = 0x02, /* u8  idx   push input[idx]                      */
    OP_PUSH_IMM     = 0x03, /* u16 n,..  push n inline bytes                  */
    OP_DUP          = 0x04, /*           push copy of top                     */
    OP_SWAP         = 0x05, /*           swap top two                         */
    OP_DROP         = 0x06, /*           discard top                          */
    OP_CONCAT       = 0x07, /*           [a,b] -> a||b                        */

    OP_MD5          = 0x10, /*           [a] -> md5(a)        (16 bytes)       */
    OP_SHA256       = 0x11, /*           [a] -> sha256(a)     (32 bytes)       */
    OP_SHA512       = 0x12, /*           [a] -> sha512(a)     (64 bytes)       */
    OP_SHA1         = 0x13, /*           [a] -> sha1(a)       (20 bytes)       */

    OP_HMAC_SHA256  = 0x20, /*           [msg,key] -> hmac_sha256(key,msg)    */
    OP_HMAC_MD5     = 0x21, /*           [msg,key] -> hmac_md5(key,msg)       */
    OP_HMAC_SHA1    = 0x22, /*           [msg,key] -> hmac_sha1(key,msg)      */

    OP_ED25519_SIGN = 0x30, /*           [msg,seed] -> sig    (64 bytes)      */
    OP_ED25519_PUB  = 0x31, /*           [seed] -> pubkey     (32 bytes)      */

    OP_BASE64       = 0x40, /*           [a] -> base64(a)     (std, padded)   */
    OP_BASE64URL    = 0x41, /*           [a] -> base64url(a)  (no padding)    */
    OP_BASE64DEC    = 0x42, /*           [a] -> base64_decode(a)              */
    OP_HEX          = 0x43, /*           [a] -> hex(a)        (lowercase)     */
    OP_HEXDEC       = 0x44, /*           [a] -> hex_decode(a)                 */
    OP_URLENC       = 0x45, /*           [a] -> percent-encode(a)             */
    OP_URLDEC       = 0x46, /*           [a] -> percent-decode(a)             */

    OP_SUBSTR       = 0x50, /* u32 o,u32 l  [a] -> a[o:o+l]                   */
    OP_LEN          = 0x51, /*           [a] -> ascii decimal length of a     */
    OP_CRC32        = 0x52, /*           [a] -> crc32(a)      (4 bytes BE)     */

    OP_EQ           = 0x60, /*           [a,b] -> "\x01" if a==b else "\x00"  */
    OP_JMP          = 0x61, /* u16 addr  jump to code offset addr             */
    OP_JZ           = 0x62, /* u16 addr  pop a; if a is zero/empty, jump      */

    OP_OUTPUT       = 0x70, /*           pop a; append to outputs             */

    OP_AES_CBC_ENC  = 0x80, /*           [pt,key,iv]  -> AES-CBC/PKCS7 encrypt */
    OP_AES_CBC_DEC  = 0x81, /*           [ct,key,iv]  -> AES-CBC/PKCS7 decrypt */

    /* ---- word/register sub-layer (0x90+) ----
     * A bank of 256 32-bit registers R[] and a byte memory MEM[] sit alongside
     * the value stack. These let crypto primitives be expressed *in bytecode*
     * (e.g. a virtualized SHA-256) instead of as recognizable native functions.
     * Register operands are u8 indices; immediates are big-endian. Arithmetic
     * is mod 2^32. */
    OP_RSET         = 0x90, /* d:u8, imm32   R[d] = imm32                       */
    OP_RMOV         = 0x91, /* d:u8, s:u8    R[d] = R[s]                        */
    OP_RADD         = 0x92, /* d, a, b       R[d] = R[a] + R[b]                 */
    OP_RXOR         = 0x93, /* d, a, b       R[d] = R[a] ^ R[b]                 */
    OP_RAND         = 0x94, /* d, a, b       R[d] = R[a] & R[b]                 */
    OP_ROR          = 0x95, /* d, a, b       R[d] = R[a] | R[b]                 */
    OP_RNOT         = 0x96, /* d, s          R[d] = ~R[s]                       */
    OP_RROTR        = 0x97, /* d, s, imm8    R[d] = rotr32(R[s], imm)           */
    OP_RSHR         = 0x98, /* d, s, imm8    R[d] = R[s] >> imm                 */
    OP_RADDI        = 0x99, /* d, s, imm32   R[d] = R[s] + imm32                */

    OP_MLOAD        = 0xA0, /* lenReg:u8     pop buffer -> MEM; R[lenReg]=len   */
    OP_MLDBE        = 0xA1, /* d:u8, offReg  R[d] = be32(MEM[R[offReg]])        */
    OP_MSTBE        = 0xA2, /* offReg, s:u8  be32 store R[s] -> MEM[R[offReg]]  */
    OP_MPUSH        = 0xA3, /* offReg,lenReg push MEM[R[off] .. +R[len]]        */
    OP_PAD64BE      = 0xA4, /* lenReg:u8     MD-pad MEM to 64B mult; update len */
    OP_RJLT         = 0xA5, /* a, b, u16     if R[a] < R[b] jump to addr        */

    /* little-endian memory ops (MD5 reads message words + length little-endian) */
    OP_MLDLE        = 0xA6, /* d:u8, offReg  R[d] = le32(MEM[R[offReg]])         */
    OP_MSTLE        = 0xA7, /* offReg, s:u8  le32 store R[s] -> MEM[R[offReg]]   */
    OP_PAD64LE      = 0xA8, /* lenReg:u8     MD-pad MEM to 64B mult, LE length   */

    /* ---- 64-bit register family (0xB0+) ----
     * A second bank of 256 64-bit registers R64[] for primitives on 64-bit
     * words (SHA-512, custom 64-bit schemes). It shares MEM[] with the 32-bit
     * layer; memory offsets and the loop counter stay in the 32-bit R[] (so
     * mldbe64/mstbe64 take a 32-bit offset register). Arithmetic is mod 2^64. */
    OP_RSET64       = 0xB0, /* d:u8, imm64   R64[d] = imm64                     */
    OP_RMOV64       = 0xB1, /* d:u8, s:u8    R64[d] = R64[s]                     */
    OP_RADD64       = 0xB2, /* d, a, b       R64[d] = R64[a] + R64[b]           */
    OP_RXOR64       = 0xB3, /* d, a, b       R64[d] = R64[a] ^ R64[b]           */
    OP_RAND64       = 0xB4, /* d, a, b       R64[d] = R64[a] & R64[b]           */
    OP_ROR64        = 0xB5, /* d, a, b       R64[d] = R64[a] | R64[b]  (bit OR)  */
    OP_RNOT64       = 0xB6, /* d, s          R64[d] = ~R64[s]                    */
    OP_RROTR64      = 0xB7, /* d, s, imm8    R64[d] = rotr64(R64[s], imm&63)     */
    OP_RSHR64       = 0xB8, /* d, s, imm8    R64[d] = R64[s] >> imm              */
    OP_MLDBE64      = 0xB9, /* d:u8, offReg  R64[d] = be64(MEM[R[offReg]])       */
    OP_MSTBE64      = 0xBA, /* offReg, s:u8  be64 store R64[s] -> MEM[R[offReg]] */
    OP_PAD128BE     = 0xBB  /* lenReg:u8     MD-pad MEM to 128B mult (128-bit len) */
} sv_opcode;

/* Error codes (negative). */
typedef enum {
    SV_OK              =  0,
    SV_ERR_FORMAT      = -1,  /* bad container / truncated bytecode      */
    SV_ERR_VERSION     = -2,
    SV_ERR_OPCODE      = -3,  /* unknown opcode                          */
    SV_ERR_STACK       = -4,  /* underflow / overflow                    */
    SV_ERR_BOUNDS      = -5,  /* operand index / range out of bounds     */
    SV_ERR_OOM         = -6,
    SV_ERR_LIMIT       = -7,  /* step or size limit exceeded             */
    SV_ERR_DECODE      = -8,  /* base64/hex decode failed                */
    SV_ERR_OUTPUT_CAP  = -9   /* more outputs than caller capacity       */
} sv_status;

/* A loaded, validated program. */
typedef struct signvm_program signvm_program;

/* Optional execution limits; pass NULL for defaults. */
typedef struct {
    size_t max_stack;  /* default 256   */
    size_t max_steps;  /* default 1<<22 */
    size_t max_value;  /* default 64 MiB: cap on any single buffer */
} sv_limits;

/* Load + validate a bytecode container. Returns NULL on error and writes a
 * human-readable message into err (if err != NULL). Free with signvm_free. */
signvm_program *signvm_load(const uint8_t *buf, size_t len,
                            char *err, size_t errlen);

/* Load a container that may be plain or hardened. For a hardened container the
 * key is required (and must match the one used by signvm_protect); for a plain
 * container key may be NULL. Equivalent to signvm_load for plain input. */
signvm_program *signvm_load_keyed(const uint8_t *buf, size_t len,
                                  const uint8_t *key, size_t keylen,
                                  char *err, size_t errlen);
void signvm_free(signvm_program *p);

/* ---- hardening (Pitaya-style) ----
 * signvm_protect turns a plain container into a hardened one: opcode bytes are
 * permuted, constant data is obfuscated, and a 32-byte integrity tag is
 * appended -- all derived from key. signvm_deprotect reverses it (and verifies
 * the tag). Both allocate *out (caller frees). Returns 0 on success. */
int signvm_protect(const uint8_t *plain, size_t plainlen,
                   const uint8_t *key, size_t keylen,
                   uint8_t **out, size_t *outlen, char *err, size_t errlen);
int signvm_deprotect(const uint8_t *buf, size_t len,
                     const uint8_t *key, size_t keylen,
                     uint8_t **out, size_t *outlen, char *err, size_t errlen);

/* Execute. inputs/ninputs are borrowed. Results are written into out[0..*nout)
 * as freshly malloc'd buffers (free with sv_bytes_free_all). out_cap is the
 * capacity of the out array. Returns SV_OK or a negative sv_status. */
int signvm_run(const signvm_program *p,
               const sv_bytes *inputs, size_t ninputs,
               const sv_limits *limits,
               sv_bytes *out, size_t out_cap, size_t *nout,
               char *err, size_t errlen);

/* Free a batch of result buffers produced by signvm_run. */
void sv_bytes_free_all(sv_bytes *v, size_t n);

/* Map an sv_status to a short string. */
const char *signvm_strerror(int status);

#endif /* SIGNVM_H */
