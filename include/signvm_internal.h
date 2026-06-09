/* signvm_internal.h - shared opcode metadata and disassembly, used by the VM
 * core, assembler, disassembler and hardening codec. Not part of the public
 * embedding API (that is signvm.h); this just keeps a single source of truth
 * for opcode names and operand layout (see signvm_ops.def / src/opmeta.c).
 */
#ifndef SIGNVM_INTERNAL_H
#define SIGNVM_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

/* Mnemonic for an opcode byte, or NULL if it is not a defined opcode. */
const char *sv_op_name(uint8_t op);

/* Operand signature string for an opcode (see signvm_ops.def), or NULL. */
const char *sv_op_sig(uint8_t op);

/* Opcode value for a mnemonic, or -1 if unknown. */
int sv_op_by_name(const char *name);

/* Fixed byte width of one fixed-size signature operand char (r/b/h/a/w); 0 for
 * the variable 'm' (push_imm), which callers size from its u16 length prefix. */
size_t sv_sig_width(char c);

/* Number of operand bytes following the opcode. `operands` points just past
 * the opcode byte and `avail` is how many bytes remain there. On success sets
 * *out and returns 0; returns -1 for an unknown opcode or a truncated operand
 * (e.g. a push_imm whose declared length runs past the end). This is the
 * authoritative instruction-width function for positional decoding. */
int sv_operand_len(uint8_t op, const uint8_t *operands, size_t avail, size_t *out);

/* Disassemble a (plain, unhardened) bytecode container into re-assemblable
 * SignVM assembly text. On success returns 0 and sets *out to a malloc'd,
 * NUL-terminated string (caller frees) and *outlen to its length; the text,
 * fed back through signvm_assemble, reproduces the same code bytes. Returns a
 * negative value and writes err on malformed input. */
int signvm_disasm_text(const uint8_t *bc, size_t len,
                       char **out, size_t *outlen, char *err, size_t errlen);

#endif /* SIGNVM_INTERNAL_H */
