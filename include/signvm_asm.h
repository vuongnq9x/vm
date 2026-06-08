/* signvm_asm.h - text assembler: SignVM assembly source -> bytecode container.
 *
 * See README for the full assembly syntax. In short, one instruction per line,
 * '#' or ';' begins a comment, ".const NAME enc:payload" defines a constant,
 * "label:" marks a jump target, and operands use enc:payload literals where
 * enc is one of str | hex | b64.
 */
#ifndef SIGNVM_ASM_H
#define SIGNVM_ASM_H

#include <stddef.h>
#include <stdint.h>

/* Assemble NUL-free source text of length srclen. On success returns 0 and
 * sets *out (malloc'd bytecode, caller frees) and *outlen. On failure returns
 * a negative value and writes a message including the line number to err. */
int signvm_assemble(const char *src, size_t srclen,
                    uint8_t **out, size_t *outlen,
                    char *err, size_t errlen);

#endif /* SIGNVM_ASM_H */
