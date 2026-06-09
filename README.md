# SignVM

A tiny, self-contained **stack-based bytecode VM in C** whose opcodes are
request-signing primitives: `HMAC-SHA256`, `MD5`, `SHA-256/512`, `Base64`
(std + URL), hex, and `Ed25519`. A signing flow is expressed as a small bytecode
program; the VM executes it over host-supplied inputs and returns the signature.

Why a VM instead of a few function calls? It lets the *signing logic itself*
live as data: you can change the scheme without recompiling, ship it separately,
and — with the optional hardening layer — make it hard to read or tamper with.
The design is inspired by production signing/protection VMs (e.g. ByteDance's
Pitaya), but runs **your** algorithms with **your** keys.

* Pure C11, **no external dependencies**. Crypto is implemented from scratch
  (Ed25519 is ported from the public-domain TweetNaCl).
* All known-answer tests cross-checked against OpenSSL / Python `hashlib`.
* Clean under `-Wall -Wextra`, AddressSanitizer, and UndefinedBehaviorSanitizer.

```
src/crypto/   md5 sha256 sha512 hmac base64 hex ed25519   (primitives)
src/vm.c      loader + stack-machine interpreter
src/asm.c     text assembler  (.svm  ->  .svmb bytecode)
src/protect.c keyed hardening codec (opcode perm / const obfuscation / integrity)
tools/        signvm CLI       tests/  KAT + e2e tests    examples/  sample programs
```

## Build & test

```sh
make            # -> build/signvm (CLI) and build/libsignvm.a
make test       # crypto KATs + end-to-end VM/hardening tests
make examples   # assemble examples/*.svm -> examples/*.svmb
```

## Quick start

```sh
# HMAC-SHA256( "GET\n/api/v1/users", key="secret" ), shown as base64url
./build/signvm runasm examples/hmac_sign.svm \
    --str GET --str /api/v1/users --str secret --out b64url
# -> I054XFSGqz6vVzm-CtACAB5tPtZHMD-Y-0TfSWGxrIA
```

## The VM model

* The stack holds **byte buffers** (length + bytes). Inputs are an ordered list
  of buffers the host supplies (`input[0]`, `input[1]`, ...). Results are pushed
  with `output`.
* Binary opcodes take the right-hand operand from the top of the stack:
  `push A; push B; OP` computes `OP(A, B)`. So for HMAC you `push msg; push key;
  hmac_sha256`.
* Convention: a program should **emit raw bytes** and let the caller choose the
  text encoding (`--out hex|b64|b64url|raw`). Put an encoder *inside* the program
  only when its text form is part of the data being signed (see `examples/api_sign.svm`).

### Opcode reference

| Mnemonic | Operand | Stack effect | Notes |
|---|---|---|---|
| `halt` | | | stop |
| `push_const N` | u16 | → c | constant pool entry (by name or index) |
| `push_input N` | u8 | → input[N] | |
| `push_imm enc:…` | bytes | → imm | inline literal |
| `dup` / `swap` / `drop` | | | stack shuffles |
| `concat` | | a,b → a‖b | |
| `md5` / `sha1` / `sha256` / `sha512` | | a → H(a) | raw digest |
| `hmac_sha256` / `hmac_md5` / `hmac_sha1` | | msg,key → mac | |
| `ed25519_sign` | | msg,seed → sig | seed = 32-byte private key, sig = 64 B |
| `ed25519_pub` | | seed → pubkey | 32 B |
| `aes_cbc_enc` / `aes_cbc_dec` | | data,key,iv → out | AES-128/192/256 + PKCS#7; key 16/24/32 B, iv 16 B |
| `base64` / `base64url` | | a → text | url variant has no padding |
| `base64dec` / `hexdec` | | a → bytes | |
| `hex` | | a → lower-hex | |
| `urlenc` / `urldec` | | a ↔ %XX | RFC 3986 percent-encoding |
| `crc32` | | a → crc | 4 bytes, big-endian |
| `substr O L` | u32,u32 | a → a[O:O+L] | bounds-checked |
| `len` | | a → "N" | ASCII decimal length |
| `eq` | | a,b → 0x01/0x00 | |
| `jmp L` / `jz L` | label | | `jz` jumps if top is empty/all-zero |
| `output` | | a → (result) | append to outputs |

`aes_cbc_enc`/`aes_cbc_dec` are the VM's only 3-operand opcodes: push `data`,
then `key`, then `iv` (so `iv` is on top). Decrypt rejects bad PKCS#7 padding.

### Assembly syntax

```asm
# comments start with # or ;   (at line start or after whitespace)
.const SECRET str:my-app-secret      # named constant; enc = str | hex | b64
.const SALT   hex:0badc0de
label:                               # jump target
    push_input 0
    push_imm str:\n                  # str: supports \n \r \t \0 \\ \xHH
    concat
    push_const SECRET
    hmac_sha256
    output
```

### Virtualizing a primitive: the register/word ISA

Beside the value stack sits a bank of **256 32-bit registers** `R[]` and a byte
memory `MEM[]`. These let a crypto primitive be expressed *as bytecode* — its
arithmetic, not a recognizable native call — so once hardened, a FindCrypt-style
scan of the `.so` finds no constants or round function. The stack still moves the
byte buffers (inputs, `mload`, `mpush`, `output`); the registers do the math.

| Mnemonic | Operands | Effect |
|---|---|---|
| `rset d imm32` | reg, u32 | `R[d] = imm32` |
| `rmov d s` | reg, reg | `R[d] = R[s]` |
| `radd / rxor / rand / ror d a b` | reg×3 | `R[d] = R[a] ∘ R[b]` (`ror` = bitwise OR) |
| `rnot d s` | reg, reg | `R[d] = ~R[s]` |
| `rrotr d s imm8` | reg, reg, u8 | `R[d] = rotr32(R[s], imm)` |
| `rshr d s imm8` | reg, reg, u8 | `R[d] = R[s] >> imm` |
| `raddi d s imm32` | reg, reg, u32 | `R[d] = R[s] + imm32` |
| `mload lenReg` | reg | pop buffer → `MEM`; `R[lenReg] = len` |
| `mldbe d offReg` | reg, reg | `R[d] = be32(MEM[R[offReg]])` |
| `mstbe offReg s` | reg, reg | store `be32(R[s])` → `MEM[R[offReg]]` |
| `mpush offReg lenReg` | reg, reg | push `MEM[R[off] .. +R[len]]` |
| `pad64be lenReg` | reg | Merkle–Damgård pad `MEM` to 64-byte multiple |
| `rjlt a b label` | reg, reg, label | if `R[a] < R[b]` jump to `label` |

Registers are written `r0..r255` (a bare number also works); immediates take
`0x…` or decimal. A full worked program is
[examples/sha256.svm](examples/sha256.svm) — SHA-256 with no native opcode:

```sh
./build/signvm runasm examples/sha256.svm --str abc --out hex
# ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

`signvm disasm` emits this ISA as re-assemblable assembly (jump targets become
labels), so `disasm | asm` reproduces the same bytes — the round-trip is part of
the test suite.

**64-bit words.** A parallel family — `rset64`, `radd64`, `rxor64`, `rand64`,
`ror64`, `rnot64`, `rrotr64`, `rshr64`, `mldbe64`/`mstbe64`, and `pad128be` —
operates on a second bank `R64[]` (256 × 64-bit), sharing `MEM[]` with the
32-bit layer (memory offsets and the loop counter stay in `R[]`). This is what
SHA-512 needs: [examples/sha512.svm](examples/sha512.svm) computes it with no
native opcode.

```sh
./build/signvm runasm examples/sha512.svm --str abc --out hex
# ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a...
```

**Little-endian + more hashes.** `mldle`/`mstle`/`pad64le` mirror the big-endian
memory ops for little-endian primitives. SHA-1 and MD5 ship as examples too
([examples/sha1.svm](examples/sha1.svm), [examples/md5.svm](examples/md5.svm)):
SHA-1 reuses the 32-bit ISA (rotate-left is emitted as `rrotr(x, 32-n)`), while
MD5 uses the little-endian ops.

**Composition (HMAC).** A primitive can be built from other virtualized
primitives with no native call.
[examples/hmac_sha256.svm](examples/hmac_sha256.svm) is
`HMAC-SHA256(msg=input[0], key=input[1])`: it derives `K0`, builds the ipad/opad
key blocks with word-wise XOR in `MEM`, stages them on the value stack, and
inlines the virtualized SHA-256 twice (a third time, behind an `rjlt` branch,
for keys longer than the block).

```sh
./build/signvm runasm examples/hmac_sha256.svm \
    --str "The quick brown fox jumps over the lazy dog" --str key --out hex
# f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8
```

### Bytecode container format (all integers big-endian)

```
"SVM1" | version(1) | flags(1) | const_count(2)
      | const_count × ( len(4) | bytes )
      | code_len(4) | code
      [ | 32-byte HMAC-SHA256 integrity tag, if flags & 0x04 ]
```

## Hardening (Pitaya-style)

Pass `--key <hex>` to `asm` (or `runasm`) to produce a hardened container.
Everything is derived from the key and is fully reversible with it:

1. **Opcode permutation** — each opcode byte becomes `perm[b]` for a key-derived
   permutation of 0..255, so `0x11` is no longer "sha256".
2. **Constant obfuscation** — constant data is XORed with a key-derived,
   per-constant keystream (`HMAC-SHA256` in CTR mode), so embedded secrets are
   not stored in clear.
3. **Code whitening** — the *entire* code section is XORed with a key-derived
   keystream, hiding operands too (jump targets, `substr` ranges, and any
   `push_imm` literals — not just the opcode bytes).
4. **Integrity tag** — a trailing `HMAC-SHA256(key, container)` detects tampering
   and wrong keys.

```sh
KEY=00112233445566778899aabbccddeeff
./build/signvm asm examples/api_sign.svm -o api.svmb --key $KEY   # secret no longer greppable
./build/signvm run api.svmb --key $KEY --str POST --str /v2/pay --str 1700000000 --str '{}' --out hex
./build/signvm run api.svmb            ...                        # -> "protected: key required"
./build/signvm run api.svmb --key WRONG ...                       # -> "integrity check failed"
./build/signvm disasm api.svmb --key $KEY                         # recover the listing
```

**What this is and isn't.** This raises the bar for static extraction and casual
tampering of the *signing program*. It is obfuscation/anti-tamper for code you
own — not a substitute for keeping real secrets server-side. An attacker who can
run your binary and read memory can still recover the key; pair this with the
usual platform protections if that is in scope.

## Embedding (C API)

```c
#include "signvm.h"

signvm_program *p = signvm_load_keyed(bc, bclen, key, keylen, err, sizeof err);
sv_bytes inputs[] = { {method,mlen}, {path,plen}, {secret,slen} };
sv_bytes out[4]; size_t nout;
if (signvm_run(p, inputs, 3, NULL, out, 4, &nout, err, sizeof err) == SV_OK) {
    /* out[0].data / out[0].len = the signature */
    sv_bytes_free_all(out, nout);
}
signvm_free(p);
```

`signvm_load` / `signvm_load_keyed` / `signvm_run` / `signvm_protect` /
`signvm_deprotect` are the whole surface; see [include/signvm.h](include/signvm.h).

### Android / JNI

A JNI bridge and NDK build live in [android/](android/): drop
[SignVM.java](android/SignVM.java) into package `com.signvm`, and point Gradle at
the CMake file:

```gradle
android { externalNativeBuild { cmake { path "../signvm/android/CMakeLists.txt" } } }
```

It builds `libsignvm.so` (verified here for `arm64-v8a`; the C is portable to all
ABIs). Usage from Kotlin:

```kotlin
val program = assets.open("api_sign.svmb").readBytes()  // compiled flow
val key     = BuildConfig.SIGN_KEY                        // null if not hardened
val sig = SignVM.sign(program, arrayOf(
    "POST".toByteArray(), "/v2/pay".toByteArray(), ts.toByteArray(), body
), key)
```

Standalone NDK build (what the test here ran):

```sh
cmake -S android -B build-android \
  -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-24 -G "Unix Makefiles"
cmake --build build-android        # -> build-android/libsignvm.so
```

## Going further

* **Register/word ISA (implemented).** A bank of registers + byte memory sits
  alongside the stack so primitives can be virtualized as bytecode rather than
  recognizable native calls — the direction production VMs like Pitaya take. The
  assembler, disassembler and hardening codec all cover it; SHA-256 and SHA-512
  ship as worked examples, joined by SHA-1 and MD5
  ([examples/sha256.svm](examples/sha256.svm),
  [examples/sha512.svm](examples/sha512.svm),
  [examples/sha1.svm](examples/sha1.svm), [examples/md5.svm](examples/md5.svm)) —
  spanning the 32-bit, 64-bit and little-endian layers — and HMAC-SHA256
  ([examples/hmac_sha256.svm](examples/hmac_sha256.svm)) composes the SHA-256
  fragment twice with no native call. See *Virtualizing a primitive* above. AES
  and Ed25519 remain native (byte-table lookups / 255-bit field arithmetic put
  them out of scope here).
* **Per-handler dispatch / threaded code.** Replacing the `switch` with a
  key-shuffled function-pointer table (and optionally encrypting each handler's
  body, decrypting just-in-time) raises the cost of static analysis further.
* **Runtime self-protection (anti-debug / anti-hook).** The integrity tag already
  rejects a patched program at load. Beyond that, an app can self-check the
  loaded `.so`, look for a tracer (`ptrace`/`TracerPid`), or scan loaded modules
  for injected instrumentation (e.g. Frida) and refuse to sign. These are
  cat-and-mouse hardening for *your own* app — useful to raise the bar, but not a
  substitute for validating signatures server-side, where the real trust lives.
  (Not bundled here; this is about your app defending itself, not evading anyone
  else's controls.)

## Crypto provenance

MD5/SHA-256/SHA-512/HMAC/Base64/hex are standard from-scratch implementations.
Ed25519 field/group arithmetic and sign/verify are ported, essentially verbatim,
from **TweetNaCl** (public domain), with its internal SHA-512 replaced by ours.
Ed25519 output is verified byte-for-byte against OpenSSL in the test suite.
