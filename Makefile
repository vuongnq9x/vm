# SignVM - build file
CC      ?= cc
CFLAGS  ?= -std=c11 -Wall -Wextra -O2
CPPFLAGS += -Iinclude -Isrc
BUILD   := build

CRYPTO  := $(wildcard src/crypto/*.c)
CORE    := src/vm.c src/asm.c src/protect.c src/opmeta.c src/disasm.c
LIB_SRC := $(CRYPTO) $(CORE)
LIB_OBJ := $(patsubst %.c,$(BUILD)/%.o,$(LIB_SRC))

.PHONY: all clean test examples
all: $(BUILD)/signvm

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

$(BUILD)/libsignvm.a: $(LIB_OBJ)
	ar rcs $@ $^

$(BUILD)/signvm: tools/signvm.c $(BUILD)/libsignvm.a
	$(CC) $(CFLAGS) $(CPPFLAGS) $< -L$(BUILD) -lsignvm -o $@

test: $(BUILD)/test_crypto $(BUILD)/test_vm
	@echo "== crypto ==" && $(BUILD)/test_crypto
	@echo "== vm =="     && $(BUILD)/test_vm

$(BUILD)/test_crypto: tests/test_crypto.c $(BUILD)/libsignvm.a
	$(CC) $(CFLAGS) $(CPPFLAGS) $< -L$(BUILD) -lsignvm -o $@

$(BUILD)/test_vm: tests/test_vm.c $(BUILD)/libsignvm.a
	$(CC) $(CFLAGS) $(CPPFLAGS) $< -L$(BUILD) -lsignvm -o $@

# assemble the example programs next to their sources
examples: $(BUILD)/signvm
	@for f in examples/*.svm; do $(BUILD)/signvm asm $$f -o $${f}b; done

# convenience: the virtualized-primitive bytecode generators
tools: $(BUILD)/gen_sha256 $(BUILD)/gen_sha512
$(BUILD)/gen_sha256: tools/gen_sha256.c $(BUILD)/libsignvm.a
	$(CC) $(CFLAGS) $(CPPFLAGS) $< -L$(BUILD) -lsignvm -o $@
$(BUILD)/gen_sha512: tools/gen_sha512.c $(BUILD)/libsignvm.a
	$(CC) $(CFLAGS) $(CPPFLAGS) $< -L$(BUILD) -lsignvm -o $@

clean:
	rm -rf $(BUILD) examples/*.svmb
