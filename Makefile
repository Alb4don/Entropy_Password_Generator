CC ?= cc
PYTHON ?= python3
PREFIX ?= /usr/local

PROGRAM := entropy-password-generator
SOURCE := entropy_password_generator.c
BUILD := build

WARNINGS := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes -Wformat=2
HARDENING := -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
SANITIZERS := -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all

ifeq ($(shell uname -s),Linux)
LINK_HARDENING := -pie -Wl,-z,relro,-z,now,-z,noexecstack
endif

BITS = $(shell $(PYTHON) tests/expected_bits.py)

.PHONY: all check sanitize fuzz install clean

all: $(PROGRAM)

$(PROGRAM): $(SOURCE)
	$(CC) $(WARNINGS) $(HARDENING) $(CPPFLAGS) $(CFLAGS) $< -o $@ $(LINK_HARDENING) $(LDFLAGS) -lm

$(BUILD):
	mkdir -p $@

check: $(PROGRAM) | $(BUILD)
	$(CC) $(WARNINGS) -O2 $(BITS) tests/test_core.c -o $(BUILD)/test_core -lm
	./$(BUILD)/test_core
	$(PYTHON) tests/test_cli.py ./$(PROGRAM)

sanitize: | $(BUILD)
	$(CC) $(WARNINGS) $(SANITIZERS) $(BITS) tests/test_core.c -o $(BUILD)/test_core_san -lm
	$(CC) $(WARNINGS) $(SANITIZERS) $(SOURCE) -o $(BUILD)/$(PROGRAM)-san -lm
	./$(BUILD)/test_core_san
	ASAN_OPTIONS=detect_leaks=0 $(PYTHON) tests/test_cli.py ./$(BUILD)/$(PROGRAM)-san

fuzz: | $(BUILD)
	$(CC) $(WARNINGS) $(SANITIZERS) -Wno-unused-function tests/fuzz_options.c -o $(BUILD)/fuzz_options -lm
	./$(BUILD)/fuzz_options

install: $(PROGRAM)
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(PROGRAM) $(DESTDIR)$(PREFIX)/bin/$(PROGRAM)

clean:
	rm -rf $(BUILD) $(PROGRAM)
