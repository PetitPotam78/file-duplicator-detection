# ── Smart File Deduplicator ── Makefile ────────────────────────────────────
#
# Targets:
#   all     Build the deduplicator binary (default).
#   clean   Remove compiled artefacts.
#   test    Run a quick self-contained smoke test.
#
# Requirements:
#   gcc, libssl-dev / openssl-devel  (OpenSSL 1.x or 3.x)
#
# Install deps on Debian/Ubuntu:
#   sudo apt-get install libssl-dev
# ---------------------------------------------------------------------------

CC      := gcc

# -std=c11          : C11 standard (stdatomic, _Generic, etc.)
# -Wall -Wextra     : comprehensive warnings
# -Wpedantic        : strict standard conformance diagnostics
# -O2               : production-level optimisation
# -D_GNU_SOURCE     : expose nftw FTW_PHYS, getopt_long, and other GNU exts
# -D_FILE_OFFSET_BITS=64 : 64-bit off_t on 32-bit builds (large file support)
CFLAGS  := -std=c11 -Wall -Wextra -Wpedantic -O2 \
           -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64

# Link against OpenSSL (required for EVP_sha256 / SHA-256 computation).
# Use pkg-config when available for correct include/lib paths; fall back to
# bare -lssl -lcrypto otherwise.
OPENSSL_CFLAGS := $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS   := $(shell pkg-config --libs   openssl 2>/dev/null || echo "-lssl -lcrypto")
CFLAGS  += $(OPENSSL_CFLAGS)
LDFLAGS := $(OPENSSL_LIBS)

TARGET  := deduplicator
SRCS    := main.c deduplicator.c
OBJS    := $(SRCS:.c=.o)
DEPS    := $(SRCS:.c=.d)   # auto-generated dependency files

# ---------------------------------------------------------------------------
.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "Build successful: $(TARGET)"

# Compile each .c file and generate a .d dependency file in one pass.
# -MMD  : write a Makefile fragment listing header dependencies
# -MP   : add phony targets for headers (avoids errors on header deletion)
%.o: %.c deduplicator.h
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

# Include auto-generated dependency files (silently ignore if absent).
-include $(DEPS)

clean:
	$(RM) $(OBJS) $(DEPS) $(TARGET)
	@echo "Clean complete."

# ---------------------------------------------------------------------------
# Smoke test: create a small directory tree with known duplicates, run the
# deduplicator in dry-run mode, then run it live and verify that duplicate
# paths are now symlinks pointing to the canonical file.
# ---------------------------------------------------------------------------
TEST_DIR := /tmp/dedup_smoke_$$$$

test: $(TARGET)
	@echo "=== Smoke test ==="
	@mkdir -p $(TEST_DIR)/a $(TEST_DIR)/b $(TEST_DIR)/c
	@echo "hello world"         > $(TEST_DIR)/a/file1.txt
	@echo "hello world"         > $(TEST_DIR)/b/file2.txt   # dup of a/file1.txt
	@echo "hello world"         > $(TEST_DIR)/c/file3.txt   # dup of a/file1.txt
	@echo "unique content here" > $(TEST_DIR)/a/unique.txt  # no dup
	@echo "--- Dry run (no changes expected) ---"
	@./$(TARGET) --dry-run $(TEST_DIR)
	@echo "--- Live run ---"
	@./$(TARGET) $(TEST_DIR)
	@echo "--- Verifying symlinks ---"
	@for f in $(TEST_DIR)/b/file2.txt $(TEST_DIR)/c/file3.txt; do \
	    if [ -L "$$f" ]; then \
	        echo "OK  $$f -> $$(readlink $$f)"; \
	    else \
	        echo "FAIL $$f is not a symlink"; exit 1; \
	    fi; \
	done
	@if [ -L $(TEST_DIR)/a/unique.txt ]; then \
	    echo "FAIL unique.txt was incorrectly deduplicated"; exit 1; \
	else \
	    echo "OK  $(TEST_DIR)/a/unique.txt is still a regular file"; \
	fi
	@rm -rf $(TEST_DIR)
	@echo "=== Smoke test PASSED ==="
