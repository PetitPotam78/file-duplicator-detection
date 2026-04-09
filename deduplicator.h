/*
 * deduplicator.h – Smart File Deduplicator public interface
 *
 * Matching strategy:
 *   1. Filter by file size (cheap stat metadata – no I/O).
 *   2. Compute SHA-256 only when two files share the same size.
 *   3. Replace confirmed duplicates with absolute symbolic links.
 */

#ifndef DEDUPLICATOR_H
#define DEDUPLICATOR_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/* SHA-256 produces 32 bytes → 64 hex nibbles + NUL terminator */
#define SHA256_HEX_LEN  65u

/* Starting capacity for internal hash tables (must be a power of two) */
#define HT_INITIAL_CAP  (1u << 12)   /* 4 096 buckets */

/*
 * Sentinel stored in the size-map once a "pioneer" file (first file seen
 * with a given size) has been promoted to the hash-map.
 * Must NOT be a valid absolute path – it has no leading '/'.
 */
#define SIZE_PROMOTED   "~promoted~"

/* ── Open-addressing hash map (string key → string value) ────────────────── */

typedef struct {
    char *key;    /* heap-allocated; NULL in empty slots */
    char *value;  /* heap-allocated                      */
} HEntry;

typedef struct {
    HEntry *entries;
    size_t  cap;    /* total buckets (power of two)  */
    size_t  count;  /* live entries                  */
} HashMap;

/**
 * Initialise a hash map with at least `initial_cap` buckets.
 * Capacity is rounded up to the next power of two.
 * Returns false on allocation failure.
 */
bool        hm_init(HashMap *hm, size_t initial_cap);

/** Release all memory owned by `hm` and zero the struct. */
void        hm_free(HashMap *hm);

/**
 * Look up `key`.  Returns the associated value string, or NULL if not found.
 * The returned pointer is valid until the next hm_put() call on this map.
 */
const char *hm_get(const HashMap *hm, const char *key);

/**
 * Insert or update `key` → `value`.
 * Both strings are duplicated internally.
 * Returns false on allocation failure.
 */
bool        hm_put(HashMap *hm, const char *key, const char *value);

/* ── Deduplication public API ─────────────────────────────────────────────── */

/**
 * Compute the SHA-256 of a regular file and write 64 lowercase hex chars
 * followed by a NUL byte into `out_hex[SHA256_HEX_LEN]`.
 *
 * Uses the OpenSSL EVP API (compatible with OpenSSL 1.x and 3.x).
 * Returns true on success, false on any I/O or OpenSSL error.
 */
bool compute_sha256(const char *path, char out_hex[SHA256_HEX_LEN]);

/**
 * Recursively scan `directory` with nftw(3) and replace duplicate regular
 * files with absolute symbolic links pointing to the first copy found.
 *
 * Heuristic:
 *   - Files whose size is unique are never hashed (avoids all SHA-256 I/O
 *     for the common case where files differ in size).
 *   - SHA-256 is computed only when a size collision is detected.
 *
 * Safety:
 *   - Symlinks are never followed (FTW_PHYS).
 *   - The canonical (original) file is never unlinked.
 *   - Hard-linked files are detected and skipped.
 *   - If symlink(2) fails after unlink(2), a hard-link recovery is attempted
 *     so the user's data is not lost.
 *
 * When `dry_run` is true the filesystem is not modified; statistics are still
 * computed and printed to stdout.
 *
 * Returns 0 on success, -1 on fatal initialisation error.
 */
int dedup_run(const char *directory, bool dry_run);

#endif /* DEDUPLICATOR_H */
