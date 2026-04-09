/*
 * deduplicator.c – Smart File Deduplicator core implementation
 *
 * Custom hash table is used instead of <search.h>'s hsearch/hcreate because
 * those POSIX functions share a single global table, have fixed capacity, and
 * lack a standard resize mechanism – making them unsuitable for production
 * use with unknown data volumes.
 */

/*
 * _GNU_SOURCE and _FILE_OFFSET_BITS=64 are injected by the Makefile via
 * -D flags so they apply before any system headers are pulled in transitively.
 * The defines below serve as a compile-without-Makefile fallback only.
 */
#ifndef _GNU_SOURCE
#  define _GNU_SOURCE
#endif
#ifndef _FILE_OFFSET_BITS
#  define _FILE_OFFSET_BITS 64
#endif

#include "deduplicator.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <ftw.h>
#include <sys/stat.h>

#include <openssl/evp.h>   /* EVP_sha256 – compatible with OpenSSL 1.x and 3.x */

/* ── Abort code returned from nftw callback to halt traversal ─────────────── */
#define DEDUP_ABORT 1

/* ═══════════════════════════════════════════════════════════════════════════
 *  FNV-1a 64-bit hash
 *  Reference: http://www.isthe.com/chongo/tech/comp/fnv/
 * ═══════════════════════════════════════════════════════════════════════════ */

static uint64_t fnv1a_64(const char *s)
{
    uint64_t h = UINT64_C(14695981039346656037); /* offset basis */
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= UINT64_C(1099511628211);             /* FNV prime    */
    }
    return h;
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  Open-addressing hash map
 *
 *  Design choices:
 *   - Linear probing: simple, cache-friendly, no secondary allocation.
 *   - Load factor capped at 50 %: keeps probe sequences short.
 *   - No deletion (not needed here): no tombstones required, which lets
 *     lookup short-circuit at the first empty slot.
 *   - Grow doubles capacity; strings are moved without re-allocation.
 * ═══════════════════════════════════════════════════════════════════════════ */

bool hm_init(HashMap *hm, size_t initial_cap)
{
    /* Round up to the next power of two */
    size_t cap = 1;
    while (cap < initial_cap)
        cap <<= 1;

    hm->entries = calloc(cap, sizeof(HEntry));
    if (!hm->entries)
        return false;

    hm->cap   = cap;
    hm->count = 0;
    return true;
}

void hm_free(HashMap *hm)
{
    if (!hm->entries)
        return;
    for (size_t i = 0; i < hm->cap; i++) {
        free(hm->entries[i].key);
        free(hm->entries[i].value);
    }
    free(hm->entries);
    memset(hm, 0, sizeof *hm);
}

const char *hm_get(const HashMap *hm, const char *key)
{
    if (!hm->count)
        return NULL;

    uint64_t h    = fnv1a_64(key);
    size_t   mask = hm->cap - 1;
    size_t   idx  = (size_t)(h & mask);

    for (size_t probe = 0; probe < hm->cap; probe++) {
        const HEntry *e = &hm->entries[idx];
        if (!e->key)
            return NULL;                 /* empty slot ⇒ key is absent */
        if (strcmp(e->key, key) == 0)
            return e->value;
        idx = (idx + 1) & mask;          /* linear probing              */
    }
    return NULL;
}

/* Forward declaration */
static bool hm_grow(HashMap *hm);

bool hm_put(HashMap *hm, const char *key, const char *value)
{
    /* Maintain load factor ≤ 50 % */
    if (hm->count * 2 >= hm->cap) {
        if (!hm_grow(hm))
            return false;
    }

    uint64_t h    = fnv1a_64(key);
    size_t   mask = hm->cap - 1;
    size_t   idx  = (size_t)(h & mask);

    for (size_t probe = 0; probe < hm->cap; probe++) {
        HEntry *e = &hm->entries[idx];

        if (!e->key) {
            /* Empty slot – insert new entry */
            e->key   = strdup(key);
            e->value = strdup(value);
            if (!e->key || !e->value) {
                free(e->key);
                free(e->value);
                e->key = e->value = NULL;
                return false;
            }
            hm->count++;
            return true;
        }

        if (strcmp(e->key, key) == 0) {
            /* Existing key – update value in-place */
            char *nv = strdup(value);
            if (!nv)
                return false;
            free(e->value);
            e->value = nv;
            return true;
        }

        idx = (idx + 1) & mask;
    }

    /* Unreachable: hm_grow guarantees a free slot exists */
    return false;
}

static bool hm_grow(HashMap *hm)
{
    size_t  new_cap     = hm->cap * 2;
    HEntry *new_entries = calloc(new_cap, sizeof(HEntry));
    if (!new_entries)
        return false;

    size_t mask = new_cap - 1;

    for (size_t i = 0; i < hm->cap; i++) {
        HEntry *e = &hm->entries[i];
        if (!e->key)
            continue;

        /* Re-probe into new table.  Move the heap strings – no re-allocation. */
        size_t idx = (size_t)(fnv1a_64(e->key) & mask);
        while (new_entries[idx].key)
            idx = (idx + 1) & mask;

        new_entries[idx] = *e;   /* bitwise copy of the two pointers */

        /*
         * NULL out the old slot so hm_free() does not double-free the strings
         * now owned by new_entries.
         */
        e->key   = NULL;
        e->value = NULL;
    }

    free(hm->entries);     /* free the old bucket array (all pointers are NULL) */
    hm->entries = new_entries;
    hm->cap     = new_cap;
    /* hm->count is unchanged */
    return true;
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  SHA-256 computation via OpenSSL EVP API
 *
 *  EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex is the
 *  recommended interface in both OpenSSL 1.x and 3.x.  The older
 *  SHA256() one-shot function is deprecated since OpenSSL 3.0.
 * ═══════════════════════════════════════════════════════════════════════════ */

bool compute_sha256(const char *path, char out_hex[SHA256_HEX_LEN])
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "[WARN] Cannot open '%s': %s\n", path, strerror(errno));
        return false;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fclose(fp);
        fputs("[ERROR] EVP_MD_CTX_new failed (out of memory)\n", stderr);
        return false;
    }

    bool ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1);

    if (ok) {
        unsigned char buf[65536]; /* 64 KiB read buffer */
        size_t        n;
        while ((n = fread(buf, 1, sizeof buf, fp)) > 0) {
            if (EVP_DigestUpdate(ctx, buf, n) != 1) {
                ok = false;
                break;
            }
        }
        if (ferror(fp)) {
            fprintf(stderr, "[WARN] Read error on '%s'\n", path);
            ok = false;
        }
    }

    fclose(fp);

    if (ok) {
        unsigned char digest[EVP_MAX_MD_SIZE];
        unsigned int  dlen = 0;
        ok = (EVP_DigestFinal_ex(ctx, digest, &dlen) == 1);
        if (ok) {
            for (unsigned int i = 0; i < dlen; i++)
                snprintf(out_hex + i * 2, 3, "%02x", digest[i]);
            out_hex[dlen * 2] = '\0';
        }
    }

    EVP_MD_CTX_free(ctx);
    return ok;
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  Global deduplication state
 *
 *  nftw(3) provides no user-data pointer in its callback signature, so a
 *  file-scope struct is the standard approach.  This limits dedup_run() to
 *  one concurrent invocation, which is acceptable for a CLI tool.
 * ═══════════════════════════════════════════════════════════════════════════ */

typedef struct {
    HashMap   size_map;       /* size_key  → abs_path | SIZE_PROMOTED */
    HashMap   hash_map;       /* sha256hex → canonical abs_path        */
    long long bytes_saved;
    size_t    files_scanned;
    size_t    files_deduped;
    bool      dry_run;
} DedupState;

static DedupState g_state;

/* ═══════════════════════════════════════════════════════════════════════════
 *  nftw callback
 * ═══════════════════════════════════════════════════════════════════════════ */

static int nftw_cb(const char *fpath, const struct stat *sb,
                   int typeflag, struct FTW *ftwbuf)
{
    (void)ftwbuf;

    /*
     * Only process regular files.
     * FTW_PHYS causes nftw to call lstat() internally, so:
     *   FTW_F  = regular file (what we want)
     *   FTW_SL = symbolic link (skip – we created some of these ourselves)
     *   FTW_D  = directory entry (skip)
     */
    if (typeflag != FTW_F)
        return 0;

    /* Skip empty files – zero bytes saved, nothing meaningful to hash */
    if (sb->st_size == 0)
        return 0;

    g_state.files_scanned++;

    /*
     * Resolve to an absolute canonical path.
     * Even though we call nftw with an absolute directory, symlinks in
     * intermediate components could produce non-canonical paths.
     */
    char abs_path[PATH_MAX];
    if (!realpath(fpath, abs_path)) {
        fprintf(stderr, "[WARN] realpath('%s'): %s – skipping\n",
                fpath, strerror(errno));
        return 0;
    }

    /* ── Heuristic step 1: check file size ────────────────────────────────
     *
     * Convert off_t to a decimal string so it can be used as a hash-map key.
     * On 64-bit systems off_t is long long; on 32-bit with _FILE_OFFSET_BITS=64
     * it is also 64-bit.  The "%lld" format covers both.
     */
    char size_key[32];
    snprintf(size_key, sizeof size_key, "%lld", (long long)sb->st_size);

    const char *size_val = hm_get(&g_state.size_map, size_key);

    if (!size_val) {
        /*
         * First file with this size.  Record the path without hashing –
         * if no second file shares this size, we avoid SHA-256 entirely.
         */
        if (!hm_put(&g_state.size_map, size_key, abs_path)) {
            fputs("[ERROR] Out of memory (size_map insert)\n", stderr);
            return DEDUP_ABORT;
        }
        return 0;
    }

    /* ── Heuristic step 2: size collision → compute SHA-256 ───────────────
     *
     * The pioneer (first file with this size) was stored raw in the size_map.
     * Now that a second file with the same size has arrived, promote the
     * pioneer into the hash_map so subsequent collisions can be resolved.
     */
    if (strcmp(size_val, SIZE_PROMOTED) != 0) {
        /*
         * Copy the pioneer's path to a local buffer BEFORE calling hm_put.
         * hm_put may grow the hash map, freeing and reallocating the internal
         * bucket array.  The pointer returned by hm_get would then dangle.
         */
        char pioneer_path[PATH_MAX];
        strncpy(pioneer_path, size_val, sizeof pioneer_path - 1);
        pioneer_path[sizeof pioneer_path - 1] = '\0';

        /* Hash the pioneer and add it to the hash_map as canonical */
        char pioneer_hash[SHA256_HEX_LEN];
        if (compute_sha256(pioneer_path, pioneer_hash)) {
            if (!hm_put(&g_state.hash_map, pioneer_hash, pioneer_path)) {
                fputs("[ERROR] Out of memory (hash_map pioneer insert)\n", stderr);
                return DEDUP_ABORT;
            }
        }
        /*
         * If compute_sha256 failed for the pioneer (e.g. permission error),
         * we still promote the size entry.  The pioneer won't be in hash_map,
         * so files that match the pioneer's hash will be registered as new
         * canonical entries rather than deduplicated incorrectly.
         */

        /* Mark the size entry as promoted (value no longer a path) */
        if (!hm_put(&g_state.size_map, size_key, SIZE_PROMOTED)) {
            fputs("[ERROR] Out of memory (size_map promotion)\n", stderr);
            return DEDUP_ABORT;
        }
    }

    /* Hash the current file */
    char cur_hash[SHA256_HEX_LEN];
    if (!compute_sha256(abs_path, cur_hash)) {
        fprintf(stderr, "[WARN] SHA-256 failed for '%s' – skipping\n", abs_path);
        return 0;
    }

    const char *canonical = hm_get(&g_state.hash_map, cur_hash);

    if (canonical) {
        /* ── Duplicate detected ─────────────────────────────────────────── */

        /* Safety: a file must never be compared against itself */
        if (strcmp(abs_path, canonical) == 0)
            return 0;

        /*
         * Safety: skip files that are already hard-linked to the canonical
         * copy – unlinking one would remove shared data unexpectedly.
         */
        struct stat canon_st;
        if (stat(canonical, &canon_st) == 0 &&
            canon_st.st_dev == sb->st_dev  &&
            canon_st.st_ino == sb->st_ino) {
            return 0; /* same inode, already deduplicated at the FS level */
        }

        printf("[DUP]  %s\n"
               "  ->   %s\n"
               "  size %lld byte(s)\n\n",
               abs_path, canonical, (long long)sb->st_size);

        if (!g_state.dry_run) {
            /* Remove the duplicate */
            if (unlink(abs_path) != 0) {
                fprintf(stderr, "[ERROR] unlink('%s'): %s\n",
                        abs_path, strerror(errno));
                return 0; /* non-fatal – continue traversal */
            }

            /* Replace with a symbolic link pointing to the canonical copy */
            if (symlink(canonical, abs_path) != 0) {
                fprintf(stderr,
                        "[ERROR] symlink('%s' -> '%s'): %s\n"
                        "        Attempting hard-link recovery...\n",
                        abs_path, canonical, strerror(errno));
                /*
                 * Recovery: attempt to hard-link the duplicate path back to
                 * the canonical file so the user's data is not permanently
                 * lost.  This is best-effort only.
                 */
                if (link(canonical, abs_path) != 0) {
                    fprintf(stderr,
                            "[CRITICAL] Recovery hard-link failed for '%s': %s\n"
                            "           '%s' may be lost – verify manually!\n",
                            abs_path, strerror(errno), abs_path);
                }
                return 0;
            }
        }

        g_state.bytes_saved += (long long)sb->st_size;
        g_state.files_deduped++;

    } else {
        /*
         * Unique content – register this file as the canonical copy.
         * Subsequent files with the same hash will be symlinked here.
         */
        if (!hm_put(&g_state.hash_map, cur_hash, abs_path)) {
            fputs("[ERROR] Out of memory (hash_map canonical insert)\n", stderr);
            return DEDUP_ABORT;
        }
    }

    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════════
 *  dedup_run – public entry point
 * ═══════════════════════════════════════════════════════════════════════════ */

int dedup_run(const char *directory, bool dry_run)
{
    memset(&g_state, 0, sizeof g_state);
    g_state.dry_run = dry_run;

    if (!hm_init(&g_state.size_map, HT_INITIAL_CAP) ||
        !hm_init(&g_state.hash_map, HT_INITIAL_CAP)) {
        fputs("[ERROR] Failed to initialise hash tables – out of memory\n", stderr);
        hm_free(&g_state.size_map);
        hm_free(&g_state.hash_map);
        return -1;
    }

    /*
     * Resolve the target directory to an absolute path.
     * When nftw(3) receives an absolute root path, every fpath it passes to
     * the callback is also absolute – eliminating ambiguity in the symlink
     * targets we create.
     */
    char abs_dir[PATH_MAX];
    if (!realpath(directory, abs_dir)) {
        fprintf(stderr, "[ERROR] Cannot resolve directory '%s': %s\n",
                directory, strerror(errno));
        hm_free(&g_state.size_map);
        hm_free(&g_state.hash_map);
        return -1;
    }

    /*
     * nftw flags:
     *   FTW_PHYS  – use lstat(2), never follow symbolic links.  Without this
     *               flag, following a symlink cycle would hang the walk and
     *               we could accidentally hash symlink targets.
     *
     * Max open file descriptors: 256.  nftw will iterate (close/reopen dirs)
     * when the tree depth exceeds this limit, trading speed for fd safety.
     */
    int rc = nftw(abs_dir, nftw_cb, 256, FTW_PHYS);

    /* ── Summary report ─────────────────────────────────────────────────── */
    long long saved = g_state.bytes_saved;
    double    disp;
    const char *unit;

    if      (saved >= (1LL << 30)) { disp = (double)saved / (double)(1 << 30); unit = "GiB"; }
    else if (saved >= (1LL << 20)) { disp = (double)saved / (double)(1 << 20); unit = "MiB"; }
    else if (saved >= (1LL << 10)) { disp = (double)saved / (double)(1 << 10); unit = "KiB"; }
    else                           { disp = (double)saved;                      unit = "B";   }

    printf("========================================\n"
           "Scan complete%s\n"
           "  Directory   : %s\n"
           "  Scanned     : %zu file(s)\n"
           "  Duplicates  : %zu file(s)\n"
           "  Space %-9s %.2f %s\n"
           "========================================\n",
           dry_run ? " [DRY RUN – no changes made]" : "",
           abs_dir,
           g_state.files_scanned,
           g_state.files_deduped,
           dry_run ? "saveable:" : "saved:",
           disp, unit);

    hm_free(&g_state.size_map);
    hm_free(&g_state.hash_map);

    return (rc == 0) ? 0 : -1;
}
