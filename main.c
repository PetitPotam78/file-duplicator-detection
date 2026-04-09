/*
 * main.c – Smart File Deduplicator entry point
 *
 * Usage:
 *   deduplicator [OPTIONS] <directory>
 *
 *   -n / --dry-run   Report duplicates without touching the filesystem.
 *   -h / --help      Print usage and exit.
 */

/* _GNU_SOURCE is injected by the Makefile via -D_GNU_SOURCE */

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <getopt.h>

#include "deduplicator.h"

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [OPTIONS] <directory>\n"
        "\n"
        "Recursively scan a directory and replace duplicate regular files\n"
        "with absolute symbolic links to the first (canonical) copy found.\n"
        "\n"
        "Options:\n"
        "  -n, --dry-run   Scan and report duplicates without modifying\n"
        "                  the filesystem.\n"
        "  -h, --help      Show this help and exit.\n"
        "\n"
        "Matching strategy:\n"
        "  1. Files with a unique size are never hashed (fast path).\n"
        "  2. SHA-256 is computed only when two files share the same size.\n"
        "  3. Confirmed duplicates are unlinked and replaced with a symlink\n"
        "     pointing to the canonical absolute path.\n"
        "\n"
        "Example:\n"
        "  %s --dry-run /home/user/photos\n"
        "  %s /var/backups/archive\n",
        prog, prog, prog);
}

int main(int argc, char *argv[])
{
    bool dry_run = false;

    static const struct option longopts[] = {
        { "dry-run", no_argument, NULL, 'n' },
        { "help",    no_argument, NULL, 'h' },
        { NULL,      0,           NULL,  0  }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "nh", longopts, NULL)) != -1) {
        switch (opt) {
        case 'n':
            dry_run = true;
            break;
        case 'h':
            usage(argv[0]);
            return EXIT_SUCCESS;
        default:
            usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (optind >= argc) {
        fputs("Error: no directory specified.\n\n", stderr);
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    /* Reject excess positional arguments */
    if (optind + 1 < argc) {
        fputs("Error: too many arguments – only one directory is accepted.\n\n",
              stderr);
        usage(argv[0]);
        return EXIT_FAILURE;
    }

    const char *directory = argv[optind];

    printf("Smart File Deduplicator\n"
           "  Target : %s\n"
           "  Mode   : %s\n\n",
           directory,
           dry_run ? "dry run (read-only, no changes)" :
                     "live (duplicates replaced with symlinks)");

    int rc = dedup_run(directory, dry_run);
    return (rc == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
