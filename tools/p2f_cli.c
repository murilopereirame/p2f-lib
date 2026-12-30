/*
 * Command-line client and test tool for p2f-lib.
 *   p2f-cli <base_url> <token> <remote_path> <local_dir> [--abort-at N]
 *           [--abort-preparing] [--prepare-timeout ms] [--ls] [--ca file.pem]
 *           [--dns ip[:port]] [--no-repair]   (IPv6: [::1]:53)
 *           [--connections N] [--idle ms]
 *           [--mounts]     list the mounts; the remote path of a file in one
 *                          is mount://<name>/<path>
 *           [--pieces N]   read the file with p2f_file_fetch, N pieces per
 *                          request, last ones first, into local_dir/pieces.out
 * With a repair, it prints "repaired N pieces" (the tests read this).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "p2f.h"

static long long abort_at = -1;
static int abort_preparing;
static int saw_preparing;
static unsigned repaired, verified;

static int on_progress(const p2f_progress *p, void *user)
{
    (void)user;
    if (p->preparing) {
        if (!saw_preparing)
            fprintf(stderr, "preparing on the server...\n");
        saw_preparing = 1;
        fprintf(stderr, "\rpreparing %llu/%llu   ",
                (unsigned long long)p->prepare_done,
                (unsigned long long)p->prepare_total);
        return abort_preparing;
    }
    if (p->repair_phase == P2F_REPAIR_VERIFYING) {
        verified = p->repair_done;
        fprintf(stderr, "\rchecking pieces %u/%u   ", p->repair_done, p->repair_total);
        return 0;
    }
    if (p->repair_phase == P2F_REPAIR_FETCHING) {
        repaired = p->repair_done;
        fprintf(stderr, "\rrepairing %u/%u pieces   ", p->repair_done, p->repair_total);
        return 0;
    }
    fprintf(stderr, "\r%6.2f%%  %llu/%llu  file %d/%d   ",
            p->bytes_total ? 100.0 * (double)p->bytes_done / (double)p->bytes_total : 0.0,
            (unsigned long long)p->bytes_done,
            (unsigned long long)p->bytes_total, p->files_done, p->files_total);
    return abort_at >= 0 && (long long)p->bytes_done >= abort_at;
}

/* Every piece, in groups of n from the end to the start, with retries. */
static int read_pieces(p2f_client *c, const char *remote, const char *dir, size_t n)
{
    p2f_download_opts o = { on_progress, NULL, 1, 5000, 0, 0, 0 };
    p2f_file *f = NULL;
    uint8_t **bufs = calloc(n, sizeof(*bufs));
    char path[1100];
    FILE *out = NULL;
    size_t i, end, first, piece, tries = 0;
    int rc = p2f_file_open(c, remote, &o, &f);

    snprintf(path, sizeof(path), "%s/pieces.out", dir);
    if (rc == P2F_OK && !(out = fopen(path, "wb")))
        rc = P2F_ERR_IO;
    piece = rc == P2F_OK ? (size_t)p2f_file_piece_size(f) : 0;
    for (i = 0; rc == P2F_OK && i < n; i++)
        if (!(bufs[i] = malloc(piece)))
            rc = P2F_ERR_NOMEM;
    for (end = rc == P2F_OK ? p2f_file_piece_count(f) : 0; rc == P2F_OK && end > 0; end = first) {
        first = end > n ? end - n : 0;
        while ((rc = p2f_file_fetch(c, f, first, end - first, bufs, 5000, NULL, NULL)) != P2F_OK &&
               p2f_is_retryable(rc) && tries++ < 5)
            printf("again: %s\n", p2f_last_error(c));
        for (i = first; rc == P2F_OK && i < end; i++) {
            long long at = (long long)i * (long long)piece;
            size_t len = p2f_file_size(f) - at < (long long)piece ? (size_t)(p2f_file_size(f) - at) : piece;
            fseek(out, (long)at, SEEK_SET);
            if (fwrite(bufs[i - first], 1, len, out) != len)
                rc = P2F_ERR_IO;
        }
    }
    if (out)
        fclose(out);
    for (i = 0; i < n; i++)
        free(bufs[i]);
    free(bufs);
    p2f_file_close(f);
    return rc;
}

static void print_log(void *user, const char *line)
{
    (void)user;
    printf("log: %s\n", line);
}

int main(int argc, char **argv)
{
    p2f_client *c;
    p2f_download_opts o = { on_progress, NULL, 1, 5000, 0, 0, 0 };
    char local[1024];
    const char *ca = NULL;
    int rc, i, ls = 0, mounts = 0, pieces = 0, log = 0;

    if (argc < 5) {
        fprintf(stderr, "usage: %s <base_url> <token> <remote> <local_dir>"
                        " [--abort-at N] [--abort-preparing] [--prepare-timeout ms]"
                        " [--ls] [--ca file.pem] [--dns ip[:port]]"
                        " [--no-repair] [--connections N] [--mounts] [--pieces N] [--log]\n", argv[0]);
        return 2;
    }
    for (i = 5; i < argc; i++) {
        if (strcmp(argv[i], "--abort-at") == 0 && i + 1 < argc)
            abort_at = atoll(argv[++i]);
        else if (strcmp(argv[i], "--abort-preparing") == 0)
            abort_preparing = 1;
        else if (strcmp(argv[i], "--prepare-timeout") == 0 && i + 1 < argc)
            o.prepare_timeout_ms = atoi(argv[++i]);
        else if (strcmp(argv[i], "--ls") == 0)
            ls = 1;
        else if (strcmp(argv[i], "--mounts") == 0)
            mounts = 1;
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc)
            ca = argv[++i];
        else if (strcmp(argv[i], "--dns") == 0 && i + 1 < argc)
            p2f_set_dns_server(argv[++i]);
        else if (strcmp(argv[i], "--no-repair") == 0)
            o.no_repair = 1;
        else if (strcmp(argv[i], "--connections") == 0 && i + 1 < argc)
            o.connections = atoi(argv[++i]);
        else if (strcmp(argv[i], "--idle") == 0 && i + 1 < argc)
            o.idle_timeout_ms = atoi(argv[++i]);
        else if (strcmp(argv[i], "--pieces") == 0 && i + 1 < argc)
            pieces = atoi(argv[++i]);
        else if (strcmp(argv[i], "--log") == 0)
            log = 1;
    }
    if (p2f_client_new(&c, argv[1], argv[2], 5000) != P2F_OK) {
        fprintf(stderr, "bad base url\n");
        return 2;
    }
    if (log)
        p2f_client_set_log(c, print_log, NULL);
    if (ca)
        p2f_client_set_ca_file(c, ca);
    if (mounts) {
        p2f_mount *m;
        size_t n, k;
        rc = p2f_mounts(c, &m, &n);
        if (rc == P2F_OK) {
            for (k = 0; k < n; k++)
                printf("%s\t%s\t%s%s\n", m[k].name, m[k].path, m[k].is_default ? "default " : "",
                       m[k].is_start ? "start" : "");
            p2f_mounts_free(m, n);
        }
    } else if (ls) {
        p2f_entry *e;
        size_t n, k;
        rc = p2f_list(c, argv[3], &e, &n);
        if (rc == P2F_OK) {
            for (k = 0; k < n; k++)
                printf("%s\t%lld\t%s\n", e[k].is_dir ? "dir " : "file",
                       (long long)e[k].size, e[k].name);
            p2f_entries_free(e, n);
        }
    } else if (pieces > 0) {
        rc = read_pieces(c, argv[3], argv[4], (size_t)pieces);
    } else {
        rc = p2f_download_path(c, argv[3], argv[4], &o, local, sizeof(local));
        fprintf(stderr, "\n");
        if (verified)
            printf("checked %u pieces\n", verified);
        if (repaired)
            printf("repaired %u pieces\n", repaired);
        if (rc == P2F_OK)
            printf("saved to %s\n", local);
    }
    if (rc != P2F_OK)
        printf("error %d: %s\n", rc, p2f_last_error(c));
    p2f_client_free(c);
    return rc == P2F_OK ? 0 : 1;
}
