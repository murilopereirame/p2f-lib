/*
 * The resumable download of a file or a folder.
 *
 *   - Each file goes to the same local path every time.
 *   - A stopped copy keeps its bytes. The next try asks the webseed for
 *     the ciphertext from that offset (HTTP Range) and appends the rest.
 *     CTR is seekable, so the resume is byte-exact.
 *   - A finished file is checked against the server's plaintext SHA-256.
 *     A file that fails it is repaired: each piece is checked against the
 *     torrent's piece hashes and only the bad ones are fetched again (see
 *     heal_file). A full-size file on disk is checked the same way before
 *     it is skipped.
 */
/* 64-bit file offsets on 32-bit targets (Android armeabi-v7a). */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cJSON.h"
#include "p2f_internal.h"

#include "mbedtls/base64.h"
#include "mbedtls/sha256.h"

#define BLOCK_LEN 16
#define IO_BUF (256 * 1024)
#define PARALLEL_MIN (4 * 1024 * 1024)  /* a smaller rest uses one connection */
#define MAX_PIECE (64 * 1024 * 1024)  /* the server uses up to 8 MiB */

typedef struct {
    char *remote;    /* path on the server */
    char *relative;  /* path under the local target; "" for a single file */
    int64_t size;
} remote_file;

typedef struct {
    remote_file *items;
    size_t len, cap;
} file_list;

/* ---- Small helpers ---------------------------------------------------- */

static char *join(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    char *s;
    if (la == 0)
        return strdup(b);
    if (lb == 0)
        return strdup(a);
    s = malloc(la + lb + 2);
    if (!s)
        return NULL;
    memcpy(s, a, la);
    s[la] = '/';
    memcpy(s + la + 1, b, lb + 1);
    return s;
}

static const char *base_name(const char *p)
{
    const char *s = strrchr(p, '/');
    return s ? s + 1 : p;
}

static int mkdir_p(const char *path)
{
    char tmp[1024];
    size_t i, n = strlen(path);
    if (n == 0 || n >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, n + 1);
    for (i = 1; i <= n; i++) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char saved = tmp[i];
            tmp[i] = '\0';
            if (mkdir(tmp, 0777) != 0 && errno != EEXIST)
                return -1;
            tmp[i] = saved;
        }
    }
    return 0;
}

static int mkdir_parent(const char *file)
{
    char tmp[1024];
    char *slash;
    if (strlen(file) >= sizeof(tmp))
        return -1;
    strcpy(tmp, file);
    slash = strrchr(tmp, '/');
    if (!slash || slash == tmp)
        return 0;
    *slash = '\0';
    return mkdir_p(tmp);
}

static int64_t local_size(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 ? (int64_t)st.st_size : 0;
}

static int list_push(file_list *l, const char *remote, const char *relative,
                     int64_t size)
{
    if (l->len == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 16;
        remote_file *n = realloc(l->items, cap * sizeof(*n));
        if (!n)
            return P2F_ERR_NOMEM;
        l->items = n;
        l->cap = cap;
    }
    l->items[l->len].remote = strdup(remote);
    l->items[l->len].relative = strdup(relative);
    l->items[l->len].size = size;
    if (!l->items[l->len].remote || !l->items[l->len].relative)
        return P2F_ERR_NOMEM;
    l->len++;
    return P2F_OK;
}

static void list_free(file_list *l)
{
    size_t i;
    for (i = 0; i < l->len; i++) {
        free(l->items[i].remote);
        free(l->items[i].relative);
    }
    free(l->items);
}

static void to_hex(const unsigned char *in, size_t n, char *out)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) {
        out[i * 2] = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 15];
    }
    out[n * 2] = '\0';
}

static int file_sha256(const char *path, char hex[65])
{
    unsigned char digest[32];
    mbedtls_sha256_context sha;
    unsigned char *buf;
    FILE *f;
    size_t n;

    f = fopen(path, "rb");
    if (!f)
        return P2F_ERR_IO;
    buf = malloc(IO_BUF);
    if (!buf) {
        fclose(f);
        return P2F_ERR_NOMEM;
    }
    mbedtls_sha256_init(&sha);
    mbedtls_sha256_starts(&sha, 0);
    while ((n = fread(buf, 1, IO_BUF, f)) > 0)
        mbedtls_sha256_update(&sha, buf, n);
    mbedtls_sha256_finish(&sha, digest);
    mbedtls_sha256_free(&sha);
    free(buf);
    if (ferror(f)) {
        fclose(f);
        return P2F_ERR_IO;
    }
    fclose(f);
    to_hex(digest, 32, hex);
    return P2F_OK;
}

/* ---- Remote enumeration ----------------------------------------------- */

static int collect(p2f_client *c, const char *remote_dir, const char *base,
                   file_list *out, int depth)
{
    p2f_entry *e = NULL;
    size_t n = 0, i;
    int rc;

    if (depth > 64)
        return p2f_fail(c, P2F_ERR_PROTO, "folder tree too deep");
    rc = p2f_list(c, remote_dir, &e, &n);
    if (rc != P2F_OK)
        return rc;
    for (i = 0; i < n && rc == P2F_OK; i++) {
        char *remote = join(remote_dir, e[i].name);
        char *relative = join(base, e[i].name);
        if (!remote || !relative)
            rc = P2F_ERR_NOMEM;
        else if (e[i].is_dir)
            rc = collect(c, remote, relative, out, depth + 1);
        else
            rc = list_push(out, remote, relative, e[i].size < 0 ? 0 : e[i].size);
        free(remote);
        free(relative);
    }
    p2f_entries_free(e, n);
    return rc;
}

/*
 * A folder -> every file under it. A file -> one entry. The server answers
 * /api/list on a file with 400 (or 404), which is how the two differ.
 */
static int enumerate(p2f_client *c, const char *remote, file_list *out,
                     int *is_dir)
{
    p2f_entry *e = NULL;
    size_t n = 0, i;
    char parent[1024];
    const char *name;
    int rc;

    rc = collect(c, remote, "", out, 0);
    if (rc == P2F_OK) {
        *is_dir = 1;
        return P2F_OK;
    }
    if (rc != P2F_ERR_HTTP || (c->last_status != 400 && c->last_status != 404))
        return rc;

    /* A single file. Its size comes from the parent listing. */
    *is_dir = 0;
    name = base_name(remote);
    if ((size_t)(name - remote) >= sizeof(parent))
        return P2F_ERR_ARG;
    memcpy(parent, remote, (size_t)(name - remote));
    parent[name - remote] = '\0';
    if (parent[0] && parent[strlen(parent) - 1] == '/')
        parent[strlen(parent) - 1] = '\0';

    rc = p2f_list(c, parent, &e, &n);
    if (rc != P2F_OK)
        return rc;
    rc = p2f_fail(c, P2F_ERR_NOTFOUND, "remote path not found: %s", remote);
    for (i = 0; i < n; i++) {
        if (!e[i].is_dir && strcmp(e[i].name, name) == 0) {
            rc = list_push(out, remote, "", e[i].size < 0 ? 0 : e[i].size);
            break;
        }
    }
    p2f_entries_free(e, n);
    return rc;
}

/* ---- Per-file metadata ------------------------------------------------ */

typedef struct {
    const p2f_download_opts *opts;
    p2f_progress prog;
} run_state;

static int report(run_state *s)
{
    if (s->opts->on_progress)
        return s->opts->on_progress(&s->prog, s->opts->user);
    return 0;
}

typedef struct {
    int64_t length;
    char wrapped[256];
    char sha256[65];
    char *torrent_b64;  /* the .torrent, Base64; NULL if the server sent none */
} file_meta;

/*
 * The server answers /api/torrent only when it has read and hashed the
 * whole file. The first time, a large file takes minutes. The request asks
 * with async=1: a new server then answers 202 ("preparing") at once, with
 * its progress, and we ask again. An old server keeps the request open; the
 * long timeout covers that, and a timeout is retried (the server keeps
 * hashing and caches the result).
 */
#define META_REQUEST_TIMEOUT_MS 120000

/* Wait ms, in small steps, so that a stop request is seen. */
static int wait_or_stop(run_state *s, int ms)
{
    while (ms > 0) {
        int step = ms > 200 ? 200 : ms;
        p2f_platform_sleep_ms(step);
        ms -= step;
        if (report(s))
            return 1;
    }
    return 0;
}

static int parse_meta(p2f_client *c, const char *remote, const char *body,
                      file_meta *m)
{
    const cJSON *len, *wrap, *sha, *tor;
    cJSON *j = cJSON_Parse(body);

    len = cJSON_GetObjectItemCaseSensitive(j, "length");
    wrap = cJSON_GetObjectItemCaseSensitive(j, "encKeyWrapped");
    sha = cJSON_GetObjectItemCaseSensitive(j, "plainSha256");
    if (!cJSON_IsNumber(len) || !cJSON_IsString(wrap) ||
        strlen(wrap->valuestring) >= sizeof(m->wrapped)) {
        cJSON_Delete(j);
        return p2f_fail(c, P2F_ERR_PROTO, "bad torrent metadata for %s", remote);
    }
    m->length = (int64_t)len->valuedouble;
    strcpy(m->wrapped, wrap->valuestring);
    m->sha256[0] = '\0';
    if (cJSON_IsString(sha) && strlen(sha->valuestring) == 64)
        strcpy(m->sha256, sha->valuestring);
    tor = cJSON_GetObjectItemCaseSensitive(j, "torrentBase64");
    free(m->torrent_b64);
    m->torrent_b64 = NULL;
    if (cJSON_IsString(tor) && tor->valuestring[0])
        m->torrent_b64 = strdup(tor->valuestring);  /* NULL: no repair */
    cJSON_Delete(j);
    return P2F_OK;
}

static int fetch_meta(p2f_client *c, const char *remote, const char *ck,
                      file_meta *m, run_state *s)
{
    char *query, *ck_enc, *pq, *body = NULL;
    int rc, status, retry_after, fails = 0;
    int timeout = c->timeout_ms > META_REQUEST_TIMEOUT_MS
                      ? c->timeout_ms : META_REQUEST_TIMEOUT_MS;
    uint64_t t0 = p2f_platform_now_ms();
    int limit = s->opts->prepare_timeout_ms;

    query = p2f_remote_query("/api/torrent", remote);
    ck_enc = p2f_urlencode(ck);
    pq = (query && ck_enc) ? malloc(strlen(query) + strlen(ck_enc) + 16) : NULL;
    if (pq)
        sprintf(pq, "%s&ck=%s&async=1", query, ck_enc);
    free(query);
    free(ck_enc);
    if (!pq)
        return P2F_ERR_NOMEM;

    for (;;) {
        cJSON *j;
        const cJSON *err, *done, *total;
        int from_p2f, delay;

        c->last_status = 0;
        rc = p2f_get_raw(c, pq, timeout, &status, &body, &retry_after);
        if (rc != P2F_OK && rc != P2F_ERR_NET)
            break;
        if (rc == P2F_OK && status >= 200 && status <= 299 && status != 202) {
            rc = parse_meta(c, remote, body, m);
            break;
        }

        /* Not ready, or a failure. Is it worth another try? */
        j = (rc == P2F_OK) ? cJSON_Parse(body) : NULL;
        err = cJSON_GetObjectItemCaseSensitive(j, "error");
        from_p2f = cJSON_IsString(err) ||
                   cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(j, "preparing"));
        if (status == 202) {
            fails = 0;
            done = cJSON_GetObjectItemCaseSensitive(j, "bytesDone");
            total = cJSON_GetObjectItemCaseSensitive(j, "bytesTotal");
            s->prog.preparing = 1;
            s->prog.prepare_done = cJSON_IsNumber(done) ? (uint64_t)done->valuedouble : 0;
            s->prog.prepare_total = cJSON_IsNumber(total) ? (uint64_t)total->valuedouble : 0;
            delay = p2f_retry_delay_ms(202, 1, 1, retry_after);
        } else {
            fails++;
            delay = p2f_retry_delay_ms(rc == P2F_OK ? status : 0, from_p2f,
                                       fails, retry_after);
            if (delay < 0) {
                c->last_status = status;
                if (status == 404)
                    rc = p2f_fail(c, P2F_ERR_NOTFOUND, "HTTP 404: %s",
                                  cJSON_IsString(err) ? err->valuestring
                                                      : "not found");
                else if (cJSON_IsString(err))
                    rc = p2f_fail(c, P2F_ERR_HTTP, "HTTP %d: %s", status,
                                  err->valuestring);
                else
                    rc = p2f_fail(c, P2F_ERR_HTTP, "HTTP %d", status);
                cJSON_Delete(j);
                break;
            }
            s->prog.preparing = 1;
        }
        cJSON_Delete(j);
        free(body);
        body = NULL;

        if (limit > 0 && p2f_platform_now_ms() - t0 + (uint64_t)delay > (uint64_t)limit) {
            rc = p2f_fail(c, P2F_ERR_NET,
                          "the server is still preparing %s (gave up after %d s)",
                          remote, limit / 1000);
            break;
        }
        if (report(s) || wait_or_stop(s, delay)) {
            rc = P2F_ERR_ABORT;
            break;
        }
    }
    free(body);
    free(pq);
    s->prog.preparing = 0;
    s->prog.prepare_done = s->prog.prepare_total = 0;
    return rc;
}

/*
 * The piece layout of the torrent in m. *torrent holds the bytes that *t
 * points into; the caller frees it. On an error nothing is left to free.
 */
static int load_layout(p2f_client *c, const file_meta *m, const char *remote,
                       uint8_t **torrent, p2f_torrent_layout *t)
{
    const unsigned char *b64 = (const unsigned char *)m->torrent_b64;
    size_t slen, len = 0;
    int rc = P2F_OK;

    *torrent = NULL;
    if (!b64)
        return p2f_fail(c, P2F_ERR_PROTO, "the server sent no torrent for %s", remote);
    slen = strlen(m->torrent_b64);
    mbedtls_base64_decode(NULL, 0, &len, b64, slen);
    *torrent = malloc(len ? len : 1);
    if (!*torrent)
        return P2F_ERR_NOMEM;
    if (mbedtls_base64_decode(*torrent, len, &len, b64, slen) != 0)
        rc = p2f_fail(c, P2F_ERR_PROTO, "bad torrent for %s", remote);
    else if (p2f_torrent_parse(*torrent, len, t) != P2F_OK || t->length != m->length ||
             t->piece_length > MAX_PIECE)
        rc = p2f_fail(c, P2F_ERR_PROTO, "the torrent of %s cannot be used", remote);
    if (rc != P2F_OK) {
        free(*torrent);
        *torrent = NULL;
    }
    return rc;
}

/* ---- Repair ----------------------------------------------------------- */

#define REPAIR_TRIES 4                       /* per piece */

/*
 * /api/raw answered with an error status. Keep the status and the reason,
 * close h, and return P2F_ERR_NET if asking again can help (the policy is
 * p2f_retry_delay_ms), else P2F_ERR_HTTP.
 */
int p2f_raw_refused(p2f_client *c, p2f_http *h, const char *what)
{
    char body[2048];
    size_t used = 0;
    int status = h->status, rc;
    const cJSON *err;
    cJSON *j;

    while (used < sizeof(body) - 1) {
        ssize_t n = p2f_http_read(h, body + used, sizeof(body) - 1 - used);
        if (n <= 0)
            break;
        used += (size_t)n;
    }
    body[used] = '\0';
    p2f_http_close(h);

    j = cJSON_Parse(body);
    err = cJSON_GetObjectItemCaseSensitive(j, "error");
    rc = p2f_retry_delay_ms(status, cJSON_IsString(err), 1, 0) >= 0 ? P2F_ERR_NET
                                                                  : P2F_ERR_HTTP;
    c->last_status = status;
    if (cJSON_IsString(err))
        p2f_fail(c, rc, "%s HTTP %d: %s", what, status, err->valuestring);
    else  /* say who it was, to find it */
        p2f_fail(c, rc, "%s HTTP %d, not from peer-to-file itself but from %s (%s)", what, status,
                 c->peer, c->server[0] ? c->server : "no server name");
    cJSON_Delete(j);
    return rc;
}

static void set_repair(run_state *s, int phase, uint32_t done, uint32_t total)
{
    s->prog.repair_phase = phase;
    s->prog.repair_done = done;
    s->prog.repair_total = total;
}

/*
 * Fetch the ciphertext of one piece into buf with a range request on h, and
 * check it against its hash. Network errors and bad data are tried again.
 */
static int fetch_piece(p2f_client *c, p2f_http *h, const char *pq,
                       const p2f_torrent_layout *t, size_t index, uint8_t *buf,
                       run_state *s)
{
    int64_t start;
    size_t size;
    int attempt, rc = P2F_ERR_NET;

    p2f_torrent_piece(t, index, &start, &size);
    for (attempt = 0; attempt < REPAIR_TRIES; attempt++) {
        size_t got = 0;
        int status;

        if (attempt > 0 && wait_or_stop(s, 1000 << (attempt - 1)))
            return P2F_ERR_ABORT;
        c->last_status = 0;
        rc = p2f_http_next(c, pq, start, start + (int64_t)size - 1, h);
        if (rc == P2F_ERR_NET)
            continue;
        if (rc != P2F_OK)
            return rc;
        status = h->status;
        /* 206, or a 200 with the whole file when the piece starts at 0. */
        if (status != 206 && !(status == 200 && start == 0)) {
            rc = p2f_raw_refused(c, h, "a range request got");
            if (rc == P2F_ERR_NET)
                continue;
            return rc;
        }
        while (got < size) {
            ssize_t n = p2f_http_read(h, buf + got, size - got);
            if (n <= 0)
                break;
            got += (size_t)n;
            if (report(s)) {
                p2f_http_close(h);
                return P2F_ERR_ABORT;
            }
        }
        if (got < size || status != 206)
            p2f_http_close(h);
        if (got == size && p2f_piece_matches(t, index, buf, size))
            return P2F_OK;
        rc = got == size
                 ? p2f_fail(c, P2F_ERR_CHECKSUM, "piece %lu of %s failed its hash",
                            (unsigned long)index, pq)
                 : p2f_fail(c, P2F_ERR_NET, "piece %lu: connection lost",
                            (unsigned long)index);
    }
    return rc;
}

/*
 * Heal a local file in place: check every piece against the torrent and
 * fetch only the missing or damaged ones. Data that fails its hash is never
 * written. The file ends at exactly the right length. *fixed receives the
 * number of pieces fetched again.
 */
static int heal_file(p2f_client *c, const remote_file *file, const char *local,
                     const file_meta *m, const uint8_t key[32],
                     const uint8_t iv[16], run_state *s, size_t *fixed)
{
    uint8_t *torrent = NULL, *buf = NULL;
    size_t i, nbad = 0, *bad = NULL;
    p2f_torrent_layout t;
    FILE *f = NULL;
    char *pq = NULL;
    p2f_http h;
    int64_t have;
    int rc;

    *fixed = 0;
    p2f_http_init(&h, s->opts->idle_timeout_ms > 0 ? s->opts->idle_timeout_ms : 60000, NULL);
    rc = load_layout(c, m, file->remote, &torrent, &t);
    if (rc != P2F_OK)
        return rc;

    buf = malloc((size_t)t.piece_length);
    bad = malloc((t.piece_count ? t.piece_count : 1) * sizeof(*bad));
    if (!buf || !bad) {
        rc = P2F_ERR_NOMEM;
        goto out;
    }
    f = fopen(local, "r+b");
    if (!f)
        f = fopen(local, "w+b");
    if (!f) {
        rc = p2f_fail(c, P2F_ERR_IO, "cannot open %s (errno %d)", local, errno);
        goto out;
    }
    have = local_size(local);

    /* 1. Which pieces are wrong? Encrypt each again and check its hash. */
    set_repair(s, P2F_REPAIR_VERIFYING, 0, (uint32_t)t.piece_count);
    if (report(s)) {
        rc = P2F_ERR_ABORT;
        goto out;
    }
    for (i = 0; i < t.piece_count; i++) {
        int64_t start;
        size_t size;
        int ok = 0;
        p2f_torrent_piece(&t, i, &start, &size);
        if (start + (int64_t)size <= have && fseeko(f, (off_t)start, SEEK_SET) == 0 &&
            fread(buf, 1, size, f) == size &&
            p2f_ctr_xor_at(key, iv, (uint64_t)start, buf, size) == P2F_OK)
            ok = p2f_piece_matches(&t, i, buf, size);
        if (!ok)
            bad[nbad++] = i;
        if ((i & 15) == 15 || i + 1 == t.piece_count) {
            s->prog.repair_done = (uint32_t)(i + 1);
            if (report(s)) {
                rc = P2F_ERR_ABORT;
                goto out;
            }
        }
    }

    /* 2. Fetch those again, check, decrypt, write in place. */
    if (nbad > 0) {
        pq = p2f_remote_query("/api/raw", file->remote);
        if (!pq) {
            rc = P2F_ERR_NOMEM;
            goto out;
        }
        set_repair(s, P2F_REPAIR_FETCHING, 0, (uint32_t)nbad);
        if (report(s)) {
            rc = P2F_ERR_ABORT;
            goto out;
        }
        for (i = 0; i < nbad; i++) {
            int64_t start;
            size_t size;
            p2f_torrent_piece(&t, bad[i], &start, &size);
            rc = fetch_piece(c, &h, pq, &t, bad[i], buf, s);
            if (rc != P2F_OK)
                goto out;
            p2f_ctr_xor_at(key, iv, (uint64_t)start, buf, size);
            if (fseeko(f, (off_t)start, SEEK_SET) != 0 || fwrite(buf, 1, size, f) != size) {
                rc = p2f_fail(c, P2F_ERR_IO, "write failed (disk full?)");
                goto out;
            }
            *fixed = i + 1;
            s->prog.repair_done = (uint32_t)(i + 1);
            if (report(s)) {
                rc = P2F_ERR_ABORT;
                goto out;
            }
        }
    }

    /* 3. Drop any bytes past the end (only then: it would touch the mtime). */
    if (fflush(f) != 0 ||
        (have != t.length && ftruncate(fileno(f), (off_t)t.length) != 0)) {
        rc = p2f_fail(c, P2F_ERR_IO, "cannot write %s (errno %d)", local, errno);
        goto out;
    }
    rc = P2F_OK;

out:
    p2f_http_close(&h);
    if (f && fclose(f) != 0 && rc == P2F_OK)
        rc = p2f_fail(c, P2F_ERR_IO, "close failed for %s", local);
    set_repair(s, P2F_REPAIR_NONE, 0, 0);
    if (buf) {
        memset(buf, 0, (size_t)t.piece_length);
        free(buf);
    }
    free(bad);
    free(torrent);
    free(pq);
    return rc;
}

/*
 * A local file at full size (or longer) is not known to be right: check it
 * and repair it. failed_sha: it already failed the SHA-256 check. P2F_OK
 * means it is right now. A stop or a network error keeps the bytes (the
 * next call checks again); any other failure removes the file.
 */
static int check_and_heal(p2f_client *c, const remote_file *file,
                          const char *local, const file_meta *m,
                          const uint8_t key[32], const uint8_t iv[16],
                          run_state *s, int failed_sha)
{
    int repair = !s->opts->no_repair && m->torrent_b64 != NULL;
    char got[65];
    int rc;

    if (repair) {
        size_t fixed = 0;
        rc = heal_file(c, file, local, m, key, iv, s, &fixed);
        if (rc == P2F_ERR_ABORT || rc == P2F_ERR_NET || rc == P2F_ERR_NOMEM)
            return rc;
        /* Every piece is right and the length too: the file is right. */
        if (rc == P2F_OK && fixed == 0 && !failed_sha)
            return P2F_OK;
        if (rc == P2F_OK) {
            rc = file_sha256(local, got);
            if (rc != P2F_OK)
                return p2f_fail(c, rc, "cannot read %s to verify", local);
            if (strcmp(got, m->sha256) == 0)
                return P2F_OK;
        }
    } else if (!failed_sha && local_size(local) == m->length) {
        rc = file_sha256(local, got);
        if (rc != P2F_OK)
            return p2f_fail(c, rc, "cannot read %s to verify", local);
        if (strcmp(got, m->sha256) == 0)
            return P2F_OK;
    }
    remove(local);
    return p2f_fail(c, P2F_ERR_CHECKSUM, "'%s' failed the checksum%s; it was removed",
                    file->remote, repair ? " and could not be repaired" : "");
}

/* ---- One file --------------------------------------------------------- */

/* The local file while its bytes arrive. */
typedef struct {
    p2f_client *c;
    run_state *s;
    const char *path;
    uint64_t base;    /* bytes of the files before this one */
    int64_t at;       /* the size of the file now */
    FILE *f;          /* opened by the first write */
    int append;
    int hashing;      /* sha has every byte up to `at` */
    mbedtls_sha256_context sha;
} local_file;

/* The next bytes go at start: the end of the file, or 0 for a new file. */
static void local_start(local_file *l, int64_t start, int append)
{
    l->at = start;
    l->append = append;
    /* Hash as it streams when the copy starts at zero; else re-read later. */
    l->hashing = start == 0;
    if (l->hashing) {
        mbedtls_sha256_init(&l->sha);
        mbedtls_sha256_starts(&l->sha, 0);
    }
}

static int local_write(void *user, const uint8_t *buf, size_t n)
{
    local_file *l = user;
    if (!l->f && !(l->f = fopen(l->path, l->append ? "ab" : "wb")))
        return p2f_fail(l->c, P2F_ERR_IO, "cannot open %s (errno %d)", l->path, errno);
    if (fwrite(buf, 1, n, l->f) != n)
        return p2f_fail(l->c, P2F_ERR_IO, "write failed (disk full?)");
    if (l->hashing)
        mbedtls_sha256_update(&l->sha, buf, n);
    l->at += (int64_t)n;
    return P2F_OK;
}

/* Close it. Return rc, or why closing failed if rc is P2F_OK. */
static int local_close(local_file *l, int rc)
{
    if (l->f && fclose(l->f) != 0 && rc == P2F_OK)
        rc = p2f_fail(l->c, P2F_ERR_IO, "close failed for %s", l->path);
    l->f = NULL;
    return rc;
}

static void local_drop_hash(local_file *l)
{
    if (l->hashing)
        mbedtls_sha256_free(&l->sha);
    l->hashing = 0;
}

typedef struct {
    local_file *file;
    uint64_t from;    /* bytes_done when it began */
} parallel_user;

static int parallel_write(void *user, const uint8_t *buf, size_t n)
{
    return local_write(((parallel_user *)user)->file, buf, n);
}

static int parallel_report(void *user, int64_t received)
{
    parallel_user *u = user;
    u->file->s->prog.bytes_done = u->from + (uint64_t)received;
    return report(u->file->s) ? P2F_ERR_ABORT : P2F_OK;
}

/* Fetch the rest of the file over several connections. P2F_PARALLEL_NO: go
 * on from l->at with one. */
static int fetch_parallel(local_file *l, const char *pq, int64_t length,
                          const uint8_t key[32], const uint8_t iv[16],
                          int connections, int idle)
{
    parallel_user u = { l, l->base + (uint64_t)l->at };
    p2f_parallel_job job = { pq, key, iv, l->at, length, connections, idle,
                             parallel_write, parallel_report, &u };
    return p2f_parallel_fetch(l->c, &job);
}

/* The same with one request. */
static int fetch_single(local_file *l, const char *pq, const uint8_t key[32],
                        const uint8_t iv[16], int idle)
{
    int64_t block_start = l->at - (l->at % BLOCK_LEN), drop = l->at - block_start;
    p2f_client *c = l->c;
    unsigned char *buf;
    p2f_http h;
    p2f_ctr ctr;
    int rc;

    c->last_status = 0;
    rc = p2f_http_get(c, pq, block_start, idle, &h);
    if (rc != P2F_OK)
        return rc;
    if (h.status < 200 || h.status > 299)
        return p2f_raw_refused(c, &h, "the download got");
    /* A range was asked for but the whole file came: start from zero. */
    if (block_start > 0 && h.status != 206) {
        block_start = drop = 0;
        local_drop_hash(l);
        rc = local_close(l, P2F_OK);
        if (rc != P2F_OK) {
            p2f_http_close(&h);
            return rc;
        }
        local_start(l, 0, 0);
    }

    if (p2f_ctr_init(&ctr, key, iv, (uint64_t)block_start / BLOCK_LEN) != P2F_OK) {
        p2f_http_close(&h);
        return p2f_fail(c, P2F_ERR_CRYPTO, "AES init failed");
    }
    buf = malloc(IO_BUF);
    if (!buf)
        rc = P2F_ERR_NOMEM;
    while (rc == P2F_OK) {
        ssize_t n = p2f_http_read(&h, buf, IO_BUF);
        unsigned char *out = buf;
        if (n == 0)
            break;
        if (n < 0) {
            rc = p2f_fail(c, P2F_ERR_NET, "connection lost or stalled");
            break;
        }
        p2f_ctr_update(&ctr, buf, (size_t)n);
        if (drop > 0) {
            int64_t d = drop < n ? drop : n;
            out += d;
            n -= (ssize_t)d;
            drop -= d;
        }
        if (n == 0)
            continue;
        rc = local_write(l, out, (size_t)n);
        if (rc == P2F_OK) {
            l->s->prog.bytes_done = l->base + (uint64_t)l->at;
            if (report(l->s))
                rc = P2F_ERR_ABORT;
        }
    }
    p2f_http_close(&h);
    p2f_ctr_free(&ctr);
    free(buf);
    return rc;
}

static int download_file_meta(p2f_client *c, const remote_file *file,
                              const char *local, p2f_keypair *kp,
                              const char *server_pub, uint64_t base,
                              run_state *s, file_meta *mp, uint8_t key[32],
                              uint8_t iv[16])
{
    p2f_resume_plan plan;
    local_file l;
    int64_t existing;
    int rc, idle, connections;
    char *pq;

    s->prog.current = file->remote;
    existing = local_size(local);

    rc = fetch_meta(c, file->remote, kp->pub_b64, mp, s);
    if (rc != P2F_OK)
        return rc;
    if (p2f_unwrap_transfer_key(kp, server_pub, mp->wrapped, key, iv) != P2F_OK)
        return p2f_fail(c, P2F_ERR_CRYPTO, "key unwrap failed for %s",
                        file->remote);

    /* Resume plan. */
    plan = p2f_plan_resume(existing, mp->length);
    /* Check a full-size copy before it is trusted (a bad disk write, a copy
     * cut and padded), and heal one that is too long instead of starting
     * over. */
    if (s->opts->verify && mp->sha256[0] && mp->length > 0 &&
        (plan.skip || (existing > mp->length && !s->opts->no_repair &&
                       mp->torrent_b64))) {
        rc = check_and_heal(c, file, local, mp, key, iv, s, 0);
        if (rc != P2F_OK)
            return rc;
        plan.skip = 1;
    }
    if (plan.skip) {
        struct stat st;
        /* An empty remote file: make sure the local file exists. */
        if (mp->length == 0 && stat(local, &st) != 0) {
            FILE *e = fopen(local, "wb");
            if (!e)
                return p2f_fail(c, P2F_ERR_IO, "cannot create %s", local);
            fclose(e);
        }
        s->prog.bytes_done = base + (uint64_t)mp->length;
        s->prog.files_done++;
        return report(s) ? P2F_ERR_ABORT : P2F_OK;
    }
    if (!plan.append && existing > 0)
        remove(local);  /* the local file is bad; start again */

    s->prog.bytes_done = base + (uint64_t)plan.start;
    if (report(s))
        return P2F_ERR_ABORT;

    pq = p2f_remote_query("/api/raw", file->remote);
    if (!pq)
        return P2F_ERR_NOMEM;
    idle = s->opts->idle_timeout_ms > 0 ? s->opts->idle_timeout_ms : 60000;
    connections = s->opts->connections > 0 ? s->opts->connections : P2F_DEFAULT_CONNECTIONS;
    memset(&l, 0, sizeof(l));
    l.c = c;
    l.s = s;
    l.path = local;
    l.base = base;
    local_start(&l, plan.start, plan.append);
    rc = P2F_PARALLEL_NO;
    if (connections > 1 && mp->length - plan.start >= PARALLEL_MIN)
        rc = fetch_parallel(&l, pq, mp->length, key, iv, connections, idle);
    if (rc == P2F_PARALLEL_NO)
        rc = fetch_single(&l, pq, key, iv, idle);
    free(pq);
    rc = local_close(&l, rc);
    if (rc != P2F_OK) {
        local_drop_hash(&l);
        if (rc == P2F_ERR_NET && l.at > plan.start)
            rc = P2F_ERR_SHORT;  /* the bytes so far are kept for a resume */
        return rc;
    }

    /* A short read means the link dropped. The next try resumes. */
    if (local_size(local) != mp->length) {
        local_drop_hash(&l);
        return p2f_fail(c, P2F_ERR_SHORT, "'%s' is short: %lld of %lld bytes",
                        file->remote, (long long)local_size(local),
                        (long long)mp->length);
    }

    if (s->opts->verify && mp->sha256[0]) {
        char got[65];
        if (l.hashing) {
            unsigned char digest[32];
            mbedtls_sha256_finish(&l.sha, digest);
            local_drop_hash(&l);
            to_hex(digest, 32, got);
        } else {
            rc = file_sha256(local, got);
            if (rc != P2F_OK)
                return p2f_fail(c, rc, "cannot read %s to verify", local);
        }
        if (strcmp(got, mp->sha256) != 0) {
            /* Wrong somewhere: fetch only the bad pieces again. */
            rc = check_and_heal(c, file, local, mp, key, iv, s, 1);
            if (rc != P2F_OK)
                return rc;
        }
    }
    local_drop_hash(&l);

    s->prog.bytes_done = base + (uint64_t)mp->length;
    s->prog.files_done++;
    return report(s) ? P2F_ERR_ABORT : P2F_OK;
}

static int download_file(p2f_client *c, const remote_file *file,
                         const char *local, p2f_keypair *kp,
                         const char *server_pub, uint64_t base, run_state *s)
{
    uint8_t key[32], iv[16];
    file_meta meta;
    int rc;

    memset(&meta, 0, sizeof(meta));
    rc = download_file_meta(c, file, local, kp, server_pub, base, s, &meta,
                            key, iv);
    memset(key, 0, sizeof(key));
    free(meta.torrent_b64);
    return rc;
}

/* ---- Public entry point ----------------------------------------------- */

static int fetch_server_key(p2f_client *c, char *out, size_t max)
{
    char *body = NULL;
    const cJSON *k;
    cJSON *j;
    int rc = p2f_get_json(c, "/api/info", &body);
    if (rc != P2F_OK)
        return rc;
    j = cJSON_Parse(body);
    free(body);
    k = cJSON_GetObjectItemCaseSensitive(j, "ecdhPublicKey");
    if (!cJSON_IsString(k) || strlen(k->valuestring) >= max) {
        cJSON_Delete(j);
        return p2f_fail(c, P2F_ERR_PROTO, "server info has no ECDH key");
    }
    strcpy(out, k->valuestring);
    cJSON_Delete(j);
    return P2F_OK;
}

int p2f_download_path(p2f_client *c, const char *remote, const char *local_dir,
                      const p2f_download_opts *opts, char *out_local,
                      size_t out_local_len)
{
    static const p2f_download_opts defaults = { NULL, NULL, 1, 60000, 0, 0, 0 };
    char server_pub[256];
    char remote_clean[1024];
    file_list files = { 0 };
    p2f_keypair kp;
    run_state s;
    char *target = NULL;
    uint64_t base = 0;
    size_t i, n;
    int rc, is_dir = 0;

    if (!c || !remote || !local_dir)
        return P2F_ERR_ARG;
    if (!opts)
        opts = &defaults;

    /* Drop leading and trailing slashes from the remote path. */
    while (*remote == '/')
        remote++;
    n = strlen(remote);
    while (n > 0 && remote[n - 1] == '/')
        n--;
    /* A whole mount is not one thing to save, as the shared root is not. */
    if (n <= p2f_mount_len(remote) || n >= sizeof(remote_clean))
        return p2f_fail(c, P2F_ERR_ARG, "bad remote path");
    memcpy(remote_clean, remote, n);
    remote_clean[n] = '\0';

    rc = fetch_server_key(c, server_pub, sizeof(server_pub));
    if (rc != P2F_OK)
        return rc;
    if (p2f_keypair_generate(&kp) != P2F_OK)
        return p2f_fail(c, P2F_ERR_CRYPTO, "key generation failed");

    rc = enumerate(c, remote_clean, &files, &is_dir);
    if (rc != P2F_OK)
        goto out;

    memset(&s, 0, sizeof(s));
    s.opts = opts;
    s.prog.files_total = (int)files.len;
    for (i = 0; i < files.len; i++)
        s.prog.bytes_total += (uint64_t)files.items[i].size;
    if (report(&s)) {
        rc = P2F_ERR_ABORT;
        goto out;
    }

    target = join(local_dir, base_name(remote_clean));
    if (!target) {
        rc = P2F_ERR_NOMEM;
        goto out;
    }
    if (out_local && out_local_len > 0)
        snprintf(out_local, out_local_len, "%s", target);
    if (mkdir_p(is_dir ? target : local_dir) != 0) {
        rc = p2f_fail(c, P2F_ERR_IO, "cannot create %s (errno %d)",
                      is_dir ? target : local_dir, errno);
        goto out;
    }

    for (i = 0; i < files.len; i++) {
        const remote_file *f = &files.items[i];
        char *local = f->relative[0] ? join(target, f->relative) : strdup(target);
        if (!local) {
            rc = P2F_ERR_NOMEM;
            break;
        }
        if (mkdir_parent(local) != 0) {
            rc = p2f_fail(c, P2F_ERR_IO, "cannot create folder for %s", local);
            free(local);
            break;
        }
        rc = download_file(c, f, local, &kp, server_pub, base, &s);
        free(local);
        if (rc != P2F_OK)
            break;
        base += (uint64_t)f->size;
    }

out:
    if (rc == P2F_ERR_ABORT)
        p2f_fail(c, rc, "stopped");
    free(target);
    list_free(&files);
    p2f_keypair_free(&kp);
    return rc;
}

/* ---- Reading a remote file piece by piece ------------------------------ */

struct p2f_file {
    char *raw_path;             /* "/api/raw?path=...", perhaps with &mount= */
    uint8_t key[32], iv[16];
    uint8_t *torrent;           /* the bytes that layout points into */
    p2f_torrent_layout layout;
};

int p2f_file_open(p2f_client *c, const char *remote,
                  const p2f_download_opts *opts, p2f_file **out)
{
    static const p2f_download_opts defaults = { NULL, NULL, 1, 60000, 0, 0, 0 };
    char server_pub[256];
    p2f_keypair kp;
    file_meta meta;
    run_state s;
    p2f_file *f;
    int rc;

    if (!c || !remote || !out)
        return P2F_ERR_ARG;
    *out = NULL;
    while (*remote == '/')
        remote++;
    if (!remote[p2f_mount_len(remote)])
        return p2f_fail(c, P2F_ERR_ARG, "bad remote path");

    rc = fetch_server_key(c, server_pub, sizeof(server_pub));
    if (rc != P2F_OK)
        return rc;
    if (p2f_keypair_generate(&kp) != P2F_OK)
        return p2f_fail(c, P2F_ERR_CRYPTO, "key generation failed");

    memset(&meta, 0, sizeof(meta));
    memset(&s, 0, sizeof(s));
    s.opts = opts ? opts : &defaults;
    s.prog.files_total = 1;
    s.prog.current = remote;

    f = calloc(1, sizeof(*f));
    if (f)
        f->raw_path = p2f_remote_query("/api/raw", remote);
    if (!f || !f->raw_path) {
        rc = P2F_ERR_NOMEM;
        goto out;
    }
    rc = fetch_meta(c, remote, kp.pub_b64, &meta, &s);
    if (rc != P2F_OK)
        goto out;
    if (p2f_unwrap_transfer_key(&kp, server_pub, meta.wrapped, f->key, f->iv) != P2F_OK) {
        rc = p2f_fail(c, P2F_ERR_CRYPTO, "key unwrap failed for %s", remote);
        goto out;
    }
    rc = load_layout(c, &meta, remote, &f->torrent, &f->layout);

out:
    if (rc == P2F_ERR_ABORT)
        p2f_fail(c, rc, "stopped");
    free(meta.torrent_b64);
    p2f_keypair_free(&kp);
    if (rc == P2F_OK)
        *out = f;
    else
        p2f_file_close(f);
    return rc;
}

void p2f_file_close(p2f_file *f)
{
    if (!f)
        return;
    free(f->raw_path);
    free(f->torrent);
    memset(f, 0, sizeof(*f));
    free(f);
}

int64_t p2f_file_size(const p2f_file *f) { return f->layout.length; }
int64_t p2f_file_piece_size(const p2f_file *f) { return f->layout.piece_length; }
size_t p2f_file_piece_count(const p2f_file *f) { return f->layout.piece_count; }

int p2f_file_fetch(p2f_client *c, const p2f_file *f, size_t first, size_t count,
                   uint8_t *const *bufs, int idle_timeout_ms,
                   p2f_piece_fn on_piece, void *user)
{
    const p2f_torrent_layout *t = &f->layout;
    int64_t start, last_start;
    size_t i, size;
    p2f_http h;
    int rc;

    if (count == 0 || first >= t->piece_count || count > t->piece_count - first)
        return p2f_fail(c, P2F_ERR_ARG, "no such piece");
    p2f_torrent_piece(t, first, &start, &size);
    p2f_torrent_piece(t, first + count - 1, &last_start, &size);

    c->last_status = 0;
    rc = p2f_http_get_range(c, f->raw_path, start, last_start + (int64_t)size - 1,
                            idle_timeout_ms > 0 ? idle_timeout_ms : 60000, &h);
    if (rc != P2F_OK)
        return rc;
    /* 206, or a 200 with the whole file when it starts at 0. */
    if (h.status != 206 && !(h.status == 200 && start == 0)) {
        rc = p2f_raw_refused(c, &h, "a range request got");
        /* The server had the file when it was opened. A 404 now can be a disk
         * or network folder that is away for a moment, so ask again. */
        return c->last_status == 404 ? P2F_ERR_NET : rc;
    }

    for (i = 0; i < count && rc == P2F_OK; i++) {
        size_t index = first + i, got = 0;
        p2f_torrent_piece(t, index, &start, &size);
        while (got < size && rc == P2F_OK) {
            size_t want = size - got > IO_BUF ? IO_BUF : size - got;
            ssize_t n = p2f_http_read(&h, bufs[i] + got, want);
            if (n <= 0) {
                rc = p2f_fail(c, P2F_ERR_NET, "connection lost or stalled");
                break;
            }
            got += (size_t)n;
            if (on_piece && on_piece(user, index, (size_t)n, 0))
                rc = P2F_ERR_ABORT;
        }
        if (rc != P2F_OK)
            break;
        if (!p2f_piece_matches(t, index, bufs[i], size))
            rc = p2f_fail(c, P2F_ERR_CHECKSUM, "piece %lu failed its hash",
                          (unsigned long)index);
        else if (p2f_ctr_xor_at(f->key, f->iv, (uint64_t)start, bufs[i], size) != P2F_OK)
            rc = p2f_fail(c, P2F_ERR_CRYPTO, "AES failed");
        else if (on_piece && on_piece(user, index, 0, 1) && i + 1 < count)
            rc = P2F_ERR_ABORT;
    }
    p2f_http_close(&h);
    if (rc == P2F_ERR_ABORT)
        p2f_fail(c, rc, "stopped");
    return rc;
}
