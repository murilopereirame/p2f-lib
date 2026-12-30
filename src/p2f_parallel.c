/*
 * One range of a remote file over several connections at the same time.
 *
 * The range is cut in chunks. Each worker thread has its own connection and
 * asks for one chunk after the other on it (HTTP keep-alive). The calling
 * thread takes the chunks in order and passes them on, so the file on disk
 * only ever grows at its end: a stopped download is resumed exactly as one
 * over a single connection, also by an older version.
 *
 * What is ahead of the writer waits in memory, in a ring of SLOTS_PER_CONN
 * buffers for each connection. A worker asks for about CHUNK_SECONDS of its
 * own speed at a time, so a slow connection does not hold the others up.
 *
 * A dropped connection gives its chunk back with the bytes it has, and
 * another worker goes on with it. A worker leaves after LEAVE_AFTER failures
 * in a row (a server or proxy can limit the connections of one client); the
 * download fails when the last one leaves.
 */
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "p2f_internal.h"

#define CHUNK_FIRST    (1024 * 1024)
#define CHUNK_MIN      (512 * 1024)
#define CHUNK_MAX      (4 * 1024 * 1024)
#define CHUNK_ALIGN    (64 * 1024)
#define CHUNK_SECONDS  1
#define SLOTS_PER_CONN 2
#define WRITE_MIN      (256 * 1024)
#define TICK_MS        100
#define LEAVE_AFTER    3
#define STUCK_MS       10000        /* the chunk that is needed next */
#define THREAD_STACK   (1024 * 1024)  /* TLS needs some */

typedef struct parallel parallel;

typedef struct {
    parallel *p;
    p2f_client *c;
    pthread_t th;
    p2f_flag stop;    /* ends a read that waits for the server */
    size_t want;      /* the size of its next chunk */
} worker;

typedef struct {
    int64_t off;
    size_t len;
    size_t got;       /* bytes that arrived, decrypted */
    size_t taken;     /* bytes that were passed on */
    worker *owner;    /* NULL: nobody fetches it now */
    uint8_t *buf;
} chunk;

struct parallel {
    const p2f_parallel_job *job;
    pthread_mutex_t lock;
    pthread_cond_t work;   /* for workers: a chunk to fetch, or quit */
    pthread_cond_t ready;  /* for the caller: bytes, or a worker left */

    chunk ring[P2F_MAX_CONNECTIONS * SLOTS_PER_CONN];
    size_t slots;
    size_t head, next;     /* chunks head..next-1 are in the ring */
    int64_t next_off;
    int64_t received;

    worker workers[P2F_MAX_CONNECTIONS];
    int alive, quit, no_ranges;
    int rc, status;        /* why the last worker left */
    int lost;              /* that ended the download */
    char err[512];
};

/* Wait on cond for at most ms. The clock is the one pthread uses by default. */
static void wait_ms(pthread_cond_t *cond, pthread_mutex_t *lock, int ms)
{
    struct timeval now;
    struct timespec until;
    gettimeofday(&now, NULL);
    until.tv_sec = now.tv_sec + ms / 1000;
    until.tv_nsec = (long)now.tv_usec * 1000L + (long)(ms % 1000) * 1000000L;
    if (until.tv_nsec >= 1000000000L) {
        until.tv_sec++;
        until.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(cond, lock, &until);
}

static chunk *at(parallel *p, size_t index) { return &p->ring[index % p->slots]; }

/* ---- Workers ----------------------------------------------------------- */

/* The next chunk for w: one that was given back, else a new one. Waits for
 * it. NULL: quit. */
static chunk *take_chunk(parallel *p, worker *w)
{
    chunk *k = NULL;
    size_t i;

    pthread_mutex_lock(&p->lock);
    while (!p->quit) {
        for (i = p->head; i < p->next && !k; i++)
            if (!at(p, i)->owner && at(p, i)->got < at(p, i)->len)
                k = at(p, i);
        if (!k && p->next_off < p->job->end && p->next - p->head < p->slots) {
            int64_t stop = (p->next_off + (int64_t)w->want) / CHUNK_ALIGN * CHUNK_ALIGN;
            k = at(p, p->next++);
            k->off = p->next_off;
            k->len = (size_t)((stop < p->job->end ? stop : p->job->end) - k->off);
            k->got = k->taken = 0;
            p->next_off += (int64_t)k->len;
        }
        if (k) {
            k->owner = w;
            break;
        }
        pthread_cond_wait(&p->work, &p->lock);
    }
    pthread_mutex_unlock(&p->lock);
    return k;
}

/*
 * Fetch what k still misses. The caller owns k. On P2F_OK it does not any
 * more: once a chunk is complete it can be written and its place in the ring
 * used again at any moment, so it must not be touched after that.
 */
static int fetch_chunk(parallel *p, worker *w, p2f_http *h, chunk *k)
{
    const p2f_parallel_job *job = p->job;
    int64_t from = k->off + (int64_t)k->got;
    const size_t len = k->len;
    size_t got = k->got;
    int rc;

    w->c->last_status = 0;
    rc = p2f_http_next(w->c, job->path_query, from, k->off + (int64_t)len - 1, h);
    if (rc != P2F_OK)
        return rc;
    if (h->status == 200) {
        pthread_mutex_lock(&p->lock);
        p->no_ranges = 1;
        pthread_mutex_unlock(&p->lock);
        p2f_http_close(h);
        return p2f_fail(w->c, P2F_ERR_PROTO, "the server sends only whole files");
    }
    if (h->status != 206)
        return p2f_raw_refused(w->c, h, "the download got");

    while (got < len) {
        ssize_t n = p2f_http_read(h, k->buf + got, len - got);
        if (n <= 0) {
            p2f_http_close(h);
            return p2f_fail(w->c, P2F_ERR_NET, "connection lost or stalled");
        }
        if (p2f_ctr_xor_at(job->key, job->iv, (uint64_t)k->off + got, k->buf + got,
                           (size_t)n) != P2F_OK) {
            p2f_http_close(h);
            return p2f_fail(w->c, P2F_ERR_CRYPTO, "AES failed");
        }
        got += (size_t)n;
        pthread_mutex_lock(&p->lock);
        k->got = got;
        p->received += n;
        if (k == at(p, p->head) && (got == len || got - k->taken >= WRITE_MIN))
            pthread_cond_signal(&p->ready);
        if (got == len)
            k->owner = NULL;
        pthread_mutex_unlock(&p->lock);
        if (got < len && p2f_flag_get(&w->stop)) {
            p2f_http_close(h);
            return p2f_fail(w->c, P2F_ERR_NET, "stopped");
        }
    }
    return P2F_OK;
}

static size_t next_size(size_t bytes, uint64_t ms)
{
    uint64_t n = (uint64_t)bytes * 1000 * CHUNK_SECONDS / (ms ? ms : 1);
    return n < CHUNK_MIN ? CHUNK_MIN : n > CHUNK_MAX ? CHUNK_MAX : (size_t)n;
}

static void *work(void *arg)
{
    worker *w = arg;
    parallel *p = w->p;
    int fails = 0, leave = 0, moved, rc = P2F_OK;
    p2f_http *h = malloc(sizeof(*h));
    chunk *k;

    if (h)
        p2f_http_init(h, p->job->idle_timeout_ms, &w->stop);
    else
        rc = p2f_fail(w->c, P2F_ERR_NOMEM, "out of memory");
    while (h && !leave && (k = take_chunk(p, w)) != NULL) {
        uint64_t began = p2f_platform_now_ms();
        size_t had = k->got, len = k->len;

        rc = fetch_chunk(p, w, h, k);
        if (rc == P2F_OK) {  /* k is not ours now */
            w->want = next_size(len - had, p2f_platform_now_ms() - began);
            fails = 0;
            continue;
        }

        pthread_mutex_lock(&p->lock);
        moved = k->got > had;
        if (moved)
            fails = 0;
        k->owner = NULL;
        pthread_cond_broadcast(&p->work);
        if (p2f_flag_get(&w->stop)) {
            /* The caller took the chunk from a stuck connection. */
            if (!p->quit)
                p2f_flag_set(&w->stop, 0);
        } else if (rc != P2F_ERR_NET || ++fails >= LEAVE_AFTER) {
            leave = 1;
        } else {
            /* Reconnect soon if it did get somewhere. */
            uint64_t until = p2f_platform_now_ms() + (moved ? 100u : 500u << fails), now;
            while (!p->quit && (now = p2f_platform_now_ms()) < until)
                wait_ms(&p->work, &p->lock, (int)(until - now));
        }
        pthread_mutex_unlock(&p->lock);
    }
    if (h)
        p2f_http_close(h);
    free(h);

    pthread_mutex_lock(&p->lock);
    p->alive--;
    if (rc != P2F_OK) {
        p->rc = rc;
        p->status = w->c->last_status;
        strcpy(p->err, w->c->err);
    }
    pthread_cond_signal(&p->ready);
    pthread_mutex_unlock(&p->lock);
    return NULL;
}

/* Return how many there are. */
static int start_workers(parallel *p, const p2f_client *c, int n)
{
    int started = 0;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, THREAD_STACK);
    /* With the lock: a worker counts itself out of `alive`. */
    pthread_mutex_lock(&p->lock);
    while (started < n) {
        worker *w = &p->workers[started];
        w->p = p;
        w->want = CHUNK_FIRST;
        w->c = p2f_client_clone(c);
        if (!w->c || pthread_create(&w->th, &attr, work, w) != 0) {
            p2f_client_free(w->c);
            break;
        }
        p->alive = ++started;
    }
    pthread_mutex_unlock(&p->lock);
    pthread_attr_destroy(&attr);
    return started;
}

/* ---- The calling thread ------------------------------------------------ */

/* Pass on what the chunk at the head has. With the lock held; it is not held
 * during the write. */
static int pass_on(parallel *p, chunk *k)
{
    size_t from = k->taken, n = k->got - from;
    int rc;
    pthread_mutex_unlock(&p->lock);
    rc = p->job->write(p->job->user, k->buf + from, n);
    pthread_mutex_lock(&p->lock);
    k->taken = from + n;
    return rc;
}

/* Until everything is written, a stop, or a failure. With the lock held. */
static int run(parallel *p)
{
    const p2f_parallel_job *job = p->job;
    uint64_t moved = p2f_platform_now_ms(), head_moved = moved;
    int64_t seen = 0;
    size_t head_seen = 0;
    int rc;

    for (;;) {
        chunk *k = at(p, p->head);
        uint64_t now;
        int64_t received;

        if (p->head < p->next && k->taken == k->len) {
            p->head++;
            head_seen = 0;
            head_moved = p2f_platform_now_ms();
            pthread_cond_broadcast(&p->work);
            continue;
        }
        if (p->head == p->next && p->next_off >= job->end)
            return P2F_OK;
        if (p->no_ranges)
            return P2F_PARALLEL_NO;
        if (p->head < p->next && (k->got == k->len || k->got - k->taken >= WRITE_MIN)) {
            rc = pass_on(p, k);
            if (rc != P2F_OK)
                return rc;
        } else if (p->alive == 0) {
            p->lost = 1;
            return p->rc;
        } else {
            wait_ms(&p->ready, &p->lock, TICK_MS);
        }

        now = p2f_platform_now_ms();
        received = p->received;
        if (received != seen) {
            seen = received;
            moved = now;
        } else if (now - moved >= (uint64_t)job->idle_timeout_ms) {
            strcpy(p->err, "connection lost or stalled");
            p->status = 0;
            p->lost = 1;
            return P2F_ERR_NET;
        }
        if (p->head < p->next && at(p, p->head)->got != head_seen) {
            head_seen = at(p, p->head)->got;
            head_moved = now;
        } else if (now - head_moved >= STUCK_MS) {
            /* One connection hangs and the rest will have to wait for it. */
            if (p->head < p->next && at(p, p->head)->owner && p->alive > 1)
                p2f_flag_set(&at(p, p->head)->owner->stop, 1);
            head_moved = now;
        }

        pthread_mutex_unlock(&p->lock);
        rc = job->progress(job->user, received);
        pthread_mutex_lock(&p->lock);
        if (rc != P2F_OK)
            return rc;
    }
}

int p2f_parallel_fetch(p2f_client *c, const p2f_parallel_job *job)
{
    parallel *p = calloc(1, sizeof(*p));
    int n = job->connections < P2F_MAX_CONNECTIONS ? job->connections : P2F_MAX_CONNECTIONS;
    int i, started = 0, rc, write_failed;

    if (!p)
        return P2F_PARALLEL_NO;
    p->job = job;
    p->next_off = job->start;
    while (p->slots < (size_t)n * SLOTS_PER_CONN &&
           (p->ring[p->slots].buf = malloc(CHUNK_MAX)) != NULL)
        p->slots++;
    if (p->slots < (size_t)n)
        n = (int)p->slots;
    pthread_mutex_init(&p->lock, NULL);
    pthread_cond_init(&p->work, NULL);
    pthread_cond_init(&p->ready, NULL);
    if (n > 1)
        started = start_workers(p, c, n);

    pthread_mutex_lock(&p->lock);
    rc = started ? run(p) : P2F_PARALLEL_NO;
    p->quit = 1;
    for (i = 0; i < started; i++)
        p2f_flag_set(&p->workers[i].stop, 1);
    pthread_cond_broadcast(&p->work);
    if (p->lost) {
        p2f_fail(c, rc, "%s", p->err);
        c->last_status = p->status;
    }
    pthread_mutex_unlock(&p->lock);
    for (i = 0; i < started; i++) {
        pthread_join(p->workers[i].th, NULL);
        p2f_client_free(p->workers[i].c);
    }

    /* Keep what is there without a gap, for the resume. */
    write_failed = rc == P2F_ERR_IO;
    while (!write_failed && p->head < p->next) {
        chunk *k = at(p, p->head++);
        if (k->got > k->taken &&
            job->write(job->user, k->buf + k->taken, k->got - k->taken) != P2F_OK)
            break;
        if (k->got < k->len)
            break;
    }
    for (i = 0; i < (int)p->slots; i++)
        free(p->ring[i].buf);
    pthread_cond_destroy(&p->ready);
    pthread_cond_destroy(&p->work);
    pthread_mutex_destroy(&p->lock);
    free(p);
    return rc;
}
