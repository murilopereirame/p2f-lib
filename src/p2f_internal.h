/* Internal declarations shared by the p2f source files. */
#ifndef P2F_INTERNAL_H
#define P2F_INTERNAL_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/socket.h>

#include "p2f.h"

#include "p2f_crypto.h"
#include "p2f_platform.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

/* ---- Platform layer: see include/p2f_platform.h ----------------------- */

/* The most addresses of one host that are looked at. */
#define P2F_MAX_ADDRS 16

/* p2f_dns.c: literal, cache, DNS override, then p2f_platform_resolve.
 * Return the number of addresses in out, best first, or -1. */
int p2f_resolve(const char *host, p2f_addr *out, int max, char *err, size_t errlen);
/* addr worked for host: give it first while the host is in the cache. */
void p2f_resolve_prefer(const char *host, const p2f_addr *addr);

/* ---- Sockets (p2f_socket.c) ------------------------------------------- */

/* Read "10.0.0.1", "2001:db8::1" or "fe80::1%2". Return 0 on success. */
int p2f_addr_parse(const char *text, p2f_addr *out);
/* "10.0.0.1:443" or "[2001:db8:0:0:0:0:0:1]:443" */
void p2f_addr_format(const p2f_addr *a, uint16_t port, char *out, size_t len);
int p2f_addr_from_sockaddr(const struct sockaddr *sa, p2f_addr *out);
socklen_t p2f_addr_to_sockaddr(const p2f_addr *a, uint16_t port,
                               struct sockaddr_storage *out);
/* Connect to the first of the n addresses that answers. Return a blocking
 * socket with timeouts set, and its index in *winner; or -1, errno in *why. */
int p2f_connect(const p2f_addr *addrs, int n, uint16_t port, int timeout_ms,
                int *winner, int *why);

/* ---- Client ----------------------------------------------------------- */

struct p2f_client {
    char host[256];       /* for the lookup; an IPv6 address may have a %zone */
    char tls_name[256];   /* host without the zone, for the certificate */
    char authority[260];  /* tls_name, in brackets if IPv6 */
    uint16_t port;
    char base_path[256];  /* "" or "/prefix" (no trailing slash) */
    char *token;
    int timeout_ms;
    int last_status;
    char err[512];

    /* HTTPS. The TLS config is made on the first request (p2f_tls_setup). */
    int tls;
    char *ca_file;               /* NULL: built-in Mozilla bundle */
    int tls_ready;
    mbedtls_ssl_config ssl_conf;
    mbedtls_x509_crt ca;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_session session; /* for TLS session resumption */
    int have_session;

    const p2f_net *net;          /* NULL: system sockets */

    p2f_log_fn log;
    void *log_user;
    /* Who answered the last request: "ip:port", and the Server header. */
    char peer[80], server[64];
};

/* p2f_tls.c */
void p2f_tls_init(p2f_client *c);
int p2f_tls_setup(p2f_client *c);
void p2f_tls_free(p2f_client *c);

int p2f_fail(p2f_client *c, int code, const char *fmt, ...);

/* ---- HTTP (p2f_http.c) ------------------------------------------------ */

/* A flag that one thread sets and others read. */
typedef struct { int v; } p2f_flag;
#define p2f_flag_get(f)    __atomic_load_n(&(f)->v, __ATOMIC_ACQUIRE)
#define p2f_flag_set(f, x) __atomic_store_n(&(f)->v, (x), __ATOMIC_RELEASE)

typedef struct {
    int fd;                    /* system socket, or -1 */
    const p2f_net *net;        /* set when the connection uses c->net */
    int nh;                    /* its handle, or -1 */
    mbedtls_ssl_context *ssl;  /* NULL for plain HTTP */
    int status;
    int64_t content_length;  /* -1 if unknown */
    int retry_after_ms;      /* Retry-After in seconds, as ms; 0 if none */
    int chunked;
    int64_t left;            /* bytes left in the body or in this chunk */
    int eof;
    int timeout_ms;
    int keep;                /* the connection can take another request */
    const p2f_flag *stop;    /* may be NULL; see p2f_http_init */
    char buf[16384];
    size_t pos, len;
} p2f_http;

/*
 * Send GET base_path + path_query. range_start > 0 adds a Range header.
 * On success the status line and headers are read; the caller reads the
 * body with p2f_http_read. Any status is a success here.
 */
int p2f_http_get(p2f_client *c, const char *path_query, int64_t range_start,
                 int timeout_ms, p2f_http *h);
/* The same, for the bytes range_start..range_end (inclusive). A range_end
 * below range_start means "to the end", as p2f_http_get. */
int p2f_http_get_range(p2f_client *c, const char *path_query,
                       int64_t range_start, int64_t range_end,
                       int timeout_ms, p2f_http *h);
/*
 * Several requests over one connection. p2f_http_init makes h ready (it does
 * not connect); then each p2f_http_next asks for one range, on the open
 * connection if the last body was read to its end, else on a new one. When
 * *stop (may be NULL) is set, a read on a system socket fails within a
 * moment; on a p2f_net connection it waits for the hook first.
 */
void p2f_http_init(p2f_http *h, int timeout_ms, const p2f_flag *stop);
int p2f_http_next(p2f_client *c, const char *path_query, int64_t range_start,
                  int64_t range_end, p2f_http *h);
int p2f_http_is_open(const p2f_http *h);
/* Read body bytes. Return >0 bytes, 0 at the end, <0 on error. */
ssize_t p2f_http_read(p2f_http *h, void *out, size_t n);
/* Read the whole body (NUL-terminated). Limit: max bytes. */
int p2f_http_read_all(p2f_http *h, char **out, size_t *len, size_t max);
void p2f_http_close(p2f_http *h);

/* GET a JSON endpoint: non-2xx becomes P2F_ERR_HTTP with the "error" text. */
int p2f_get_json(p2f_client *c, const char *path_query, char **body);

/*
 * GET and read the whole body, whatever the status. P2F_OK means an HTTP
 * answer came (look at *status); else a network error (P2F_ERR_NET) or
 * another failure. The caller frees *body.
 */
int p2f_get_raw(p2f_client *c, const char *path_query, int timeout_ms,
                int *status, char **body, int *retry_after_ms);

/* ---- Several connections (p2f_parallel.c) ------------------------------ */

typedef struct {
    const char *path_query;
    const uint8_t *key, *iv;
    int64_t start, end;       /* the bytes start..end-1 of the file */
    int connections;
    int idle_timeout_ms;
    /* Both are called on the calling thread. write gets the plaintext, in
     * order. progress gets how many bytes arrived so far, written or not
     * (it can go down); non-zero stops. Both return a P2F_ code. */
    int (*write)(void *user, const uint8_t *buf, size_t len);
    int (*progress)(void *user, int64_t received);
    void *user;
} p2f_parallel_job;

/* The server (or this system) cannot do it; nothing was written after the
 * last write call, so go on from there with one request. */
#define P2F_PARALLEL_NO 1

int p2f_parallel_fetch(p2f_client *c, const p2f_parallel_job *job);

/* A client for the same server with the same settings, for another thread. */
p2f_client *p2f_client_clone(const p2f_client *c);

/* An error status came: keep it and the reason, close h, and return
 * P2F_ERR_NET if asking again can help, else P2F_ERR_HTTP (p2f_download.c). */
int p2f_raw_refused(p2f_client *c, p2f_http *h, const char *what);

/* Percent-encode like JavaScript encodeURIComponent. Caller frees. */
char *p2f_urlencode(const char *s);

/* endpoint + "?path=...", and "&mount=..." if remote names a mount. The
 * caller frees it. NULL: out of memory. */
char *p2f_remote_query(const char *endpoint, const char *remote);

#endif
