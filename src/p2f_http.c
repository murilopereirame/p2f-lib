/*
 * A small HTTP/1.1 GET client over BSD sockets. One request per
 * connection ("Connection: close"), or several in a row (p2f_http_next).
 * Supports Content-Length, chunked transfer encoding and read-until-close
 * bodies.
 */
#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/socket.h>

#include "p2f_internal.h"

#include "mbedtls/net_sockets.h"  /* only for the MBEDTLS_ERR_NET_* codes */

#define USER_AGENT "p2f-c/0.2"
#define STOP_CHECK_MS 200

int p2f_fail(p2f_client *c, int code, const char *fmt, ...)
{
    va_list ap;
    if (c) {
        va_start(ap, fmt);
        vsnprintf(c->err, sizeof(c->err), fmt, ap);
        va_end(ap);
    }
    return code;
}

char *p2f_urlencode(const char *s)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t n = strlen(s);
    char *out = malloc(n * 3 + 1), *p = out;
    if (!out)
        return NULL;
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (isalnum(ch) || strchr("-_.!~*'()", ch)) {
            *p++ = (char)ch;
        } else {
            *p++ = '%';
            *p++ = hex[ch >> 4];
            *p++ = hex[ch & 15];
        }
    }
    *p = '\0';
    return out;
}

/* A write to a socket the server closed raises SIGPIPE, which ends the app
 * on Android and iOS. Linux (and Android) take a per-call flag; Apple
 * systems and the consoles a socket option (set in p2f_socket.c). */
#if defined(__linux__)
#define P2F_SEND_FLAGS MSG_NOSIGNAL
#else
#define P2F_SEND_FLAGS 0
#endif

/* ---- Raw connection I/O: a system socket or a p2f_net handle --------- */

static ssize_t raw_send(p2f_http *h, const void *buf, size_t len)
{
    ssize_t n;
    if (h->net) {
        n = (ssize_t)h->net->send(h->net->ctx, h->nh, buf, len);
        if (n <= 0)
            errno = EPIPE;
        return n <= 0 ? -1 : n;
    }
    do {
        n = send(h->fd, buf, len, P2F_SEND_FLAGS);
    } while (n < 0 && errno == EINTR);
    return n;
}

/* Wait for data in short steps, to see *h->stop. Return 0 to go on and read
 * (also when poll fails: the socket has its own timeout). */
static int wait_readable(p2f_http *h)
{
    uint64_t start = p2f_platform_now_ms();
    for (;;) {
        struct pollfd p = { h->fd, POLLIN, 0 };
        int n = poll(&p, 1, STOP_CHECK_MS);
        if (p2f_flag_get(h->stop)) {
            errno = EINTR;
            return -1;
        }
        if (n != 0 && !(n < 0 && errno == EINTR))
            return 0;
        if (h->timeout_ms > 0 && p2f_platform_now_ms() - start >= (uint64_t)h->timeout_ms) {
            errno = ETIMEDOUT;
            return -1;
        }
    }
}

static ssize_t raw_recv(p2f_http *h, void *buf, size_t len)
{
    ssize_t n;
    if (h->stop && p2f_flag_get(h->stop)) {
        errno = EINTR;
        return -1;
    }
    if (h->net) {
        n = (ssize_t)h->net->recv(h->net->ctx, h->nh, buf, len);
        if (n < 0) {
            errno = EIO;
            return -1;
        }
        return n;
    }
    if (h->stop && wait_readable(h) != 0)
        return -1;
    do {
        n = recv(h->fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

/* ---- Socket I/O for mbedTLS (blocking socket with timeouts) ----------- */

static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    ssize_t n = raw_send((p2f_http *)ctx, buf, len);
    if (n < 0)
        return (errno == EPIPE || errno == ECONNRESET)
                   ? MBEDTLS_ERR_NET_CONN_RESET : MBEDTLS_ERR_NET_SEND_FAILED;
    return (int)n;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    ssize_t n = raw_recv((p2f_http *)ctx, buf, len);
    if (n < 0)
        return errno == ECONNRESET ? MBEDTLS_ERR_NET_CONN_RESET
                                   : MBEDTLS_ERR_NET_RECV_FAILED;
    return (int)n;  /* 0 = the peer closed the TCP connection */
}

static int send_all(p2f_http *h, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n;
        if (h->ssl) {
            int r = mbedtls_ssl_write(h->ssl, (const unsigned char *)buf, len);
            if (r == MBEDTLS_ERR_SSL_WANT_WRITE || r == MBEDTLS_ERR_SSL_WANT_READ)
                continue;
            n = r;
        } else {
            n = raw_send(h, buf, len);
        }
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

/* Read from the connection. Return bytes, 0 at EOF, <0 on error. */
static ssize_t conn_recv(p2f_http *h, void *buf, size_t len)
{
    ssize_t n;
    if (h->ssl) {
        int r;
        do {
            r = mbedtls_ssl_read(h->ssl, buf, len);
        } while (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE);
        if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == MBEDTLS_ERR_SSL_CONN_EOF)
            return 0;  /* a short body is caught by the length checks */
        return r;
    }
    n = raw_recv(h, buf, len);
    return n;
}

/* TLS handshake on the connected socket h->fd (or p2f_net handle). */
static int tls_connect(p2f_client *c, p2f_http *h)
{
    int rc = p2f_tls_setup(c);
    if (rc != P2F_OK)
        return rc;

    h->ssl = malloc(sizeof(*h->ssl));
    if (!h->ssl)
        return P2F_ERR_NOMEM;
    mbedtls_ssl_init(h->ssl);
    rc = mbedtls_ssl_setup(h->ssl, &c->ssl_conf);
    if (rc == 0)
        rc = mbedtls_ssl_set_hostname(h->ssl, c->tls_name);  /* SNI + name check */
    if (rc != 0)
        return p2f_fail(c, P2F_ERR_TLS, "TLS: setup failed (-0x%04x)", -rc);
    mbedtls_ssl_set_bio(h->ssl, h, bio_send, bio_recv, NULL);
    if (c->have_session)
        mbedtls_ssl_set_session(h->ssl, &c->session);  /* resume: faster */

    do {
        rc = mbedtls_ssl_handshake(h->ssl);
    } while (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE);

    if (rc != 0) {
        uint32_t flags = mbedtls_ssl_get_verify_result(h->ssl);
        if (rc == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED && flags != 0 &&
            flags != (uint32_t)-1) {
            char info[256];
            char *p;
            mbedtls_x509_crt_verify_info(info, sizeof(info), "", flags);
            for (p = info; *p; p++)  /* one line */
                if (*p == '\n')
                    *p = (p[1] ? ';' : '\0');
            return p2f_fail(c, P2F_ERR_TLS,
                            "TLS: certificate of %s not trusted:%s%s", c->host,
                            info,
                            (flags & (MBEDTLS_X509_BADCERT_EXPIRED |
                                      MBEDTLS_X509_BADCERT_FUTURE))
                                ? " (check the console date and time)" : "");
        }
        /* A dropped connection during the handshake: retry later. */
        if (rc == MBEDTLS_ERR_NET_RECV_FAILED || rc == MBEDTLS_ERR_NET_SEND_FAILED ||
            rc == MBEDTLS_ERR_NET_CONN_RESET || rc == MBEDTLS_ERR_SSL_CONN_EOF)
            return p2f_fail(c, P2F_ERR_NET, "TLS: connection lost in handshake");
        c->have_session = 0;
        return p2f_fail(c, P2F_ERR_TLS, "TLS: handshake with %s failed (-0x%04x)",
                        c->host, -rc);
    }

    /* Keep the session for the next connection. */
    mbedtls_ssl_session_free(&c->session);
    mbedtls_ssl_session_init(&c->session);
    c->have_session = mbedtls_ssl_get_session(h->ssl, &c->session) == 0;
    return P2F_OK;
}

/* Fill the buffer from the socket. Return bytes read, 0 at EOF, <0 error. */
static ssize_t fill(p2f_http *h)
{
    ssize_t n;
    if (h->pos > 0 && h->pos < h->len) {
        memmove(h->buf, h->buf + h->pos, h->len - h->pos);
        h->len -= h->pos;
        h->pos = 0;
    } else if (h->pos >= h->len) {
        h->pos = h->len = 0;
    }
    if (h->len >= sizeof(h->buf))
        return -1;
    n = conn_recv(h, h->buf + h->len, sizeof(h->buf) - h->len);
    if (n > 0)
        h->len += (size_t)n;
    return n;
}

/* Read one CRLF-terminated line from the buffer. */
static int read_line(p2f_http *h, char *line, size_t max)
{
    for (;;) {
        char *start = h->buf + h->pos;
        char *nl = memchr(start, '\n', h->len - h->pos);
        if (nl) {
            size_t n = (size_t)(nl - start);
            if (n > 0 && start[n - 1] == '\r')
                n--;
            if (n >= max)
                return -1;
            memcpy(line, start, n);
            line[n] = '\0';
            h->pos += (size_t)(nl - start) + 1;
            return 0;
        }
        if (fill(h) <= 0)
            return -1;
    }
}

int p2f_http_get(p2f_client *c, const char *path_query, int64_t range_start,
                 int timeout_ms, p2f_http *h)
{
    return p2f_http_get_range(c, path_query, range_start, -1, timeout_ms, h);
}

/* Connect h to the server: the custom network (c->net), else system sockets. */
static int open_connection(p2f_client *c, int timeout_ms, p2f_http *h)
{
    p2f_addr addrs[P2F_MAX_ADDRS];
    char why[256] = "";
    int n = P2F_NET_PASS, winner = 0, err = 0;

    if (c->net && c->net->resolve)
        n = c->net->resolve(c->net->ctx, c->host, addrs, P2F_MAX_ADDRS, why, sizeof(why));
    if (n == P2F_NET_PASS)
        n = p2f_resolve(c->host, addrs, P2F_MAX_ADDRS, why, sizeof(why));
    if (n <= 0)
        return p2f_fail(c, P2F_ERR_NET, "cannot resolve host '%s'%s%s%s",
                        c->host, why[0] ? " (" : "", why, why[0] ? ")" : "");

    if (c->net) {
        int i, passed = 0, refused = 0;
        why[0] = '\0';
        for (i = 0; i < n; i++) {
            int nh = c->net->connect(c->net->ctx, &addrs[i], c->port,
                                     timeout_ms, why, sizeof(why));
            if (nh >= 0) {
                p2f_addr_format(&addrs[i], c->port, c->peer, sizeof(c->peer));
                h->net = c->net;
                h->nh = nh;
                return P2F_OK;
            }
            if (nh == P2F_NET_PASS)
                addrs[passed++] = addrs[i];
            else
                refused = 1;
        }
        /* An address that belongs to the custom network failed there: do
         * not go around it (a VPN) with another address of the host. */
        if (refused)
            return p2f_fail(c, P2F_ERR_NET, "cannot connect to %s:%u%s%s%s",
                            c->authority, c->port, why[0] ? " (" : "", why,
                            why[0] ? ")" : "");
        n = passed;
    }

    h->fd = p2f_connect(addrs, n, c->port, timeout_ms, &winner, &err);
    if (h->fd < 0)
        return p2f_fail(c, P2F_ERR_NET, "cannot connect to %s:%u (errno %d)",
                        c->authority, c->port, err);
    p2f_addr_format(&addrs[winner], c->port, c->peer, sizeof(c->peer));
    if (winner > 0)
        p2f_resolve_prefer(c->host, &addrs[winner]);
    return P2F_OK;
}

static int connect_server(p2f_client *c, int timeout_ms, p2f_http *h)
{
    int rc = open_connection(c, timeout_ms, h);
    if (rc == P2F_OK && c->tls) {
        rc = tls_connect(c, h);
        if (rc != P2F_OK)
            p2f_http_close(h);
    }
    return rc;
}

/* Send the request on the open connection h and read the answer's headers.
 * On an error h is closed. */
static int exchange(p2f_client *c, const char *path_query,
                    int64_t range_start, int64_t range_end, p2f_http *h)
{
    char req[4096], line[2048];
    int n, minor = 0;

    h->status = 0;
    h->content_length = -1;
    h->retry_after_ms = 0;
    h->chunked = 0;
    h->eof = 0;

    n = snprintf(req, sizeof(req),
                 "GET %s%s HTTP/1.1\r\n"
                 "Host: %s:%u\r\n"
                 "Authorization: Bearer %s\r\n"
                 "User-Agent: " USER_AGENT "\r\n"
                 "Accept-Encoding: identity\r\n"
                 "Connection: %s\r\n",
                 c->base_path, path_query, c->authority, c->port, c->token,
                 h->keep ? "keep-alive" : "close");
    if (n > 0 && range_end >= range_start && range_start >= 0 &&
        (size_t)n < sizeof(req))
        n += snprintf(req + n, sizeof(req) - (size_t)n,
                      "Range: bytes=%lld-%lld\r\n", (long long)range_start,
                      (long long)range_end);
    else if (n > 0 && range_start > 0 && (size_t)n < sizeof(req))
        n += snprintf(req + n, sizeof(req) - (size_t)n,
                      "Range: bytes=%lld-\r\n", (long long)range_start);
    if (n > 0 && (size_t)n < sizeof(req))
        n += snprintf(req + n, sizeof(req) - (size_t)n, "\r\n");
    if (n <= 0 || (size_t)n >= sizeof(req)) {
        p2f_http_close(h);
        return p2f_fail(c, P2F_ERR_ARG, "request too long");
    }
    if (send_all(h, req, (size_t)n) != 0) {
        p2f_http_close(h);
        return p2f_fail(c, P2F_ERR_NET, "send failed (errno %d)", errno);
    }

    /* Status line. */
    if (read_line(h, line, sizeof(line)) != 0 ||
        sscanf(line, "HTTP/%*d.%d %d", &minor, &h->status) != 2) {
        p2f_http_close(h);
        return p2f_fail(c, P2F_ERR_NET, "no valid HTTP response");
    }

    if (minor == 0)
        h->keep = 0;  /* HTTP/1.0 */

    /* Headers. */
    for (;;) {
        char *colon, *val;
        if (read_line(h, line, sizeof(line)) != 0) {
            p2f_http_close(h);
            return p2f_fail(c, P2F_ERR_NET, "truncated HTTP headers");
        }
        if (line[0] == '\0')
            break;
        colon = strchr(line, ':');
        if (!colon)
            continue;
        *colon = '\0';
        val = colon + 1;
        while (*val == ' ' || *val == '\t')
            val++;
        if (strcasecmp(line, "Content-Length") == 0)
            h->content_length = strtoll(val, NULL, 10);
        else if (strcasecmp(line, "Transfer-Encoding") == 0 &&
                 strstr(val, "chunked"))
            h->chunked = 1;
        else if (strcasecmp(line, "Connection") == 0 && strcasecmp(val, "close") == 0)
            h->keep = 0;
        else if (strcasecmp(line, "Server") == 0) {
            size_t i;
            for (i = 0; val[i] && i + 1 < sizeof(c->server); i++)
                c->server[i] = val[i] >= ' ' && val[i] < 127 ? val[i] : '?';
            c->server[i] = '\0';
        } else if (strcasecmp(line, "Retry-After") == 0) {
            /* Only the delay-seconds form; an HTTP date is ignored. */
            long sec = strtol(val, NULL, 10);
            if (sec > 0 && sec < 3600)
                h->retry_after_ms = (int)sec * 1000;
        }
    }

    if (h->chunked)
        h->left = 0;  /* read the first chunk size on demand */
    else if (h->content_length >= 0)
        h->left = h->content_length;
    else
        h->left = -1; /* until close */
    if (h->status == 204 || h->status == 304 || h->content_length == 0)
        h->eof = 1;
    return P2F_OK;
}

static void start_http(p2f_http *h, int timeout_ms, int keep, const p2f_flag *stop)
{
    memset(h, 0, sizeof(*h));
    h->fd = -1;
    h->nh = -1;
    h->timeout_ms = timeout_ms;
    h->keep = keep;
    h->stop = stop;
}

/* One request on h, which may still have an open connection. */
static int request(p2f_client *c, const char *path_query, int64_t range_start,
                   int64_t range_end, p2f_http *h)
{
    int rc;

    if (p2f_http_is_open(h)) {
        /* Only a connection whose last answer was read to its end. */
        if (h->keep && h->eof && h->pos == h->len &&
            exchange(c, path_query, range_start, range_end, h) == P2F_OK)
            return P2F_OK;
        /* The server closes a connection that was quiet for a while: that is
         * no failure, so ask again on a new one. */
        p2f_http_close(h);
        if (h->stop && p2f_flag_get(h->stop))
            return p2f_fail(c, P2F_ERR_NET, "stopped");
        start_http(h, h->timeout_ms, 1, h->stop);
    }
    c->peer[0] = c->server[0] = '\0';
    rc = connect_server(c, h->timeout_ms, h);
    return rc == P2F_OK ? exchange(c, path_query, range_start, range_end, h) : rc;
}

static int logged_request(p2f_client *c, const char *path_query,
                          int64_t range_start, int64_t range_end, p2f_http *h)
{
    uint64_t began = p2f_platform_now_ms();
    char range[64] = "", line[1024];
    int rc = request(c, path_query, range_start, range_end, h);

    if (!c->log)
        return rc;
    if (range_start >= 0 && range_end >= range_start)
        snprintf(range, sizeof(range), " bytes %lld-%lld", (long long)range_start,
                 (long long)range_end);
    else if (range_start > 0)
        snprintf(range, sizeof(range), " bytes %lld-", (long long)range_start);
    if (rc == P2F_OK)
        snprintf(line, sizeof(line), "GET %.300s%s: HTTP %d from %s (%s) in %u ms", path_query, range,
                 h->status, c->peer, c->server[0] ? c->server : "no server name",
                 (unsigned)(p2f_platform_now_ms() - began));
    else
        snprintf(line, sizeof(line), "GET %.300s%s: %.300s, from %s in %u ms", path_query, range, c->err,
                 c->peer[0] ? c->peer : "nobody", (unsigned)(p2f_platform_now_ms() - began));
    c->log(c->log_user, line);
    return rc;
}

int p2f_http_get_range(p2f_client *c, const char *path_query,
                       int64_t range_start, int64_t range_end,
                       int timeout_ms, p2f_http *h)
{
    start_http(h, timeout_ms, 0, NULL);
    return logged_request(c, path_query, range_start, range_end, h);
}

void p2f_http_init(p2f_http *h, int timeout_ms, const p2f_flag *stop)
{
    start_http(h, timeout_ms, 1, stop);
}

int p2f_http_next(p2f_client *c, const char *path_query, int64_t range_start,
                  int64_t range_end, p2f_http *h)
{
    h->keep = 1;
    return logged_request(c, path_query, range_start, range_end, h);
}

int p2f_http_is_open(const p2f_http *h)
{
    return h->fd >= 0 || h->nh >= 0;
}

ssize_t p2f_http_read(p2f_http *h, void *out, size_t n)
{
    size_t avail, take;

    if (h->eof || n == 0)
        return 0;

    if (h->chunked && h->left == 0) {
        char line[128];
        /* After a chunk's data comes a CRLF; skip it (not for the first). */
        if (read_line(h, line, sizeof(line)) != 0)
            return -1;
        if (line[0] == '\0' && read_line(h, line, sizeof(line)) != 0)
            return -1;
        h->left = strtoll(line, NULL, 16);
        if (h->left < 0)
            return -1;
        if (h->left == 0) {
            /* Trailers until an empty line. */
            do {
                if (read_line(h, line, sizeof(line)) != 0)
                    break;
            } while (line[0] != '\0');
            h->eof = 1;
            return 0;
        }
    }

    if (h->pos >= h->len) {
        ssize_t r = fill(h);
        if (r < 0)
            return -1;
        if (r == 0) {
            /* EOF: fine only for a read-until-close body. */
            if (!h->chunked && h->left < 0) {
                h->eof = 1;
                return 0;
            }
            return -1;
        }
    }

    avail = h->len - h->pos;
    take = n < avail ? n : avail;
    if (h->left >= 0 && (int64_t)take > h->left)
        take = (size_t)h->left;
    memcpy(out, h->buf + h->pos, take);
    h->pos += take;
    if (h->left >= 0) {
        h->left -= (int64_t)take;
        if (!h->chunked && h->left == 0)
            h->eof = 1;
    }
    return (ssize_t)take;
}

int p2f_http_read_all(p2f_http *h, char **out, size_t *len, size_t max)
{
    size_t cap = 4096, used = 0;
    char *buf = malloc(cap + 1);
    if (!buf)
        return P2F_ERR_NOMEM;
    for (;;) {
        ssize_t r;
        if (used == cap) {
            char *nb;
            if (cap >= max) {
                free(buf);
                return P2F_ERR_PROTO;
            }
            cap *= 2;
            nb = realloc(buf, cap + 1);
            if (!nb) {
                free(buf);
                return P2F_ERR_NOMEM;
            }
            buf = nb;
        }
        r = p2f_http_read(h, buf + used, cap - used);
        if (r < 0) {
            free(buf);
            return P2F_ERR_NET;
        }
        if (r == 0)
            break;
        used += (size_t)r;
    }
    buf[used] = '\0';
    *out = buf;
    if (len)
        *len = used;
    return P2F_OK;
}

void p2f_http_close(p2f_http *h)
{
    if (h->ssl) {
        mbedtls_ssl_free(h->ssl);
        free(h->ssl);
        h->ssl = NULL;
    }
    if (h->net && h->nh >= 0)
        h->net->close(h->net->ctx, h->nh);
    h->net = NULL;
    h->nh = -1;
    if (h->fd >= 0)
        close(h->fd);
    h->fd = -1;
}
