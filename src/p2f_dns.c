/*
 * A minimal DNS client: A and AAAA queries over UDP (RFC 1035, 3596).
 * Used as a fallback on platforms where the system resolver fails.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "p2f_internal.h"

#define DNS_PORT 53
#define TYPE_A 1
#define TYPE_AAAA 28
#define CLASS_IN 1
#define ADDRS_PER_TYPE 8  /* P2F_MAX_ADDRS / 2 */
#define AAAA_GRACE_MS 500

/* Write host as DNS labels. Return the length, or -1 for a bad name. */
static int encode_name(const char *host, uint8_t *out, size_t max)
{
    size_t pos = 0;
    const char *p = host;
    if (!*host || strlen(host) > 253)
        return -1;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63 || pos + len + 2 > max)
            return -1;
        out[pos++] = (uint8_t)len;
        memcpy(out + pos, p, len);
        pos += len;
        p += len;
        if (*p == '.')
            p++;
    }
    out[pos++] = 0;
    return (int)pos;
}

/* Skip a (maybe compressed) name. Return the new offset, or -1. */
static int skip_name(const uint8_t *m, int len, int off)
{
    int hops = 0;
    while (off < len) {
        uint8_t b = m[off];
        if (b == 0)
            return off + 1;
        if ((b & 0xC0) == 0xC0)  /* pointer: the name ends here */
            return off + 2 <= len ? off + 2 : -1;
        if (b & 0xC0)
            return -1;
        off += 1 + b;
        if (++hops > 128)
            return -1;
    }
    return -1;
}

/* The question for one record type, and its answer. */
typedef struct {
    int type;           /* TYPE_A or TYPE_AAAA */
    uint8_t q[512];
    int qlen;
    int answered;
    p2f_addr addr[ADDRS_PER_TYPE];
    int count;
    char err[160];
} dns_question;

static int make_question(dns_question *d, int type, const char *host)
{
    int nlen;
    uint16_t id;

    memset(d, 0, sizeof(*d));
    d->type = type;
    /* Header: id, RD flag, one question. */
    if (p2f_platform_random(&id, sizeof(id)) != 0)
        id = 0x5032;
    d->q[0] = (uint8_t)(id >> 8);
    d->q[1] = (uint8_t)id;
    d->q[2] = 0x01;  /* RD */
    d->q[5] = 1;     /* QDCOUNT */
    nlen = encode_name(host, d->q + 12, sizeof(d->q) - 16);
    if (nlen < 0)
        return -1;
    d->qlen = 12 + nlen;
    d->q[d->qlen++] = 0; d->q[d->qlen++] = (uint8_t)type;
    d->q[d->qlen++] = 0; d->q[d->qlen++] = CLASS_IN;
    return 0;
}

/* Is r the reply to d? The ids of two questions can be the same, so the
 * echoed question is compared too. */
static int is_reply(const dns_question *d, const uint8_t *r, int n)
{
    int end;
    if (n < 12 || r[0] != d->q[0] || r[1] != d->q[1] || !(r[2] & 0x80))
        return 0;
    if (((r[4] << 8) | r[5]) == 0)  /* some servers leave it out on errors */
        return (r[3] & 0x0F) != 0;
    end = skip_name(r, n, 12);
    return end >= 0 && end + 2 <= n && ((r[end] << 8) | r[end + 1]) == d->type;
}

static void read_reply(dns_question *d, const uint8_t *r, int n, const char *server)
{
    int i, off = 12, rcode = r[3] & 0x0F, ancount = (r[6] << 8) | r[7];
    int want = d->type == TYPE_AAAA ? 16 : 4;

    d->answered = 1;
    if (rcode == 3) {
        snprintf(d->err, sizeof(d->err), "%s: name does not exist (NXDOMAIN)", server);
        return;
    }
    if (rcode != 0) {
        snprintf(d->err, sizeof(d->err), "%s: DNS error code %d", server, rcode);
        return;
    }
    for (i = (r[4] << 8) | r[5]; i > 0 && off >= 0; i--) {  /* questions */
        off = skip_name(r, n, off);
        if (off >= 0)
            off += 4;
    }
    for (i = 0; i < ancount && off >= 0 && off < n; i++) {  /* answers */
        int type, klass, rdlen;
        off = skip_name(r, n, off);
        if (off < 0 || off + 10 > n)
            break;
        type = (r[off] << 8) | r[off + 1];
        klass = (r[off + 2] << 8) | r[off + 3];
        rdlen = (r[off + 8] << 8) | r[off + 9];
        off += 10;
        if (off + rdlen > n)
            break;
        /* CNAME records come first; the addresses follow. */
        if (type == d->type && klass == CLASS_IN && rdlen == want &&
            d->count < ADDRS_PER_TYPE) {
            p2f_addr *a = &d->addr[d->count++];
            a->family = d->type == TYPE_AAAA ? 6 : 4;
            memcpy(a->ip, r + off, (size_t)want);
        }
        off += rdlen;
    }
    if (d->count == 0)
        snprintf(d->err, sizeof(d->err), "%s: no IP address for this name", server);
}

int p2f_dns_query(const char *server, uint16_t port, const char *host,
                  int timeout_ms, p2f_addr *out, int max,
                  char *err, size_t errlen)
{
    dns_question d[2];  /* A, AAAA: asked at the same time */
    p2f_addr sa;
    struct sockaddr_storage ss;
    socklen_t slen;
    uint8_t r[1500];
    int fd, attempt, i, k, n = 0;

    if (p2f_addr_parse(server, &sa) != 0) {
        snprintf(err, errlen, "bad DNS server '%s'", server);
        return -1;
    }
    slen = p2f_addr_to_sockaddr(&sa, port ? port : DNS_PORT, &ss);
    if (make_question(&d[0], TYPE_A, host) != 0 ||
        make_question(&d[1], TYPE_AAAA, host) != 0) {
        snprintf(err, errlen, "bad host name");
        return -1;
    }

    fd = socket(sa.family == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        snprintf(err, errlen, "socket failed (errno %d)", errno);
        return -1;
    }

    snprintf(err, errlen, "no answer from %s", server);
    /* Once there is an IPv4 answer, one try is enough for the rest. */
    for (attempt = 0; attempt < 2 && !d[0].answered; attempt++) {
        uint64_t end = p2f_platform_now_ms() + (uint64_t)timeout_ms;
        for (i = 0; i < 2; i++) {
            if (!d[i].answered &&
                sendto(fd, d[i].q, (size_t)d[i].qlen, 0, (struct sockaddr *)&ss,
                       slen) != d[i].qlen) {
                snprintf(err, errlen, "send to %s failed (errno %d)", server, errno);
                close(fd);
                return -1;
            }
        }
        while (!d[0].answered || !d[1].answered) {
            uint64_t now = p2f_platform_now_ms();
            struct timeval tv;
            ssize_t got;
            if (now >= end)
                break;
            tv.tv_sec = (time_t)((end - now) / 1000);
            tv.tv_usec = (suseconds_t)((end - now) % 1000 * 1000);
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            got = recvfrom(fd, r, sizeof(r), 0, NULL, NULL);
            if (got < 0) {
                if (errno == EINTR)
                    continue;
                break;  /* timeout: try again */
            }
            for (i = 0; i < 2; i++) {
                if (d[i].answered || !is_reply(&d[i], r, (int)got))
                    continue;
                read_reply(&d[i], r, (int)got, server);
                /* Some servers never answer AAAA: do not wait long for it. */
                if (i == 0) {
                    now = p2f_platform_now_ms();
                    if (end > now + AAAA_GRACE_MS)
                        end = now + AAAA_GRACE_MS;
                }
                break;
            }
        }
    }
    close(fd);

    for (i = 0; i < 2; i++)
        for (k = 0; k < d[i].count && n < max; k++)
            out[n++] = d[i].addr[k];
    if (n > 0)
        return n;
    if (d[0].answered || d[1].answered)
        snprintf(err, errlen, "%s", d[0].answered ? d[0].err : d[1].err);
    return -1;
}

/* ---- Shared resolve step ------------------------------------------------
 * IP literal -> cache -> DNS server set with p2f_set_dns_server()
 * -> the platform resolver (which may have its own fallbacks).
 */
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

#define CACHE_SECONDS 300

static pthread_mutex_t dns_lock = PTHREAD_MUTEX_INITIALIZER;
static char dns_server[64];
static uint16_t dns_port;
static char cache_host[256];
static p2f_addr cache_addr[P2F_MAX_ADDRS];
static int cache_count;
static time_t cache_time;

int p2f_set_dns_server(const char *server)
{
    char ip[64];
    const char *start = server, *end, *colon;
    long port = 53;
    p2f_addr tmp;

    if (!server || !*server) {
        pthread_mutex_lock(&dns_lock);
        dns_server[0] = '\0';
        pthread_mutex_unlock(&dns_lock);
        return P2F_OK;
    }
    if (*server == '[') {  /* [ipv6] or [ipv6]:port */
        start = server + 1;
        end = strchr(start, ']');
        if (!end || (end[1] && end[1] != ':'))
            return P2F_ERR_ARG;
        colon = end[1] ? end + 1 : NULL;
    } else {
        colon = strchr(server, ':');
        if (colon && strchr(colon + 1, ':'))
            colon = NULL;  /* an IPv6 address with no port */
        end = colon ? colon : server + strlen(server);
    }
    if (colon) {
        port = strtol(colon + 1, NULL, 10);
        if (port <= 0 || port > 65535)
            return P2F_ERR_ARG;
    }
    if ((size_t)(end - start) >= sizeof(ip))
        return P2F_ERR_ARG;
    memcpy(ip, start, (size_t)(end - start));
    ip[end - start] = '\0';
    if (p2f_addr_parse(ip, &tmp) != 0)
        return P2F_ERR_ARG;
    pthread_mutex_lock(&dns_lock);
    strcpy(dns_server, ip);
    dns_port = (uint16_t)port;
    cache_host[0] = '\0';
    pthread_mutex_unlock(&dns_lock);
    return P2F_OK;
}

int p2f_resolve(const char *host, p2f_addr *out, int max, char *err, size_t errlen)
{
    char server[64];
    uint16_t port;
    time_t now = time(NULL);
    int n;

    err[0] = '\0';
    if (max > P2F_MAX_ADDRS)
        max = P2F_MAX_ADDRS;
    if (p2f_addr_parse(host, out) == 0)
        return 1;

    pthread_mutex_lock(&dns_lock);
    if (cache_host[0] && strcmp(cache_host, host) == 0 &&
        now - cache_time < CACHE_SECONDS) {
        n = cache_count < max ? cache_count : max;
        memcpy(out, cache_addr, (size_t)n * sizeof(*out));
        pthread_mutex_unlock(&dns_lock);
        return n;
    }
    strcpy(server, dns_server);
    port = dns_port;
    pthread_mutex_unlock(&dns_lock);

    /* An explicit DNS server: do not fall back. A ':' means an address with
     * an interface name (fe80::1%eth0), which only the system can read. */
    if (server[0] && !strchr(host, ':'))
        n = p2f_dns_query(server, port, host, 3000, out, max, err, errlen);
    else
        n = p2f_platform_resolve(host, out, max, err, errlen);
    if (n <= 0)
        return -1;

    pthread_mutex_lock(&dns_lock);
    if (strlen(host) < sizeof(cache_host)) {
        strcpy(cache_host, host);
        memcpy(cache_addr, out, (size_t)n * sizeof(*out));
        cache_count = n;
        cache_time = now;
    }
    pthread_mutex_unlock(&dns_lock);
    return n;
}

void p2f_resolve_prefer(const char *host, const p2f_addr *addr)
{
    int i;
    pthread_mutex_lock(&dns_lock);
    if (strcmp(cache_host, host) == 0) {
        for (i = 0; i < cache_count; i++) {
            if (cache_addr[i].family == addr->family &&
                memcmp(cache_addr[i].ip, addr->ip, sizeof(addr->ip)) == 0) {
                p2f_addr a = cache_addr[i];
                memmove(&cache_addr[1], &cache_addr[0], (size_t)i * sizeof(a));
                cache_addr[0] = a;
                break;
            }
        }
    }
    pthread_mutex_unlock(&dns_lock);
}
