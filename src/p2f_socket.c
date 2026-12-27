/*
 * Addresses and connections over the system sockets, IPv4 and IPv6.
 * A host with several addresses is tried as in RFC 8305 ("Happy Eyeballs"):
 * the next attempt starts when one fails or is slow, and the first
 * connection wins. So a broken IPv6 route costs a fraction of a second.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#include "p2f_internal.h"

#define NEXT_ATTEMPT_MS 250  /* RFC 8305, "Connection Attempt Delay" */

/* ---- Addresses -------------------------------------------------------- */

int p2f_addr_parse(const char *text, p2f_addr *out)
{
    char ip[64];
    const char *zone = strchr(text, '%');
    size_t n = zone ? (size_t)(zone - text) : strlen(text);

    memset(out, 0, sizeof(*out));
    if (n >= sizeof(ip))
        return -1;
    memcpy(ip, text, n);
    ip[n] = '\0';
    if (!zone && inet_pton(AF_INET, ip, out->ip) == 1) {
        out->family = 4;
        return 0;
    }
    if (inet_pton(AF_INET6, ip, out->ip) != 1)
        return -1;
    if (zone) {  /* a number here; interface names need the system resolver */
        char *end;
        unsigned long id = strtoul(zone + 1, &end, 10);
        if (zone[1] < '0' || zone[1] > '9' || *end || id > UINT32_MAX)
            return -1;
        out->scope_id = (uint32_t)id;
    }
    out->family = 6;
    return 0;
}

void p2f_addr_format(const p2f_addr *a, uint16_t port, char *out, size_t len)
{
    const uint8_t *b = a->ip;
    size_t n = 0;
    int i;
    if (a->family == 4) {
        snprintf(out, len, "%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3], port);
        return;
    }
    for (i = 0; i < 16 && n < len; i += 2)
        n += (size_t)snprintf(out + n, len - n, "%c%x", i ? ':' : '[', b[i] << 8 | b[i + 1]);
    if (n < len)
        snprintf(out + n, len - n, "]:%u", port);
}

int p2f_addr_from_sockaddr(const struct sockaddr *sa, p2f_addr *out)
{
    memset(out, 0, sizeof(*out));
    if (sa->sa_family == AF_INET) {
        out->family = 4;
        memcpy(out->ip, &((const struct sockaddr_in *)sa)->sin_addr, 4);
        return 0;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        out->family = 6;
        memcpy(out->ip, &s6->sin6_addr, 16);
        out->scope_id = s6->sin6_scope_id;
        return 0;
    }
    return -1;
}

socklen_t p2f_addr_to_sockaddr(const p2f_addr *a, uint16_t port,
                               struct sockaddr_storage *out)
{
    struct sockaddr *sa = (struct sockaddr *)out;
    socklen_t len;

    memset(out, 0, sizeof(*out));
    if (a->family == 6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)out;
        len = sizeof(*s6);
        s6->sin6_port = htons(port);
        memcpy(&s6->sin6_addr, a->ip, 16);
        s6->sin6_scope_id = a->scope_id;
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)out;
        len = sizeof(*s4);
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, a->ip, 4);
    }
    /* Set these through struct sockaddr, never through sin6_family: BSD
     * systems start with a length byte, and the sockaddr_in6 of the
     * OpenOrbis SDK leaves it out, which moves its sin6_family. */
    sa->sa_family = a->family == 6 ? AF_INET6 : AF_INET;
#if !defined(__linux__)
    sa->sa_len = (unsigned char)len;
#endif
    return len;
}

/* The OpenOrbis (PS4) headers have the Linux numbers of these options; the
 * kernel is FreeBSD and refuses them, so nothing would ever time out. */
#if defined(__FreeBSD__)
#undef SO_SNDTIMEO
#undef SO_RCVTIMEO
#undef SO_ERROR
#undef SO_NOSIGPIPE
#define SO_SNDTIMEO  0x1005
#define SO_RCVTIMEO  0x1006
#define SO_ERROR     0x1007
#define SO_NOSIGPIPE 0x0800
#endif

/* ---- Connect ---------------------------------------------------------- */

static int open_socket(const p2f_addr *a, int timeout_ms)
{
    int one = 1;
    int fd = socket(a->family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#if defined(SO_NOSIGPIPE)
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return fd;
}

/* One address: a plain blocking connect. */
static int connect_one(const p2f_addr *a, uint16_t port, int timeout_ms, int *why)
{
    struct sockaddr_storage ss;
    socklen_t len = p2f_addr_to_sockaddr(a, port, &ss);
    int fd = open_socket(a, timeout_ms);
    if (fd < 0) {
        *why = errno;
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&ss, len) != 0) {
        *why = errno;
        close(fd);
        return -1;
    }
    return fd;
}

/* Is a connect() on a non-blocking socket still on its way? */
static int in_progress(int e)
{
#if defined(__FreeBSD__)
    /* The OpenOrbis SDK has the Linux value of EINPROGRESS, the kernel 36. */
    if (e == 36)
        return 1;
#endif
    return e == EINPROGRESS || e == EINTR;
}

int p2f_connect(const p2f_addr *addrs, int n, uint16_t port, int timeout_ms,
                int *winner, int *why)
{
    struct pollfd p[P2F_MAX_ADDRS];
    int idx[P2F_MAX_ADDRS], flags[P2F_MAX_ADDRS];
    int active = 0, next = 0, won = -1, fd = -1, i;
    uint64_t start = p2f_platform_now_ms(), next_at = start;

    *why = EINVAL;
    if (n > P2F_MAX_ADDRS)
        n = P2F_MAX_ADDRS;
    if (n == 1) {
        *winner = 0;
        return connect_one(&addrs[0], port, timeout_ms, why);
    }

    while (won < 0 && (active > 0 || next < n)) {
        uint64_t now = p2f_platform_now_ms();
        int wait = -1, r;

        if (timeout_ms > 0) {
            if (now - start >= (uint64_t)timeout_ms) {
                *why = ETIMEDOUT;
                break;
            }
            wait = timeout_ms - (int)(now - start);
        }
        if (next < n && (active == 0 || now >= next_at)) {
            struct sockaddr_storage ss;
            socklen_t len = p2f_addr_to_sockaddr(&addrs[next], port, &ss);
            int s = open_socket(&addrs[next], timeout_ms);
            int fl;
            if (s < 0) {  /* for example a system without IPv6 */
                *why = errno;
                next++;
                continue;
            }
            fl = fcntl(s, F_GETFL, 0);
            if (fl < 0 || fcntl(s, F_SETFL, fl | O_NONBLOCK) != 0) {
                *why = errno;
                close(s);
                next++;
                continue;
            }
            p[active].fd = s;
            p[active].events = POLLOUT;
            p[active].revents = 0;
            idx[active] = next++;
            flags[active] = fl;
            if (connect(s, (struct sockaddr *)&ss, len) == 0) {
                won = active++;
                break;
            }
            if (!in_progress(errno)) {
                *why = errno;
                close(s);
                continue;
            }
            active++;
            next_at = now + NEXT_ATTEMPT_MS;
        }
        if (next < n) {
            int until = next_at > now ? (int)(next_at - now) : 0;
            if (wait < 0 || until < wait)
                wait = until;
        }
        r = poll(p, (nfds_t)active, wait);
        if (r < 0 && errno != EINTR) {
            *why = errno;
            break;
        }
        for (i = 0; r > 0 && i < active; i++) {
            int e = 0;
            socklen_t elen = sizeof(e);
            if (!p[i].revents)
                continue;
            if (getsockopt(p[i].fd, SOL_SOCKET, SO_ERROR, &e, &elen) != 0)
                e = errno;
            if (e == 0) {
                won = i;
                break;
            }
            *why = e;
            close(p[i].fd);
            active--;
            p[i] = p[active];
            idx[i] = idx[active];
            flags[i] = flags[active];
            i--;
            next_at = now;  /* do not wait to try the next one */
        }
    }

    for (i = 0; i < active; i++) {
        if (i != won) {
            close(p[i].fd);
        } else if (fcntl(p[i].fd, F_SETFL, flags[i]) != 0) {  /* blocking again */
            *why = errno;
            close(p[i].fd);
        } else {
            fd = p[i].fd;
            *winner = idx[i];
        }
    }
    return fd;
}
