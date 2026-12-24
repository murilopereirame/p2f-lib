/* Default platform hooks (include/p2f_platform.h) for POSIX systems:
 * Linux, macOS, Android and iOS. They are weak symbols, so an app that
 * defines its own version of a hook replaces the default. Console apps
 * (the PS4) link a library without this file and provide all of them. */
#include <stdio.h>
#include <string.h>
#include <netdb.h>
#include <sys/socket.h>
#include <time.h>

#include "p2f_internal.h"

#define P2F_WEAK __attribute__((weak))

P2F_WEAK int p2f_platform_random(void *buf, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    size_t n;
    if (!f)
        return -1;
    n = fread(buf, 1, len, f);
    fclose(f);
    return n == len ? 0 : -1;
}

P2F_WEAK int p2f_platform_resolve(const char *host, p2f_addr *out, int max,
                         char *err, size_t errlen)
{
    struct addrinfo hints, *res = NULL, *ai;
    int rc, n = 0;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;  /* sorted: the best address first */
    hints.ai_socktype = SOCK_STREAM;
    rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc == EAI_AGAIN || rc == EAI_FAIL) {
        /* Some DNS servers fail on AAAA questions: ask only for IPv4. */
        hints.ai_family = AF_INET;
        rc = getaddrinfo(host, NULL, &hints, &res);
    }
    if (rc != 0 || !res) {
        snprintf(err, errlen, "%s", gai_strerror(rc));
        return -1;
    }
    for (ai = res; ai && n < max; ai = ai->ai_next)
        if (p2f_addr_from_sockaddr(ai->ai_addr, &out[n]) == 0)
            n++;
    freeaddrinfo(res);
    if (n == 0) {
        snprintf(err, errlen, "no IP address");
        return -1;
    }
    return n;
}

P2F_WEAK void p2f_platform_sleep_ms(int ms)
{
    struct timespec ts;
    if (ms <= 0)
        return;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0)
        ;
}

P2F_WEAK uint64_t p2f_platform_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
