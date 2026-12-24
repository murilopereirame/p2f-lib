/*
 * The platform hooks of p2f-lib. The library calls these.
 *   - PS4: the library has none; the app provides all four (P2PS:
 *     ps4/platform_ps4.c).
 *   - Desktop, Android, iOS: the library has POSIX defaults
 *     (src/platform/posix.c). They are weak, so an app can replace any of
 *     them by defining it.
 */
#ifndef P2F_PLATFORM_H
#define P2F_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

#include "p2f.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Provided by the app ---------------------------------------------- */

/* Fill buf with secure random bytes. Return 0 on success. */
int p2f_platform_random(void *buf, size_t len);

/* Resolve a host name with the system resolver. Write up to max addresses
 * (IPv4 and IPv6) to out, best first, and return how many; on failure
 * return -1 and write the reason to err (may be empty).
 * (IP literals, the DNS override and the cache are handled before this;
 * only an IPv6 address with an interface name, fe80::1%eth0, comes here.) */
int p2f_platform_resolve(const char *host, p2f_addr *out, int max,
                         char *err, size_t errlen);

/* Sleep. */
void p2f_platform_sleep_ms(int ms);

/* A monotonic clock in ms (any start point). */
uint64_t p2f_platform_now_ms(void);

/* ---- Provided by the library, for platform code ------------------------ */

/* Ask the DNS server at server:port (an IP address; port 0 is 53) for the
 * A and AAAA records of host, over UDP. Write up to max addresses to out,
 * IPv4 first, and return how many, or -1 with the reason in err. With
 * max = 1 the answer is IPv6 only if the host has no IPv4 address.
 * Useful as a fallback when the system resolver is unreliable. */
int p2f_dns_query(const char *server, uint16_t port, const char *host,
                  int timeout_ms, p2f_addr *out, int max,
                  char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif
