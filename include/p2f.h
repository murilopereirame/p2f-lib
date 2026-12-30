/*
 * p2f-lib - the client library of the peer-to-file protocol.
 *
 * Portable C. The same code builds for desktop (Linux, macOS), for the
 * PS4 (OpenOrbis) and for WebAssembly (the JavaScript package wraps the
 * WebAssembly build). The protocol:
 *
 *   - Bearer token authentication.
 *   - Resumable downloads (HTTP Range on the /api/raw webseed).
 *   - AES-256-CTR decrypt as the bytes arrive. The key is ECDH-wrapped
 *     (P-256 / HKDF-SHA256 / AES-256-GCM) per transfer.
 *   - SHA-256 check of each finished file. A file that fails it is
 *     repaired: each piece is checked against the torrent's piece hashes
 *     and only the missing or damaged pieces are fetched again.
 *
 * Transport: http:// or https:// (TLS 1.2, mbedTLS). For HTTPS the server
 * certificate is checked against a built-in Mozilla CA bundle, or against
 * a CA file that you set with p2f_client_set_ca_file().
 */
#ifndef P2F_H
#define P2F_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Result codes. Zero is success; all errors are negative. */
enum {
    P2F_OK = 0,
    P2F_ERR_ARG = -1,       /* bad argument or bad URL */
    P2F_ERR_NET = -2,       /* connect, send or receive failed (retry) */
    P2F_ERR_HTTP = -3,      /* the server sent a non-2xx status */
    P2F_ERR_PROTO = -4,     /* the response was not in the expected form */
    P2F_ERR_CRYPTO = -5,    /* key exchange or unwrap failed */
    P2F_ERR_IO = -6,        /* local file system error */
    P2F_ERR_ABORT = -7,     /* the progress callback asked to stop */
    P2F_ERR_SHORT = -8,     /* the file is incomplete (retry resumes it) */
    P2F_ERR_CHECKSUM = -9,  /* SHA-256 mismatch that the repair could not
                               fix; the file was removed */
    P2F_ERR_NOMEM = -10,
    P2F_ERR_NOTFOUND = -11, /* the remote path does not exist */
    P2F_ERR_TLS = -12       /* TLS setup failed or the certificate is not
                               trusted (see p2f_last_error) */
};

/* True for errors where a new call can continue the download. */
int p2f_is_retryable(int err);

/* The library version, for example "0.2.0". */
const char *p2f_version(void);

/* ---- Shared policy ---------------------------------------------------- */
/* Pure functions with no I/O. The C download and the JavaScript package
 * both use them, so both behave the same way. */

typedef struct {
    int skip;       /* the local file is complete */
    int64_t start;  /* the plaintext byte offset to continue from */
    int append;     /* add to the local file (1) or write it new (0) */
} p2f_resume_plan;

/* The local size and the remote size -> what to do with the file. */
p2f_resume_plan p2f_plan_resume(int64_t existing, int64_t size);

/*
 * The metadata request (/api/torrent) did not give the metadata yet.
 * Return the milliseconds to wait before the next try, or -1 when the
 * answer is final.
 *
 *   status          the HTTP status, or 0 for a network error or timeout
 *   from_p2f        1 if the body is a peer-to-file JSON answer. A 404 page
 *                   from something else (a reverse proxy whose upstream is
 *                   busy) is retried a few times; a 404 from the server is
 *                   final.
 *   attempt         1 for the first failure, 2 for the second, ...
 *   retry_after_ms  the Retry-After header in ms, or 0
 *
 * 202 means "the server is still preparing this file" (it reads and hashes
 * the whole file once). 0, 408, 429, 5xx and Cloudflare 52x are retried
 * with a backoff of 2, 4, 8 ... 30 seconds.
 */
int p2f_retry_delay_ms(int status, int from_p2f, int attempt,
                       int retry_after_ms);

typedef struct p2f_client p2f_client;

/*
 * Make a client.
 *   base_url    "http://10.0.0.1:8000" or "https://files.example.com"
 *               (an optional path prefix is kept)
 *   token       an API token that starts with "p2f_"
 *   timeout_ms  timeout of short requests (info, list, metadata);
 *               0 means 30000
 */
int p2f_client_new(p2f_client **out, const char *base_url,
                   const char *token, int timeout_ms);
void p2f_client_free(p2f_client *c);

/*
 * HTTPS only: trust the certificates in this PEM file instead of the
 * built-in Mozilla CA bundle. Use it for a private CA or a self-signed
 * server certificate. Call it before the first request.
 */
int p2f_client_set_ca_file(p2f_client *c, const char *pem_path);

/*
 * Use this DNS server ("1.1.1.1", "192.168.1.1:53", "2606:4700:4700::1111"
 * or "[2606:4700:4700::1111]:53") for all host names,
 * instead of the system resolver. NULL or "" goes back to the system
 * resolver. This setting is global (all clients).
 */
int p2f_set_dns_server(const char *server);

/* An IP address. */
typedef struct p2f_addr {
    uint8_t family;     /* 4 or 6 */
    uint8_t ip[16];     /* network order; IPv4 uses the first 4 bytes */
    uint32_t scope_id;  /* interface of an IPv6 link-local address, else 0 */
} p2f_addr;

/*
 * A custom network for this client's connections, for example a userspace
 * VPN (P2PS uses it for WireGuard). Every hook gets `ctx`. A hook can
 * answer P2F_NET_PASS to let the library use the system sockets for that
 * host or address (for example an address outside the tunnel).
 *
 *   resolve  optional (NULL: the normal resolver). Write up to max
 *            addresses of host to out, best first, and return how many,
 *            or P2F_NET_PASS, or -1 with the reason in err.
 *   connect  open a TCP connection to addr:port. Return a handle >= 0,
 *            P2F_NET_PASS, or -1 with the reason in err. It is called for
 *            each address of the host until one connects. If all pass, the
 *            system sockets are used; after a -1 they are not. timeout_ms
 *            (0 = none) is also the send and receive timeout of the
 *            connection.
 *   send     like send() on a blocking socket: bytes sent (> 0) or -1.
 *   recv     like recv(): bytes (> 0), 0 when the peer closed, or -1
 *            (error or timeout).
 *   close    close the handle.
 *
 * The hooks can be called from any thread that uses the client, and from
 * the threads of a download over several connections. Set it
 * before the first request; NULL goes back to the system sockets. The
 * library keeps the pointer, so `net` must outlive the client.
 */
#define P2F_NET_PASS (-2)
typedef struct p2f_net {
    void *ctx;
    int (*resolve)(void *ctx, const char *host, p2f_addr *out, int max,
                   char *err, size_t errlen);
    int (*connect)(void *ctx, const p2f_addr *addr, uint16_t port,
                   int timeout_ms, char *err, size_t errlen);
    long (*send)(void *ctx, int handle, const void *buf, size_t len);
    long (*recv)(void *ctx, int handle, void *buf, size_t len);
    void (*close)(void *ctx, int handle);
} p2f_net;
void p2f_client_set_net(p2f_client *c, const p2f_net *net);

/*
 * A log of this client's requests, one line for each: what was asked, the
 * answer, and the address and server that gave it. Never the token. It is
 * called on the thread that makes the request: a download over several
 * connections makes them from its own threads, also at the same time. NULL
 * turns it off.
 */
typedef void (*p2f_log_fn)(void *user, const char *line);
void p2f_client_set_log(p2f_client *c, p2f_log_fn log, void *user);

/* A text description of the last error on this client. */
const char *p2f_last_error(const p2f_client *c);
/* The HTTP status of the last P2F_ERR_HTTP, else 0. */
int p2f_last_status(const p2f_client *c);

/* ---- Mounts ----------------------------------------------------------- */
/*
 * A server can share several folders ("mounts"). One of them is its default
 * mount: a plain remote path ("games/a.pkg") is in that one. To reach
 * another one, put its name in front: "mount://Movies/2024/a.mkv", or
 * "mount://Movies" for its top folder. Every function here that takes a
 * remote path takes both forms.
 */
#define P2F_MOUNT_PREFIX "mount://"

typedef struct {
    char *name;
    char *path;      /* its top folder: "" or "mount://..." */
    int is_default;  /* the server's default mount (path is "") */
    int is_start;    /* open this one first: the one set for this user, else
                        the default one, else the first */
} p2f_mount;

/*
 * The mounts that this token can reach; there can be none. A server from
 * before mounts gives P2F_ERR_HTTP (404). Free with p2f_mounts_free.
 */
int p2f_mounts(p2f_client *c, p2f_mount **mounts, size_t *count);
void p2f_mounts_free(p2f_mount *mounts, size_t count);

/* The length of the mount part of a remote path ("mount://Movies" of
 * "mount://Movies/2024"); 0 for a plain path. */
size_t p2f_mount_len(const char *remote);

/* ---- Listing ---------------------------------------------------------- */

typedef struct {
    char *name;
    int is_dir;
    int64_t size;  /* -1 for a folder */
} p2f_entry;

/* List a remote folder. "" is the top folder of the default mount. Free with p2f_entries_free. */
int p2f_list(p2f_client *c, const char *path,
             p2f_entry **entries, size_t *count);
void p2f_entries_free(p2f_entry *entries, size_t count);

/* ---- Download --------------------------------------------------------- */

typedef struct {
    uint64_t bytes_done;
    uint64_t bytes_total;
    int files_done;
    int files_total;
    const char *current;  /* the remote path in progress, or NULL */
    /* 1 while the server prepares the current file (a large file takes a
     * while the first time). prepare_done / prepare_total are the bytes the
     * server has read so far, when it says (else 0). */
    int preparing;
    uint64_t prepare_done;
    uint64_t prepare_total;
    /* Repair of the current file (it failed the checksum, or a full-size
     * copy on disk is being checked). P2F_REPAIR_NONE when not repairing.
     * repair_done / repair_total: pieces checked (P2F_REPAIR_VERIFYING) or
     * fetched again (P2F_REPAIR_FETCHING). */
    int repair_phase;
    uint32_t repair_done;
    uint32_t repair_total;
} p2f_progress;

enum {
    P2F_REPAIR_NONE = 0,
    P2F_REPAIR_VERIFYING = 1,  /* checking each piece of the local file */
    P2F_REPAIR_FETCHING = 2    /* fetching the damaged pieces again */
};

#define P2F_DEFAULT_CONNECTIONS 4
#define P2F_MAX_CONNECTIONS 16

/* Return non-zero to stop. The bytes on disk are kept for a resume. */
typedef int (*p2f_progress_fn)(const p2f_progress *p, void *user);

typedef struct {
    p2f_progress_fn on_progress;  /* may be NULL */
    void *user;
    /* 1 = check SHA-256 (the default if opts is NULL). It also checks a
     * full-size file already on disk before it is skipped. */
    int verify;
    int idle_timeout_ms;  /* drop a stalled stream; 0 means 60000 */
    /* Stop waiting for the server to prepare a file after this many ms
     * (P2F_ERR_NET, so a retry continues). 0 means wait until the progress
     * callback stops the download. */
    int prepare_timeout_ms;
    /* 1 = do not repair: a file that fails the checksum is removed and
     * P2F_ERR_CHECKSUM returned (the next call downloads it again). 0 (the
     * default) fetches only its missing or damaged pieces again. */
    int no_repair;
    /* How many connections to the server fetch one file at the same time, 1
     * to P2F_MAX_CONNECTIONS; 0 means P2F_DEFAULT_CONNECTIONS. More
     * than one helps on a long or lossy path, where a single one does not
     * fill the line. Small files use one. Each needs 8 MiB of
     * memory and a thread. on_progress still comes on the calling thread. */
    int connections;
} p2f_download_opts;

/*
 * Download a remote file or folder into local_dir. The result is
 * local_dir/<basename of remote>. A second call after an error resumes.
 * out_local (may be NULL) receives the local path.
 */
int p2f_download_path(p2f_client *c, const char *remote,
                      const char *local_dir, const p2f_download_opts *opts,
                      char *out_local, size_t out_local_len);

/* ---- Reading a remote file piece by piece ------------------------------ */
/*
 * Read any part of a remote file without saving it, for example to stream
 * it to something else. The unit is a torrent piece (256 KiB to 8 MiB,
 * larger for larger files): each one is checked against its hash and
 * decrypted before it is given to you.
 */
typedef struct p2f_file p2f_file;

/*
 * Get what is needed to read the file: its key, size and piece hashes. Like
 * a download it can wait for the server to prepare the file; opts (may be
 * NULL) gives the progress callback and prepare_timeout_ms for that.
 * P2F_ERR_PROTO if the server does not send piece hashes. Free it with
 * p2f_file_close.
 */
int p2f_file_open(p2f_client *c, const char *remote,
                  const p2f_download_opts *opts, p2f_file **out);
void p2f_file_close(p2f_file *f);

int64_t p2f_file_size(const p2f_file *f);
/* The size of every piece but the last, which can be shorter. */
int64_t p2f_file_piece_size(const p2f_file *f);
size_t p2f_file_piece_count(const p2f_file *f);

/*
 * Called while p2f_file_fetch works: with bytes > 0 when that many more
 * arrived for piece index (not checked yet), and once with ready = 1 when
 * the piece is complete, checked and decrypted. Return non-zero to stop.
 */
typedef int (*p2f_piece_fn)(void *user, size_t index, size_t bytes, int ready);

/*
 * Fetch count pieces, from piece first on, with one request. bufs[i] gets
 * piece first + i and has room for a whole piece. Until its ready call, a
 * buffer holds data that must not be used.
 *
 * There are no retries here: after a retryable error (p2f_is_retryable;
 * P2F_ERR_CHECKSUM means that a piece was damaged on the way) ask again
 * for the pieces that were not ready. A 404 is retryable here, because the
 * server had the file when it was opened: limit the number of tries.
 *
 * A p2f_file does not change after it is opened, so several threads can
 * fetch from one file at the same time, each with its own p2f_client for
 * the same server.
 */
int p2f_file_fetch(p2f_client *c, const p2f_file *f, size_t first, size_t count,
                   uint8_t *const *bufs, int idle_timeout_ms,
                   p2f_piece_fn on_piece, void *user);

#ifdef __cplusplus
}
#endif

#endif
