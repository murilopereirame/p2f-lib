/* The p2f client object, URL parsing, JSON requests and folder listing. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "p2f_internal.h"

#define MAX_JSON (8u * 1024u * 1024u)

int p2f_is_retryable(int err)
{
    return err == P2F_ERR_NET || err == P2F_ERR_SHORT ||
           err == P2F_ERR_CHECKSUM;
}

const char *p2f_last_error(const p2f_client *c)
{
    return c ? c->err : "no client";
}

int p2f_last_status(const p2f_client *c)
{
    return c ? c->last_status : 0;
}

/* Read "host", "host:port", "[ipv6]" or "[ipv6]:port" into the client. */
static int parse_authority(p2f_client *c, const char *s, size_t len)
{
    const char *end = s + len, *host = s, *host_end, *port;
    char *zone;
    size_t n;
    int ipv6 = len > 0 && *s == '[';

    if (ipv6) {
        host = s + 1;
        host_end = memchr(host, ']', (size_t)(end - host));
        if (!host_end)
            return -1;
        port = host_end + 1;
        if (port < end && *port != ':')
            return -1;
    } else {
        host_end = memchr(s, ':', len);
        if (!host_end)
            host_end = end;
        port = host_end;
        /* "2001:db8::1" without brackets: the port is not clear. */
        if (port < end && memchr(port + 1, ':', (size_t)(end - port - 1)))
            return -1;
    }
    if (port < end) {
        long v = strtol(port + 1, NULL, 10);
        if (v <= 0 || v > 65535)
            return -1;
        c->port = (uint16_t)v;
    }
    n = (size_t)(host_end - host);
    if (n == 0 || n >= sizeof(c->host))
        return -1;
    memcpy(c->host, host, n);
    c->host[n] = '\0';

    strcpy(c->tls_name, c->host);
    if (!ipv6) {
        strcpy(c->authority, c->host);
        return 0;
    }
    /* A link-local address has a zone: [fe80::1%25eth0] (RFC 6874), or a
     * bare "%". The server must not see it, so it stays out of tls_name. */
    zone = strchr(c->host, '%');
    if (zone) {
        c->tls_name[zone - c->host] = '\0';
        if (strncmp(zone, "%25", 3) == 0 && zone[3])
            memmove(zone + 1, zone + 3, strlen(zone + 3) + 1);
        if (!zone[1])
            return -1;
    }
    {
        p2f_addr a;
        if (p2f_addr_parse(c->tls_name, &a) != 0 || a.family != 6)
            return -1;
    }
    snprintf(c->authority, sizeof(c->authority), "[%s]", c->tls_name);
    return 0;
}

int p2f_client_new(p2f_client **out, const char *base_url, const char *token,
                   int timeout_ms)
{
    p2f_client *c;
    const char *p, *host_end, *path;
    int tls;

    *out = NULL;
    if (!base_url || !token)
        return P2F_ERR_ARG;
    while (*base_url == ' ' || *base_url == '\t')
        base_url++;
    if (strncmp(base_url, "http://", 7) == 0) {
        tls = 0;
        p = base_url + 7;
    } else if (strncmp(base_url, "https://", 8) == 0) {
        tls = 1;
        p = base_url + 8;
    } else {
        return P2F_ERR_ARG;
    }

    c = calloc(1, sizeof(*c));
    if (!c)
        return P2F_ERR_NOMEM;
    p2f_tls_init(c);
    c->tls = tls;
    c->port = tls ? 443 : 80;
    c->timeout_ms = timeout_ms > 0 ? timeout_ms : 30000;
    c->token = strdup(token);
    if (!c->token) {
        p2f_client_free(c);
        return P2F_ERR_NOMEM;
    }

    path = strchr(p, '/');
    host_end = path ? path : p + strlen(p);
    if (parse_authority(c, p, (size_t)(host_end - p)) != 0)
        goto bad;

    if (path) {
        size_t n = strlen(path);
        while (n > 0 && path[n - 1] == '/')
            n--;
        while (n > 0 && (path[n - 1] == ' ' || path[n - 1] == '\n' ||
                         path[n - 1] == '\r'))
            n--;
        if (n >= sizeof(c->base_path))
            goto bad;
        memcpy(c->base_path, path, n);
        c->base_path[n] = '\0';
    }
    *out = c;
    return P2F_OK;

bad:
    p2f_client_free(c);
    return P2F_ERR_ARG;
}

p2f_client *p2f_client_clone(const p2f_client *c)
{
    p2f_client *n = calloc(1, sizeof(*n));
    if (!n)
        return NULL;
    p2f_tls_init(n);
    strcpy(n->host, c->host);
    strcpy(n->tls_name, c->tls_name);
    strcpy(n->authority, c->authority);
    strcpy(n->base_path, c->base_path);
    n->port = c->port;
    n->tls = c->tls;
    n->timeout_ms = c->timeout_ms;
    n->net = c->net;
    n->log = c->log;
    n->log_user = c->log_user;
    n->token = strdup(c->token);
    n->ca_file = c->ca_file ? strdup(c->ca_file) : NULL;
    if (!n->token || (c->ca_file && !n->ca_file)) {
        p2f_client_free(n);
        return NULL;
    }
    return n;
}

void p2f_client_free(p2f_client *c)
{
    if (!c)
        return;
    if (c->token) {
        memset(c->token, 0, strlen(c->token));
        free(c->token);
    }
    p2f_tls_free(c);
    free(c->ca_file);
    free(c);
}

void p2f_client_set_net(p2f_client *c, const p2f_net *net)
{
    if (c)
        c->net = (net && net->connect && net->send && net->recv && net->close)
                     ? net : NULL;
}

void p2f_client_set_log(p2f_client *c, p2f_log_fn log, void *user)
{
    if (c) {
        c->log = log;
        c->log_user = user;
    }
}

int p2f_client_set_ca_file(p2f_client *c, const char *pem_path)
{
    char *dup;
    if (!c || !pem_path || !pem_path[0])
        return P2F_ERR_ARG;
    dup = strdup(pem_path);
    if (!dup)
        return P2F_ERR_NOMEM;
    free(c->ca_file);
    c->ca_file = dup;
    /* Load the new CA on the next request. */
    p2f_tls_free(c);
    p2f_tls_init(c);
    return P2F_OK;
}

int p2f_get_json(p2f_client *c, const char *path_query, char **body)
{
    p2f_http h;
    int rc;

    *body = NULL;
    c->last_status = 0;
    rc = p2f_http_get(c, path_query, 0, c->timeout_ms, &h);
    if (rc != P2F_OK)
        return rc;
    rc = p2f_http_read_all(&h, body, NULL, MAX_JSON);
    p2f_http_close(&h);
    if (rc != P2F_OK)
        return p2f_fail(c, rc, "reading %s failed", path_query);

    if (h.status < 200 || h.status > 299) {
        cJSON *j = cJSON_Parse(*body);
        const cJSON *e = cJSON_GetObjectItemCaseSensitive(j, "error");
        c->last_status = h.status;
        if (cJSON_IsString(e))
            p2f_fail(c, P2F_ERR_HTTP, "HTTP %d: %s", h.status, e->valuestring);
        else
            p2f_fail(c, P2F_ERR_HTTP, "HTTP %d", h.status);
        cJSON_Delete(j);
        free(*body);
        *body = NULL;
        return P2F_ERR_HTTP;
    }
    return P2F_OK;
}

int p2f_get_raw(p2f_client *c, const char *path_query, int timeout_ms,
                int *status, char **body, int *retry_after_ms)
{
    p2f_http h;
    int rc;

    *body = NULL;
    *status = 0;
    *retry_after_ms = 0;
    rc = p2f_http_get(c, path_query, 0, timeout_ms, &h);
    if (rc != P2F_OK)
        return rc;
    rc = p2f_http_read_all(&h, body, NULL, MAX_JSON);
    p2f_http_close(&h);
    if (rc != P2F_OK)
        return p2f_fail(c, rc, "reading %s failed", path_query);
    *status = h.status;
    *retry_after_ms = h.retry_after_ms;
    return P2F_OK;
}

/* ---- Mounts ----------------------------------------------------------- */

size_t p2f_mount_len(const char *remote)
{
    const size_t n = sizeof(P2F_MOUNT_PREFIX) - 1;
    /* A listing never gives a path with "//" in it, so this is no folder. */
    if (strncmp(remote, P2F_MOUNT_PREFIX, n) != 0)
        return 0;
    return n + strcspn(remote + n, "/");
}

char *p2f_remote_query(const char *endpoint, const char *remote)
{
    const size_t n = sizeof(P2F_MOUNT_PREFIX) - 1;
    size_t len = p2f_mount_len(remote);
    char *path, *mount = NULL, *name, *out = NULL;

    path = p2f_urlencode(remote + len + (len && remote[len] == '/'));
    if (len) {
        name = malloc(len - n + 1);
        if (name) {
            memcpy(name, remote + n, len - n);
            name[len - n] = '\0';
            mount = p2f_urlencode(name);
            free(name);
        }
    }
    if (path && (!len || mount)) {
        size_t size = strlen(endpoint) + strlen(path) + (mount ? strlen(mount) : 0) + 16;
        out = malloc(size);
        if (out)
            snprintf(out, size, "%s?path=%s%s%s", endpoint, path,
                     mount ? "&mount=" : "", mount ? mount : "");
    }
    free(path);
    free(mount);
    return out;
}

/* Can the name be used in a path? The server reads digits as an id first, a
 * name of dots looks like "..", and a "/" would end it. */
static int plain_name(const char *s)
{
    return s[strspn(s, "0123456789")] && s[strspn(s, ".")] && !strchr(s, '/');
}

/* The mount that the server's admin set for this user; 0: none. */
static double user_mount(p2f_client *c)
{
    char *body = NULL;
    double id = 0;
    if (p2f_get_json(c, "/api/me", &body) == P2F_OK) {
        cJSON *j = cJSON_Parse(body);
        const cJSON *v = cJSON_GetObjectItemCaseSensitive(j, "defaultMountId");
        if (cJSON_IsNumber(v))
            id = v->valuedouble;
        cJSON_Delete(j);
    }
    free(body);
    return id;
}

int p2f_mounts(p2f_client *c, p2f_mount **mounts, size_t *count)
{
    char *body = NULL;
    cJSON *j;
    const cJSON *arr, *it;
    p2f_mount *list;
    size_t n = 0, start = 0;
    double mine;
    int rc, found = 0;

    *mounts = NULL;
    *count = 0;
    rc = p2f_get_json(c, "/api/mounts", &body);
    if (rc != P2F_OK)
        return rc;
    j = cJSON_Parse(body);
    free(body);
    arr = cJSON_GetObjectItemCaseSensitive(j, "mounts");
    if (!cJSON_IsArray(arr)) {
        cJSON_Delete(j);
        return p2f_fail(c, P2F_ERR_PROTO, "the answer has no mounts");
    }
    list = calloc((size_t)cJSON_GetArraySize(arr) + 1, sizeof(*list));
    if (!list) {
        cJSON_Delete(j);
        return P2F_ERR_NOMEM;
    }
    /* Only a choice between several needs the user's own. */
    mine = cJSON_GetArraySize(arr) > 1 ? user_mount(c) : 0;
    cJSON_ArrayForEach(it, arr) {
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(it, "id");
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(it, "name");
        p2f_mount *m = &list[n];
        size_t size;
        if (!cJSON_IsNumber(id) || !cJSON_IsString(name) || !name->valuestring[0])
            continue;
        m->is_default = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(it, "isDefault"));
        size = strlen(name->valuestring) + 48;
        m->name = strdup(name->valuestring);
        m->path = malloc(size);
        n++;
        if (!m->name || !m->path) {
            p2f_mounts_free(list, n);
            cJSON_Delete(j);
            return P2F_ERR_NOMEM;
        }
        if (m->is_default)
            m->path[0] = '\0';
        else if (plain_name(m->name))
            snprintf(m->path, size, P2F_MOUNT_PREFIX "%s", m->name);
        else
            snprintf(m->path, size, P2F_MOUNT_PREFIX "%.0f", id->valuedouble);
        if (mine > 0 && id->valuedouble == mine) {
            start = n - 1;
            found = 1;
        } else if (m->is_default && !found) {
            start = n - 1;
        }
    }
    cJSON_Delete(j);
    if (n)
        list[start].is_start = 1;
    *mounts = list;
    *count = n;
    return P2F_OK;
}

void p2f_mounts_free(p2f_mount *mounts, size_t count)
{
    size_t i;
    if (!mounts)
        return;
    for (i = 0; i < count; i++) {
        free(mounts[i].name);
        free(mounts[i].path);
    }
    free(mounts);
}

/* ---- Listing ---------------------------------------------------------- */

int p2f_list(p2f_client *c, const char *path, p2f_entry **entries,
             size_t *count)
{
    char *body = NULL, *pq;
    cJSON *j, *arr, *it;
    p2f_entry *list;
    size_t n = 0, i = 0;
    int rc;

    *entries = NULL;
    *count = 0;
    pq = p2f_remote_query("/api/list", path ? path : "");
    if (!pq)
        return P2F_ERR_NOMEM;
    rc = p2f_get_json(c, pq, &body);
    free(pq);
    if (rc != P2F_OK)
        return rc;

    j = cJSON_Parse(body);
    free(body);
    arr = cJSON_GetObjectItemCaseSensitive(j, "entries");
    if (!cJSON_IsArray(arr)) {
        cJSON_Delete(j);
        return p2f_fail(c, P2F_ERR_PROTO, "listing has no entries");
    }
    n = (size_t)cJSON_GetArraySize(arr);
    list = calloc(n ? n : 1, sizeof(*list));
    if (!list) {
        cJSON_Delete(j);
        return P2F_ERR_NOMEM;
    }
    cJSON_ArrayForEach(it, arr) {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(it, "name");
        const cJSON *type = cJSON_GetObjectItemCaseSensitive(it, "type");
        const cJSON *size = cJSON_GetObjectItemCaseSensitive(it, "size");
        if (!cJSON_IsString(name) || !cJSON_IsString(type))
            continue;
        list[i].name = strdup(name->valuestring);
        if (!list[i].name) {
            p2f_entries_free(list, i);
            cJSON_Delete(j);
            return P2F_ERR_NOMEM;
        }
        list[i].is_dir = strcmp(type->valuestring, "dir") == 0;
        list[i].size = (cJSON_IsNumber(size) && !list[i].is_dir)
                           ? (int64_t)size->valuedouble : -1;
        i++;
    }
    cJSON_Delete(j);
    *entries = list;
    *count = i;
    return P2F_OK;
}

void p2f_entries_free(p2f_entry *entries, size_t count)
{
    size_t i;
    if (!entries)
        return;
    for (i = 0; i < count; i++)
        free(entries[i].name);
    free(entries);
}
