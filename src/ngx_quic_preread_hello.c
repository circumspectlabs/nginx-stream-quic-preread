/* TLS ClientHello field extraction only. QUIC parsing is done by nginx. */
#include "ngx_quic_preread_hello.h"
#include <string.h>

typedef struct {
    const uint8_t *p;
    size_t n;
} qpr_cursor_t;

static int
qpr_take(qpr_cursor_t *c, size_t n, const uint8_t **out)
{
    if (n > c->n) return -1;
    if (out != NULL) *out = c->p;
    c->p += n;
    c->n -= n;
    return 0;
}

static int
qpr_u8(qpr_cursor_t *c, size_t *n)
{
    const uint8_t *p;
    if (qpr_take(c, 1, &p)) return -1;
    *n = p[0];
    return 0;
}

static int
qpr_u16(qpr_cursor_t *c, size_t *n)
{
    const uint8_t *p;
    if (qpr_take(c, 2, &p)) return -1;
    *n = ((size_t)p[0] << 8) | p[1];
    return 0;
}

static int
qpr_vector(qpr_cursor_t *c, size_t width, qpr_cursor_t *v)
{
    size_t n;
    if ((width == 1 ? qpr_u8(c, &n) : qpr_u16(c, &n)) != 0)
        return -1;
    if (qpr_take(c, n, &v->p)) return -1;
    v->n = n;
    return 0;
}

/* Restrict routing values to ordinary DNS hostnames (ASCII / IDNA A-labels).
 * No ports, whitespace, NUL, brackets, trailing dot or empty labels. */
static int
qpr_hostname(const uint8_t *p, size_t n)
{
    size_t i, label = 0;
    if (n == 0 || n > 253) return -1;
    for (i = 0; i < n; i++) {
        unsigned ch = p[i];
        if (ch == '.') {
            if (label == 0 || p[i-1] == '-') return -1;
            label = 0;
            continue;
        }
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
              || (ch >= '0' && ch <= '9') || ch == '-')) return -1;
        if ((label == 0 && ch == '-') || ++label > 63) return -1;
    }
    return (label != 0 && p[n-1] != '-') ? 0 : -1;
}

static int
qpr_sni(qpr_cursor_t ext, qpr_hello_t *out)
{
    qpr_cursor_t list;
    size_t type, n;
    const uint8_t *p;
    /* RFC 6066 defines only host_name (type 0). */
    if (qpr_vector(&ext, 2, &list) || ext.n || !list.n) return -1;
    if (qpr_u8(&list, &type) || type != 0 || qpr_u16(&list, &n)
        || qpr_take(&list, n, &p) || list.n || qpr_hostname(p, n)) return -1;
    out->sni = p;
    out->sni_len = n;
    return 0;
}

static int
qpr_alpn(qpr_cursor_t ext, qpr_hello_t *out)
{
    qpr_cursor_t list, scan;
    size_t n;
    if (qpr_vector(&ext, 2, &list) || ext.n || !list.n) return -1;
    scan = list;
    while (scan.n) {
        if (qpr_u8(&scan, &n) || n == 0 || qpr_take(&scan, n, NULL))
            return -1;
    }
    out->alpn = list.p;
    out->alpn_len = list.n;
    return 0;
}

/* QUIC frame syntax and offset decoding belong to nginx; this just stores
 * already-decoded CRYPTO bytes in a bounded sparse reassembly window. */
int
qpr_collect(uint8_t *crypto, uint8_t *seen, size_t limit, size_t *contiguous,
    uint64_t offset, const uint8_t *data, size_t len)
{
    size_t i, off, n;
    const uint64_t max_offset = (UINT64_C(1) << 62) - 1;
    if (*contiguous > limit || offset > max_offset
        || (uint64_t)len > max_offset - offset) return -1;
    if (!len || offset >= limit) return 0;
    off = (size_t)offset;
    n = len < limit - off ? len : limit - off;
    /* Validate before committing so a rejected overlap changes no bytes. */
    for (i = 0; i < n; i++)
        if (seen[off+i] && crypto[off+i] != data[i]) return -1;
    for (i = 0; i < n; i++) {
        crypto[off+i] = data[i];
        seen[off+i] = 1;
    }
    while (*contiguous < limit && seen[*contiguous]) ++*contiguous;
    return 0;
}

/* Read the available prefix without treating missing bytes as malformed.
 * The handshake's declared body length remains the structural bound.
 * Route as soon as both complete routing extensions are available, even
 * when a later extension (e.g. a large key_share) is still fragmented.
 * If the entire hello is available, retain full structural validation. */
int
qpr_parse_hello(const uint8_t *data, size_t len, size_t limit, qpr_hello_t *out)
{
    size_t body, type, declared, ext_len, consumed;
    qpr_cursor_t c, v, extensions, ext;
    qpr_hello_t result;
    unsigned seen_sni = 0, seen_alpn = 0;
    int full;

    memset(out, 0, sizeof(*out));
    memset(&result, 0, sizeof(result));
    if (limit < 4 || len > limit) return QPR_HELLO_BAD;
    if (len < 4) return QPR_HELLO_AGAIN;
    if (data[0] != 1) return QPR_HELLO_BAD;
    body = ((size_t)data[1] << 16) | ((size_t)data[2] << 8) | data[3];
    if (body > limit - 4 || body < 41) return QPR_HELLO_BAD;
    full = len - 4 >= body;
    c.p = data + 4;
    c.n = full ? body : len - 4;

    /* Each vector is consumed only if its complete prefix is available. */
    if (c.n < 2) goto incomplete_prefix;
    if (c.p[0] != 3 || c.p[1] != 3) return QPR_HELLO_BAD;
    if (qpr_take(&c, 34, NULL) || qpr_vector(&c, 1, &v)) goto incomplete_prefix;
    if (v.n > 32) return QPR_HELLO_BAD;
    if (qpr_vector(&c, 2, &v)) goto incomplete_prefix;
    if (v.n < 2 || (v.n & 1)) return QPR_HELLO_BAD;
    if (qpr_vector(&c, 1, &v)) goto incomplete_prefix;
    if (v.n != 1 || v.p[0] != 0) return QPR_HELLO_BAD;
    if (qpr_u16(&c, &declared)) goto incomplete_prefix;
    consumed = (size_t)(c.p - (data + 4));
    if (consumed > body || declared != body - consumed) return QPR_HELLO_BAD;
    extensions = c;
    if (extensions.n > declared) return QPR_HELLO_BAD;

    /* Validate every available extension against the declared list length.
     * Never dereference a partial extension, including partial SNI/ALPN. */
    while (declared) {
        if (declared < 4) return QPR_HELLO_BAD;
        if (extensions.n < 4) break;
        if (qpr_u16(&extensions, &type) || qpr_u16(&extensions, &ext_len))
            return QPR_HELLO_BAD;
        declared -= 4;
        if (ext_len > declared) return QPR_HELLO_BAD;
        if ((type == 0 && seen_sni) || (type == 16 && seen_alpn))
            return QPR_HELLO_BAD;
        if (extensions.n < ext_len) break;
        ext.n = ext_len;
        if (qpr_take(&extensions, ext_len, &ext.p)) return QPR_HELLO_BAD;
        declared -= ext_len;
        switch (type) {
        case 0:
            if (qpr_sni(ext, &result)) return QPR_HELLO_BAD;
            seen_sni = 1;
            break;
        case 16:
            if (qpr_alpn(ext, &result)) return QPR_HELLO_BAD;
            seen_alpn = 1;
            break;
        default:
            break;
        }
    }
    if (declared) {
        if (full) return QPR_HELLO_BAD;
        if (!seen_sni || !seen_alpn) return QPR_HELLO_AGAIN;
        /* Remaining bytes are not needed for routing. The real TLS peer
         * validates the rest, including any later duplicate extensions. */
    } else if (!seen_sni) {
        return QPR_HELLO_BAD;
    }
    *out = result;
    return QPR_HELLO_OK;

incomplete_prefix:
    return full ? QPR_HELLO_BAD : QPR_HELLO_AGAIN;
}
