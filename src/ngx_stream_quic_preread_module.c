/* Native QUIC Initial preread for nginx stream UDP proxying.
 * Target: nginx release-1.31.10, Linux, static or dynamic stream add-on; embedded native QUIC.
 * No QUIC endpoint, no generated packets, no TLS termination.
 */
#include "ngx_stream_quic_preread_module.h"
#include "ngx_quic_preread_hello.h"

#define QPR_MAX_DATAGRAM   65535
#define QPR_MAX_PACKETS    128
#define QPR_MAX_DATAGRAMS  64

typedef struct {
    ngx_flag_t enabled;
    size_t buffer_size;
    ngx_msec_t timeout;
} qpr_srv_conf_t;

typedef struct {
    ngx_quic_keys_t keys;
    uint64_t largest_pn;
    u_char *crypto;
    u_char *seen;
    size_t contiguous;
    size_t limit;
    size_t bytes;
    ngx_uint_t datagrams;
    ngx_uint_t packets;
    ngx_uint_t decrypted;
    ngx_uint_t decrypt_failed;
    uint32_t version;
    u_char dcid[20], scid[20];
    size_t dcid_len, scid_len;
    unsigned keyed:1;
} qpr_work_t;

typedef struct {
    ngx_stream_session_t *session;
    qpr_work_t *work;
    ngx_event_t timer;
    ngx_chain_t *extra;
    ngx_chain_t **tail;
    ngx_uint_t extra_count;
    ngx_buf_t *first;
    ngx_str_t server_name, version, alpn, dcid, scid;
    unsigned complete:1;
} qpr_ctx_t;

/* nginx worker event callbacks execute serially; no pointers into these
 * scratch buffers are retained beyond the current callback. */
static u_char qpr_wire[QPR_MAX_DATAGRAM];
static u_char qpr_plain[QPR_MAX_DATAGRAM];
static ngx_stream_filter_pt qpr_next_filter;

static ngx_int_t qpr_handler(ngx_stream_session_t *s);
static void qpr_read(ngx_event_t *ev);
static void qpr_timeout(ngx_event_t *ev);
static void qpr_cleanup(void *data);
static ngx_int_t qpr_filter(ngx_stream_session_t *s, ngx_chain_t *in,
    ngx_uint_t from_upstream);
static ngx_int_t qpr_add_variables(ngx_conf_t *cf);
static ngx_int_t qpr_init(ngx_conf_t *cf);
static ngx_int_t qpr_variable(ngx_stream_session_t *s,
    ngx_stream_variable_value_t *v, uintptr_t data);
static void *qpr_create_conf(ngx_conf_t *cf);
static char *qpr_merge_conf(ngx_conf_t *cf, void *parent, void *child);

static ngx_command_t qpr_commands[] = {
    { ngx_string("quic_preread"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot, NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(qpr_srv_conf_t, enabled), NULL },
    { ngx_string("quic_preread_buffer_size"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_size_slot, NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(qpr_srv_conf_t, buffer_size), NULL },
    { ngx_string("quic_preread_timeout"),
      NGX_STREAM_MAIN_CONF|NGX_STREAM_SRV_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_msec_slot, NGX_STREAM_SRV_CONF_OFFSET,
      offsetof(qpr_srv_conf_t, timeout), NULL },
    ngx_null_command
};

static ngx_stream_module_t qpr_module_ctx = {
    qpr_add_variables, qpr_init, NULL, NULL, qpr_create_conf, qpr_merge_conf
};

ngx_module_t ngx_stream_quic_preread_module = {
    NGX_MODULE_V1, &qpr_module_ctx, qpr_commands, NGX_STREAM_MODULE,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NGX_MODULE_V1_PADDING
};

static ngx_stream_variable_t qpr_variables[] = {
    { ngx_string("quic_preread_server_name"), NULL, qpr_variable,
      offsetof(qpr_ctx_t, server_name), NGX_STREAM_VAR_NOCACHEABLE, 0 },
    { ngx_string("quic_preread_version"), NULL, qpr_variable,
      offsetof(qpr_ctx_t, version), NGX_STREAM_VAR_NOCACHEABLE, 0 },
    { ngx_string("quic_preread_alpn_protocols"), NULL, qpr_variable,
      offsetof(qpr_ctx_t, alpn), NGX_STREAM_VAR_NOCACHEABLE, 0 },
    { ngx_string("quic_preread_dcid"), NULL, qpr_variable,
      offsetof(qpr_ctx_t, dcid), NGX_STREAM_VAR_NOCACHEABLE, 0 },
    { ngx_string("quic_preread_scid"), NULL, qpr_variable,
      offsetof(qpr_ctx_t, scid), NGX_STREAM_VAR_NOCACHEABLE, 0 },
    { ngx_null_string, NULL, NULL, 0, 0, 0 }
};

static void
qpr_release_work(qpr_ctx_t *ctx)
{
    ngx_pool_t *pool = ctx->session->connection->pool;
    qpr_work_t *w = ctx->work;
    if (w == NULL) return;
    ngx_quic_keys_cleanup(&w->keys);
    if (w->crypto) (void) ngx_pfree(pool, w->crypto);
    if (w->seen) (void) ngx_pfree(pool, w->seen);
    ctx->work = NULL;
    (void) ngx_pfree(pool, w);
}

static void
qpr_cleanup(void *data)
{
    qpr_ctx_t *ctx = data;
    if (ctx->timer.timer_set) ngx_del_timer(&ctx->timer);
    /* Pool destruction: release external crypto allocations, not pool blocks. */
    if (ctx->work != NULL) {
        ngx_quic_keys_cleanup(&ctx->work->keys);
        ctx->work = NULL;
    }
}

static ngx_int_t
qpr_hex(ngx_pool_t *pool, ngx_str_t *out, const u_char *p, size_t n)
{
    if (!n) {
        ngx_str_null(out);
        return NGX_OK;
    }
    out->data = ngx_pnalloc(pool, 2 * n);
    if (out->data == NULL) return NGX_ERROR;
    out->len = 2 * n;
    (void) ngx_hex_dump(out->data, (u_char *) p, n);
    return NGX_OK;
}

static ngx_int_t
qpr_publish(qpr_ctx_t *ctx, const qpr_hello_t *hello)
{
    ngx_pool_t *pool = ctx->session->connection->pool;
    qpr_work_t *w = ctx->work;
    u_char *p, *start;
    const uint8_t *a;
    size_t i, n, left;

    ctx->server_name.data = ngx_pnalloc(pool, hello->sni_len);
    if (ctx->server_name.data == NULL) return NGX_ERROR;
    ctx->server_name.len = hello->sni_len;
    for (i = 0; i < hello->sni_len; i++)
        ctx->server_name.data[i] = ngx_tolower(hello->sni[i]);

    ctx->version.data = ngx_pnalloc(pool, 10);
    if (ctx->version.data == NULL) return NGX_ERROR;
    p = ngx_sprintf(ctx->version.data, "0x%08xD", w->version);
    ctx->version.len = p - ctx->version.data;
    if (qpr_hex(pool, &ctx->dcid, w->dcid, w->dcid_len) != NGX_OK
        || qpr_hex(pool, &ctx->scid, w->scid, w->scid_len) != NGX_OK)
        return NGX_ERROR;

    ctx->alpn.data = (u_char *)"";
    if (hello->alpn_len) {
        start = ngx_pnalloc(pool, hello->alpn_len);
        if (start == NULL) return NGX_ERROR;
        p = start;
        a = hello->alpn;
        left = hello->alpn_len;
        while (left) {
            n = *a++;
            if (p != start) *p++ = ',';
            p = ngx_cpymem(p, a, n);
            a += n;
            left -= n + 1;
        }
        ctx->alpn.data = start;
        ctx->alpn.len = p - start;
    }
    ctx->complete = 1;
    ngx_log_error(NGX_LOG_INFO, ctx->session->connection->log, 0,
                  "quic preread: SNI extracted sni=\"%V\" alpn_bytes=%uz version=%V "
                  "datagrams=%ui wire=%uz crypto_contiguous=%uz",
                  &ctx->server_name, ctx->alpn.len, &ctx->version,
                  w->datagrams, w->bytes, w->contiguous);
    qpr_release_work(ctx);
    return NGX_OK;
}

/* Collect authenticated Initial CRYPTO frames by absolute offset.
 * Identical retransmissions are accepted; conflicting overlaps are rejected.
 * All native frame types are walked before metadata can be published. */
static ngx_int_t
qpr_frames(qpr_work_t *w, ngx_quic_header_t *pkt)
{
    ngx_quic_frame_t frame;
    ngx_buf_t b;
    ngx_chain_t chain;
    u_char *p, *end;
    uint64_t offset, length;
    ssize_t used;

    p = pkt->payload.data;
    end = p + pkt->payload.len;
    while (p < end) {
        ngx_memzero(&frame, sizeof(frame));
        ngx_memzero(&b, sizeof(b));
        b.temporary = 1;
        chain.buf = &b;
        chain.next = NULL;
        frame.data = &chain;
        used = ngx_quic_parse_frame(pkt, p, end, &frame);
        if (used <= 0 || (size_t) used > (size_t)(end - p)) {
            ngx_log_error(NGX_LOG_INFO, pkt->log, 0,
                          "quic preread: frame parse failed rc=%z type=0x%xL",
                          used, (uint64_t)frame.type);
            return NGX_STREAM_BAD_REQUEST;
        }
        p += used;
        if (frame.type != NGX_QUIC_FT_CRYPTO) continue;
        offset = frame.u.crypto.offset;
        length = frame.u.crypto.length;
        if (length != (uint64_t)(b.last - b.pos)
            || qpr_collect(w->crypto, w->seen, w->limit, &w->contiguous,
                           offset, b.pos, (size_t)length) != 0) {
            ngx_log_error(NGX_LOG_INFO, pkt->log, 0,
                          "quic preread: invalid CRYPTO offset=%uL length=%uL",
                          offset, length);
            return NGX_STREAM_BAD_REQUEST;
        }
        ngx_log_error(NGX_LOG_INFO, pkt->log, 0,
                      "quic preread: CRYPTO offset=%uL length=%uL contiguous=%uz",
                      offset, length, w->contiguous);
    }
    return NGX_OK;
}

static ngx_int_t
qpr_datagram(qpr_ctx_t *ctx, ngx_buf_t *original)
{
    ngx_connection_t *c = ctx->session->connection;
    qpr_work_t *w = ctx->work;
    ngx_quic_header_t pkt;
    ngx_buf_t raw;
    qpr_hello_t hello;
    ngx_int_t rc;
    u_char *p;
    size_t n;

    n = original->last - original->pos;
    if (!n || n > w->limit - w->bytes || n > QPR_MAX_DATAGRAM
        || w->datagrams >= QPR_MAX_DATAGRAMS) {
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "quic preread: datagram/buffer limit: len=%uz wire=%uz limit=%uz",
                      n, w->bytes, w->limit);
        return NGX_STREAM_BAD_REQUEST;
    }
    w->bytes += n;
    w->datagrams++;
    ngx_log_error(NGX_LOG_INFO, c->log, 0,
                  "quic preread: datagram=%ui len=%uz wire=%uz",
                  w->datagrams, n, w->bytes);
    raw = *original; /* parser advances raw.pos, never the forwarding buffer */
    p = raw.pos;
    while (p < raw.last) {
        if (++w->packets > QPR_MAX_PACKETS) {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "quic preread: packet limit reached");
            return NGX_STREAM_BAD_REQUEST;
        }
        if (!ngx_quic_long_pkt(*p)) {
            if (!w->keyed) {
                ngx_log_error(NGX_LOG_INFO, c->log, 0,
                              "quic preread: short-header packet without an Initial");
                return NGX_STREAM_BAD_REQUEST;
            }
            break; /* a short-header packet consumes the rest of the datagram */
        }
        ngx_memzero(&pkt, sizeof(pkt));
        pkt.log = c->log;
        pkt.raw = &raw;
        pkt.data = p;
        pkt.len = raw.last - p;
        pkt.flags = *p;
        pkt.first = (p == original->pos);
        raw.pos = p + 1;
        rc = ngx_quic_parse_packet(&pkt);
        if (rc != NGX_OK) {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "quic preread: packet parse failed rc=%i version=0x%08xD flags=0x%xd",
                          rc, pkt.version, (unsigned int)pkt.flags);
            return NGX_STREAM_BAD_REQUEST;
        }
        if (!pkt.len || pkt.len > (size_t)(raw.last - p)
            || raw.pos > p + pkt.len) {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "quic preread: invalid native packet bounds");
            return NGX_STREAM_BAD_REQUEST;
        }
        p += pkt.len;

        if (pkt.level != NGX_QUIC_ENCRYPTION_INITIAL) {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "quic preread: skipping non-Initial level=%ui",
                          (ngx_uint_t)pkt.level);
            raw.pos = p;
            continue; /* e.g. coalesced 0-RTT: relay but cannot inspect */
        }
        if (pkt.dcid.len < 8 || pkt.dcid.len > sizeof(w->dcid)
            || pkt.scid.len > sizeof(w->scid)) {
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "quic preread: invalid CID lengths dcid=%uz scid=%uz",
                          pkt.dcid.len, pkt.scid.len);
            return NGX_STREAM_BAD_REQUEST;
        }
        if (w->keyed) {
            if (pkt.version != w->version || pkt.dcid.len != w->dcid_len
                || pkt.scid.len != w->scid_len
                || ngx_memcmp(pkt.dcid.data, w->dcid, w->dcid_len)
                || ngx_memcmp(pkt.scid.data, w->scid, w->scid_len)) {
                ngx_log_error(NGX_LOG_INFO, c->log, 0,
                              "quic preread: Initial version or CID changed before routing");
                return NGX_STREAM_BAD_REQUEST;
            }
        } else {
            if (ngx_quic_keys_set_initial_secret(&w->keys, &pkt.dcid, c->log)
                != NGX_OK) {
                ngx_log_error(NGX_LOG_ERR, c->log, 0,
                              "quic preread: Initial key derivation failed");
                return NGX_ERROR;
            }
            w->largest_pn = NGX_QUIC_UNSET_PN;
        }
        pkt.keys = &w->keys;
        pkt.plaintext = qpr_plain;
        rc = ngx_quic_decrypt(&pkt, &w->largest_pn);
        raw.pos = p;
        if (rc != NGX_OK) {
            w->decrypt_failed++;
            ngx_log_error(NGX_LOG_INFO, c->log, 0,
                          "quic preread: Initial decrypt failed rc=%i version=0x%08xD",
                          rc, pkt.version);
            if (!w->keyed) {
                ngx_quic_keys_cleanup(&w->keys);
                ngx_memzero(&w->keys, sizeof(w->keys));
            }
            if (rc == NGX_DECLINED) continue;
            return NGX_STREAM_BAD_REQUEST;
        }
        w->decrypted++;
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "quic preread: Initial decrypted pn=%uL payload=%uz",
                      pkt.pn, pkt.payload.len);
        if (!w->keyed) {
            w->version = pkt.version;
            w->dcid_len = pkt.dcid.len;
            w->scid_len = pkt.scid.len;
            ngx_memcpy(w->dcid, pkt.dcid.data, w->dcid_len);
            ngx_memcpy(w->scid, pkt.scid.data, w->scid_len);
            w->keyed = 1;
        }
        rc = qpr_frames(w, &pkt);
        if (rc != NGX_OK) return rc;
    }
    c->log->action = "prereading QUIC ClientHello";
    rc = qpr_parse_hello(w->crypto, w->contiguous, w->limit, &hello);
    if (rc == QPR_HELLO_BAD) {
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "quic preread: invalid ClientHello or missing SNI; contiguous=%uz",
                      w->contiguous);
        return NGX_STREAM_BAD_REQUEST;
    }
    if (rc == QPR_HELLO_AGAIN) {
        size_t hello_size = 0;
        if (w->contiguous >= 4) {
            hello_size = 4 + ((size_t)w->crypto[1] << 16)
                           + ((size_t)w->crypto[2] << 8) + w->crypto[3];
        }
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "quic preread: incomplete ClientHello contiguous=%uz declared=%uz "
                      "decrypted=%ui decrypt_failed=%ui wire=%uz",
                      w->contiguous, hello_size, w->decrypted, w->decrypt_failed, w->bytes);
        return w->bytes == w->limit ? NGX_STREAM_BAD_REQUEST : NGX_AGAIN;
    }
    return qpr_publish(ctx, &hello);
}

static ngx_int_t
qpr_handler(ngx_stream_session_t *s)
{
    ngx_connection_t *c = s->connection;
    qpr_srv_conf_t *conf;
    qpr_ctx_t *ctx;
    qpr_work_t *w;
    ngx_pool_cleanup_t *cln;
    ngx_int_t rc;

    conf = ngx_stream_get_module_srv_conf(s, ngx_stream_quic_preread_module);
    if (!conf->enabled || c->type != SOCK_DGRAM) return NGX_DECLINED;
    ctx = ngx_stream_get_module_ctx(s, ngx_stream_quic_preread_module);
    if (ctx != NULL) return ctx->complete ? NGX_DECLINED : NGX_DONE;
    if (c->buffer == NULL) return NGX_STREAM_BAD_REQUEST;

    ctx = ngx_pcalloc(c->pool, sizeof(*ctx));
    if (ctx == NULL) return NGX_ERROR;
    ctx->session = s;
    ctx->first = c->buffer;
    ctx->tail = &ctx->extra;
    cln = ngx_pool_cleanup_add(c->pool, 0);
    if (cln == NULL) return NGX_ERROR;
    cln->handler = qpr_cleanup;
    cln->data = ctx;
    ngx_stream_set_ctx(s, ctx, ngx_stream_quic_preread_module);

    w = ngx_pcalloc(c->pool, sizeof(*w));
    if (w == NULL) return NGX_ERROR;
    ctx->work = w;
    /* Independently bound wire buffering and the CRYPTO window. */
    w->limit = conf->buffer_size;
    w->crypto = ngx_pnalloc(c->pool, w->limit);
    w->seen = ngx_pcalloc(c->pool, w->limit);
    if (w->crypto == NULL || w->seen == NULL) return NGX_ERROR;

    rc = qpr_datagram(ctx, c->buffer);
    if (rc == NGX_OK) return NGX_DECLINED;
    if (rc != NGX_AGAIN) return rc;

    /* NGX_AGAIN would enter stock TCP-style preread and might concatenate
     * datagrams or MSG_PEEK on the shared listener. Own only this wait. */
    ctx->timer.data = c;
    ctx->timer.log = c->log;
    ctx->timer.handler = qpr_timeout;
    ngx_add_timer(&ctx->timer, conf->timeout);
    c->read->handler = qpr_read;
    return NGX_DONE;
}

static void
qpr_read(ngx_event_t *ev)
{
    ngx_connection_t *c = ev->data;
    ngx_stream_session_t *s = c->data;
    qpr_ctx_t *ctx = ngx_stream_get_module_ctx(s, ngx_stream_quic_preread_module);
    ngx_chain_t *cl;
    ngx_buf_t *b;
    ssize_t n;
    ngx_int_t rc;

    if (!ev->ready) return;
    n = c->recv(c, qpr_wire, sizeof(qpr_wire));
    if (n == NGX_AGAIN) return;
    if (n <= 0) {
        ngx_stream_finalize_session(s, NGX_STREAM_BAD_REQUEST);
        return;
    }
    if ((size_t)n > ctx->work->limit - ctx->work->bytes
        || ctx->work->datagrams >= QPR_MAX_DATAGRAMS) {
        ngx_log_error(NGX_LOG_INFO, c->log, 0,
                      "quic preread: buffered datagram limit reached");
        ngx_stream_finalize_session(s, NGX_STREAM_BAD_REQUEST);
        return;
    }
    b = ngx_create_temp_buf(c->pool, (size_t)n);
    cl = ngx_alloc_chain_link(c->pool);
    if (b == NULL || cl == NULL) {
        ngx_stream_finalize_session(s, NGX_STREAM_INTERNAL_SERVER_ERROR);
        return;
    }
    b->last = ngx_cpymem(b->last, qpr_wire, (size_t)n);
    b->flush = 1; /* one UDP datagram per buffer, not a byte stream */
    cl->buf = b;
    cl->next = NULL;
    *ctx->tail = cl;
    ctx->tail = &cl->next;
    ctx->extra_count++;
    s->received += n;

    rc = qpr_datagram(ctx, b);
    if (rc == NGX_AGAIN) return;
    if (ctx->timer.timer_set) ngx_del_timer(&ctx->timer);
    if (rc != NGX_OK) {
        ngx_stream_finalize_session(s, rc == NGX_ERROR
            ? NGX_STREAM_INTERNAL_SERVER_ERROR : (ngx_uint_t)rc);
        return;
    }
    /* Re-enter the same preread phase; qpr_handler now declines and lets
     * the remaining handlers and ordinary proxy content handler execute. */
    ev->handler = ngx_stream_session_handler;
    ngx_stream_core_run_phases(s);
}

static void
qpr_timeout(ngx_event_t *ev)
{
    ngx_connection_t *c = ev->data;
    ngx_stream_session_t *s = c->data;
    qpr_ctx_t *ctx = ngx_stream_get_module_ctx(s, ngx_stream_quic_preread_module);
    qpr_work_t *w = ctx->work;
    ngx_log_error(NGX_LOG_INFO, ev->log, 0,
                  "quic preread: timed out datagrams=%ui wire=%uz contiguous=%uz "
                  "decrypted=%ui decrypt_failed=%ui",
                  w->datagrams, w->bytes, w->contiguous,
                  w->decrypted, w->decrypt_failed);
    ngx_stream_finalize_session(s, NGX_STREAM_BAD_REQUEST);
}

/* Stock stream proxy puts the first c->buffer at the head of upstream_out.
 * Splice additional preread datagrams directly after that first buffer,
 * before any data received while DNS/upstream setup was in progress.
 * Native UDP send_chain honors each flush boundary. Proxy retains ownership
 * of the resulting chain and accounts for its partial/nonblocking writes. */
static ngx_int_t
qpr_filter(ngx_stream_session_t *s, ngx_chain_t *in, ngx_uint_t from_upstream)
{
    qpr_ctx_t *ctx;
    ngx_chain_t *cl;
    if (!from_upstream) {
        ctx = ngx_stream_get_module_ctx(s, ngx_stream_quic_preread_module);
        if (ctx && ctx->complete && ctx->extra) {
            if (in == NULL || in->buf->pos != ctx->first->pos
                || s->upstream == NULL) {
                ngx_log_error(NGX_LOG_ERR, s->connection->log, 0,
                              "quic preread: unexpected proxy output chain");
                return NGX_ERROR;
            }
            for (cl = ctx->extra; cl; cl = cl->next)
                cl->buf->tag = in->buf->tag;
            *ctx->tail = in->next;
            in->next = ctx->extra;
            s->upstream->requests += ctx->extra_count;
            ctx->extra = NULL;
            ctx->tail = &ctx->extra;
            ctx->extra_count = 0;
        }
    }
    return qpr_next_filter(s, in, from_upstream);
}

static ngx_int_t
qpr_variable(ngx_stream_session_t *s, ngx_stream_variable_value_t *v,
    uintptr_t data)
{
    qpr_ctx_t *ctx = ngx_stream_get_module_ctx(s, ngx_stream_quic_preread_module);
    ngx_str_t *str;
    v->no_cacheable = 1;
    if (ctx == NULL || !ctx->complete) {
        v->not_found = 1;
        v->valid = 0;
        return NGX_OK;
    }
    str = (ngx_str_t *) ((u_char *)ctx + data);
    v->data = str->data ? str->data : (u_char *)"";
    v->len = str->len;
    v->valid = 1;
    v->not_found = 0;
    return NGX_OK;
}

static ngx_int_t
qpr_add_variables(ngx_conf_t *cf)
{
    ngx_stream_variable_t *v, *src;
    for (src = qpr_variables; src->name.len; src++) {
        v = ngx_stream_add_variable(cf, &src->name, src->flags);
        if (v == NULL) return NGX_ERROR;
        v->get_handler = src->get_handler;
        v->data = src->data;
    }
    return NGX_OK;
}

static ngx_int_t
qpr_init(ngx_conf_t *cf)
{
    ngx_stream_core_main_conf_t *cmcf;
    ngx_stream_handler_pt *h;
    cmcf = ngx_stream_conf_get_module_main_conf(cf, ngx_stream_core_module);
    h = ngx_array_push(&cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers);
    if (h == NULL) return NGX_ERROR;
    *h = qpr_handler;
    if (ngx_stream_top_filter == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "quic preread must follow stream write filter");
        return NGX_ERROR;
    }
    qpr_next_filter = ngx_stream_top_filter;
    ngx_stream_top_filter = qpr_filter;
    return NGX_OK;
}

static void *
qpr_create_conf(ngx_conf_t *cf)
{
    qpr_srv_conf_t *conf = ngx_pcalloc(cf->pool, sizeof(*conf));
    if (conf == NULL) return NULL;
    conf->enabled = NGX_CONF_UNSET;
    conf->buffer_size = NGX_CONF_UNSET_SIZE;
    conf->timeout = NGX_CONF_UNSET_MSEC;
    return conf;
}

static char *
qpr_merge_conf(ngx_conf_t *cf, void *parent, void *child)
{
    qpr_srv_conf_t *prev = parent, *conf = child;
    ngx_conf_merge_value(conf->enabled, prev->enabled, 0);
    ngx_conf_merge_size_value(conf->buffer_size, prev->buffer_size, 16384);
    ngx_conf_merge_msec_value(conf->timeout, prev->timeout, 30000);
    if (conf->buffer_size < 1200) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "quic_preread_buffer_size must be at least 1200 bytes");
        return NGX_CONF_ERROR;
    }
    return NGX_CONF_OK;
}
