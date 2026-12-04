
/*
 * Copyright (C) 2026 Andre Buryndin
 * All rights reserved.
 *
 * The QUIC preread module for nginx stream.
 *
 * The module works like ngx_stream_ssl_preread_module, but for QUIC
 * instead of TLS over TCP: on the first datagram of a UDP session it
 * parses the QUIC packet header, decrypts the QUIC v1 Initial packet
 * with the initial packet protection keys derived from the destination
 * connection ID (RFC 9001, section 5) and extracts the TLS ClientHello
 * carried in CRYPTO frames, making the SNI, ALPN, the QUIC version and
 * both connection IDs available as stream variables before the datagram
 * is passed to the upstream, unmodified.  The ClientHello is reassembled
 * from CRYPTO frames that may arrive fragmented and out of stream order,
 * across several datagrams, until preread_timeout.  The QUIC connection
 * itself is never terminated, similar to how ssl_preread never
 * terminates TLS.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>

/*
 * QUIC v1 constants, RFC 9000, RFC 9001.  The "QP_" names are local
 * to this module.
 */

#define QP_PKT_LONG 0x80
#define QP_PKT_FIXED_BIT 0x40
#define QP_PKT_TYPE 0x30
#define QP_PKT_INITIAL 0x00
#define QP_PKT_PN_MASK 0x03
#define QP_PKT_LONG_HP_MASK 0x0F
#define QP_VERSION_V1 0x00000001
#define QP_VERSION_VN 0x00000000

#define QP_CID_LEN_MAX 20
#define QP_IV_LEN 12
#define QP_TAG_LEN 16
#define QP_KEY_LEN 16 /* AES-128 */
#define QP_HP_SAMPLE_LEN 16 /* AES-based header protection */
#define QP_HP_SAMPLE_OFFSET 4 /* sample offset after pn field */
#define QP_SHA256_LEN 32

#define QP_FT_PADDING 0x00
#define QP_FT_PING 0x01
#define QP_FT_CRYPTO 0x06

/* an upper limit on the ClientHello reassembly buffer */
#define QP_HELLO_MAX 16384

/* the minimum room to peek the next datagram into the preread buffer */
#define QP_MIN_PEEK_ROOM 1500

/* HKDF labels, RFC 9001, sections 5.1, 5.2 */
#define QP_LABEL_CLIENT_IN "tls13 client in"
#define QP_LABEL_QUIC_KEY "tls13 quic key"
#define QP_LABEL_QUIC_IV "tls13 quic iv"
#define QP_LABEL_QUIC_HP "tls13 quic hp"

/* variable indexes */
#define QP_VAR_VERSION 0
#define QP_VAR_SNI 1
#define QP_VAR_ALPN 2
#define QP_VAR_DCID 3
#define QP_VAR_SCID 4

/* QUIC v1 initial secrets salt, RFC 9001, section 5.2 */
static const u_char qp_v1_salt[20] = {
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

static const u_char qp_hex_digits[] = "0123456789abcdef";

typedef struct {
	ngx_flag_t enabled;
} ngx_stream_quic_preread_srv_conf_t;

typedef struct {
	ngx_str_t host; /* SNI */
	ngx_str_t alpn; /* ALPN list, comma-joined */

	ngx_uint_t version; /* QUIC version as a number */
	ngx_str_t version_str;
	u_char version_buf[8];

	ngx_str_t dcid; /* DCID, as a hex string */
	u_char dcid_buf[QP_CID_LEN_MAX * 2];
	u_char dcid_data[QP_CID_LEN_MAX];
	ngx_uint_t dcid_len;

	ngx_str_t scid; /* SCID, as a hex string */
	u_char scid_buf[QP_CID_LEN_MAX * 2];

	/* QUIC v1 initial client keys, RFC 9001, section 5.2 */
	u_char key[QP_KEY_LEN];
	u_char iv[QP_IV_LEN];
	u_char hp[QP_KEY_LEN];
	ngx_uint_t keys_ready : 1;

	/*
	 * ClientHello reassembly: a large ClientHello does not fit into
	 * a single datagram, and clients may also fragment its CRYPTO
	 * stream into frames sent in an arbitrary order, so the bytes
	 * are placed by their stream offset into hello[], tracked by the
	 * coverage bitmap in map[], and hello_len is the contiguous
	 * prefix received so far, of which hello_parsed has already been
	 * fed to the parser.  The session waits (ctx->waiting) for the
	 * Initial packets of the following datagrams.  parsed is the
	 * offset of the next datagram peeked into the preread buffer:
	 * the machinery resets the buffer after every peek.
	 */
	u_char *hello;
	u_char *map;
	size_t hello_len;
	size_t hello_parsed;
	size_t parsed;
	ngx_uint_t waiting : 1;
	ngx_uint_t hello_done : 1;

	/* TLS ClientHello parser state */
	ngx_uint_t state;
	size_t left;
	size_t size;
	size_t ext;
	u_char *dst;
	u_char buf[4];

	ngx_pool_t *pool;
	ngx_log_t *log;
} ngx_stream_quic_preread_ctx_t;

static ngx_int_t ngx_stream_quic_preread_handler(ngx_stream_session_t *s);
static ngx_int_t ngx_stream_quic_preread_parse(
	ngx_stream_quic_preread_ctx_t *ctx, u_char *pos, u_char *end);
static ngx_int_t ngx_stream_quic_preread_continue(
	ngx_stream_quic_preread_ctx_t *ctx, u_char *pos, u_char *end);
static ngx_int_t ngx_stream_quic_preread_grow_buffer(
	ngx_stream_session_t *s);
static ngx_int_t ngx_stream_quic_preread_process(
	ngx_stream_quic_preread_ctx_t *ctx, u_char *start, u_char *pos, u_char *end);
static ngx_int_t ngx_stream_quic_preread_add_chunk(
	ngx_stream_quic_preread_ctx_t *ctx, uint64_t off, u_char *data, size_t len);
static u_char *ngx_stream_quic_preread_read_varint(u_char *pos, u_char *end, uint64_t *out);
static ngx_int_t ngx_stream_quic_preread_derive_keys(
	ngx_stream_quic_preread_ctx_t *ctx);
static ngx_int_t ngx_stream_quic_preread_hkdf_extract(u_char *out,
	size_t *out_len,
	const u_char *ikm,
	size_t ikm_len,
	const u_char *salt,
	size_t salt_len,
	ngx_log_t *log);
static ngx_int_t ngx_stream_quic_preread_hkdf_expand(u_char *out,
	size_t out_len,
	const u_char *prk,
	size_t prk_len,
	const char *label,
	ngx_log_t *log);
static ngx_int_t ngx_stream_quic_preread_hp_mask(u_char *mask,
	const u_char *hp,
	const u_char *sample,
	ngx_log_t *log);
static ngx_int_t ngx_stream_quic_preread_gcm_open(const u_char *key,
	const u_char *nonce,
	const u_char *ad,
	size_t ad_len,
	const u_char *in,
	size_t in_len,
	const u_char *tag,
	u_char *out,
	ngx_log_t *log);
static ngx_int_t ngx_stream_quic_preread_parse_hello(
	ngx_stream_quic_preread_ctx_t *ctx, u_char *pos, u_char *last);
static ngx_int_t ngx_stream_quic_preread_servername(ngx_stream_session_t *s,
	ngx_str_t *servername);
static ngx_int_t ngx_stream_quic_preread_variable(ngx_stream_session_t *s,
	ngx_stream_variable_value_t *v,
	uintptr_t data);
static ngx_int_t ngx_stream_quic_preread_add_variables(ngx_conf_t *cf);
static void *ngx_stream_quic_preread_create_srv_conf(ngx_conf_t *cf);
static char *ngx_stream_quic_preread_merge_srv_conf(ngx_conf_t *cf,
	void *parent,
	void *child);
static ngx_int_t ngx_stream_quic_preread_init(ngx_conf_t *cf);

static ngx_command_t ngx_stream_quic_preread_commands[] = {

	{ ngx_string ("quic_preread"),
		NGX_STREAM_MAIN_CONF | NGX_STREAM_SRV_CONF | NGX_CONF_FLAG,
		ngx_conf_set_flag_slot,
		NGX_STREAM_SRV_CONF_OFFSET,
		offsetof (ngx_stream_quic_preread_srv_conf_t, enabled),
		NULL },

	ngx_null_command
};

static ngx_stream_module_t ngx_stream_quic_preread_module_ctx = {
	ngx_stream_quic_preread_add_variables, /* preconfiguration */
	ngx_stream_quic_preread_init, /* postconfiguration */

	NULL, /* create main configuration */
	NULL, /* init main configuration */

	ngx_stream_quic_preread_create_srv_conf, /* create server configuration */
	ngx_stream_quic_preread_merge_srv_conf /* merge server configuration */
};

ngx_module_t ngx_stream_quic_preread_module = {
	NGX_MODULE_V1,
	&ngx_stream_quic_preread_module_ctx, /* module context */
	ngx_stream_quic_preread_commands, /* module directives */
	NGX_STREAM_MODULE, /* module type */
	NULL, /* init master */
	NULL, /* init module */
	NULL, /* init process */
	NULL, /* init thread */
	NULL, /* exit thread */
	NULL, /* exit process */
	NULL, /* exit master */
	NGX_MODULE_V1_PADDING
};

static ngx_stream_variable_t ngx_stream_quic_preread_vars[] = {

	{ ngx_string ("quic_preread_version"), NULL, ngx_stream_quic_preread_variable, QP_VAR_VERSION, 0, 0 },

	{ ngx_string ("quic_preread_server_name"), NULL, ngx_stream_quic_preread_variable, QP_VAR_SNI, 0, 0 },

	{ ngx_string ("quic_preread_alpn_protocols"), NULL, ngx_stream_quic_preread_variable, QP_VAR_ALPN, 0, 0 },

	{ ngx_string ("quic_preread_dcid"), NULL, ngx_stream_quic_preread_variable, QP_VAR_DCID, 0, 0 },

	{ ngx_string ("quic_preread_scid"), NULL, ngx_stream_quic_preread_variable, QP_VAR_SCID, 0, 0 },

	ngx_stream_null_variable
};

static ngx_int_t
ngx_stream_quic_preread_handler(ngx_stream_session_t *s) {
	ngx_int_t rc;
	ngx_connection_t *c;
	ngx_stream_quic_preread_ctx_t *ctx;
	ngx_stream_quic_preread_srv_conf_t *qscf;

	c = s->connection;

	ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, c->log, 0, "quic preread handler");

	qscf = ngx_stream_get_module_srv_conf (s, ngx_stream_quic_preread_module);

	if (!qscf->enabled) {
		return NGX_DECLINED;
	}

	/* QUIC is carried over UDP; TCP connections are left to other
	 * handlers, e.g. ssl_preread */
	if (c->type != SOCK_DGRAM) {
		return NGX_DECLINED;
	}

	if (c->buffer == NULL) {
		return NGX_AGAIN;
	}

	ctx = ngx_stream_get_module_ctx (s, ngx_stream_quic_preread_module);

	if (ctx == NULL) {
		ctx = ngx_pcalloc (c->pool, sizeof (ngx_stream_quic_preread_ctx_t));
		if (ctx == NULL) {
			return NGX_ERROR;
		}

		ngx_stream_set_ctx (s, ctx, ngx_stream_quic_preread_module);

		ctx->pool = c->pool;
		ctx->log = c->log;
	}

	/*
	 * The first datagram of a QUIC client contains an Initial packet
	 * with the TLS ClientHello (RFC 9000, section 14.1).  The buffer
	 * is never consumed or modified here: the datagram is later passed
	 * to the upstream by the proxy module, unchanged.
	 *
	 * If the ClientHello does not fit into the first datagram, the
	 * module asks for more data (NGX_AGAIN) and continues the
	 * reassembly on the following datagrams, see the comment in
	 * ngx_stream_quic_preread_parse ().
	 */

	rc = ctx->waiting
		? ngx_stream_quic_preread_continue (ctx, c->buffer->pos, c->buffer->last)
		: ngx_stream_quic_preread_parse (ctx, c->buffer->pos, c->buffer->last);

	if (rc == NGX_ERROR) {
		return NGX_ERROR;
	}

	if (rc == NGX_DECLINED) {
		/* not a recognizable QUIC datagram */
		ngx_stream_set_ctx (s, NULL, ngx_stream_quic_preread_module);
		return NGX_DECLINED;
	}

	if (rc == NGX_AGAIN) {
		/* waiting for the rest of the ClientHello */
		rc = ngx_stream_quic_preread_grow_buffer (s);

		if (rc == NGX_ERROR) {
			return NGX_ERROR;
		}

		if (rc == NGX_DECLINED) {
			/* no room to peek the next datagram: proceed as is */
			return ngx_stream_quic_preread_servername (s, &ctx->host);
		}

		return NGX_AGAIN;
	}

	/* the datagram was recognized as QUIC, the SNI (if any) may
	 * select a virtual server */
	return ngx_stream_quic_preread_servername (s, &ctx->host);
}

static ngx_int_t
ngx_stream_quic_preread_parse(ngx_stream_quic_preread_ctx_t *ctx,
	u_char *pos,
	u_char *end) {
	u_char *p;
	size_t dcid_len, scid_len, i;
	uint32_t flags, version;
	ngx_int_t rc;

	if (end - pos < 5) {
		ngx_log_debug1 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: datagram too small: %uz", (size_t) (end - pos));
		return NGX_DECLINED;
	}

	flags = pos[0];

	/* a short header packet cannot be the first datagram of a client;
	 * a packet with the fixed bit cleared is not a QUIC packet */
	if (! (flags & QP_PKT_LONG) || ! (flags & QP_PKT_FIXED_BIT)) {
		ngx_log_debug1 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: not a quic packet, flags: %xd", flags);
		return NGX_DECLINED;
	}

	version = (pos[1] << 24) + (pos[2] << 16) + (pos[3] << 8) + pos[4];

	p = pos + 5;

	/* destination connection ID, RFC 9000, section 17.2 */
	if (p >= end) {
		return NGX_DECLINED;
	}

	dcid_len = *p++;
	if (dcid_len > QP_CID_LEN_MAX || (size_t) (end - p) < dcid_len) {
		ngx_log_debug1 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: bad dcid len: %uz", dcid_len);
		return NGX_DECLINED;
	}

	ngx_memcpy (ctx->dcid_data, p, dcid_len);
	p += dcid_len;

	/* source connection ID */
	if (p >= end) {
		return NGX_DECLINED;
	}

	scid_len = *p++;
	if (scid_len > QP_CID_LEN_MAX || (size_t) (end - p) < scid_len) {
		ngx_log_debug1 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: bad scid len: %uz", scid_len);
		return NGX_DECLINED;
	}

	(void)ngx_hex_dump (ctx->scid_buf, p, scid_len);
	ctx->scid.len = scid_len * 2;
	ctx->scid.data = ctx->scid_buf;
	p += scid_len;

	/*
	 * From this point on the datagram is recognized as QUIC and the
	 * version and both connection IDs are made available to variables.
	 * Failures below mean the SNI could not be extracted, but the
	 * datagram is still passed to the upstream unchanged.
	 */

	ctx->version = version;
	ctx->version_str.data = ctx->version_buf;

	if (version == QP_VERSION_V1) {
		ctx->version_buf[0] = 'v';
		ctx->version_buf[1] = '1';
		ctx->version_str.len = 2;

	} else {
		for (i = 0; i < 8; i++) {
			ctx->version_buf[i] = qp_hex_digits[(version >> (28 - 4 * i)) & 0x0f];
		}

		ctx->version_str.len = 8;
	}

	(void)ngx_hex_dump (ctx->dcid_buf, ctx->dcid_data, dcid_len);
	ctx->dcid.len = dcid_len * 2;
	ctx->dcid.data = ctx->dcid_buf;
	ctx->dcid_len = dcid_len;

	ngx_log_debug2 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: version: %xD, packet type: %xd", ctx->version, flags & QP_PKT_TYPE);

	if (version == QP_VERSION_VN) {
		/* version negotiation packet: nothing to extract */
		return NGX_OK;
	}

	if (version != QP_VERSION_V1) {
		/* unsupported version, e.g. an old draft: cannot decrypt */
		return NGX_OK;
	}

	if ((flags & QP_PKT_TYPE) != QP_PKT_INITIAL) {
		/* 0-RTT, Handshake or Retry: no ClientHello to extract */
		return NGX_OK;
	}

	ngx_log_debug2 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: initial packet, datagram len: %uz, "
		"dcid len: %uz",
		(size_t) (end - pos),
		dcid_len);

	/* parse the Initial packet and start the ClientHello */
	rc = ngx_stream_quic_preread_process (ctx, pos, p, end);

	if (rc != NGX_OK) {
		return rc;
	}

	if (ctx->host.len > 0 || ctx->hello_done || ctx->hello_len < 4 || ctx->dcid_len < 8) {
		/* the SNI was found, or there is nothing more to wait for */
		return NGX_OK;
	}

	/*
	 * The ClientHello is incomplete: ask for more data.  The preread
	 * machinery peeks datagrams from the listening socket and calls
	 * this handler again, see ngx_stream_quic_preread_continue ().
	 * Note that the first datagram is dropped from the preread buffer
	 * on this path and the client retransmits it (RFC 9002,
	 * section 6.2), which is what makes the connection complete.
	 */

	ctx->waiting = 1;
	ctx->parsed = end - pos;

	return NGX_AGAIN;
}

static ngx_int_t
ngx_stream_quic_preread_continue(ngx_stream_quic_preread_ctx_t *ctx,
	u_char *pos,
	u_char *end) {
	u_char *p, *pkt;
	size_t scid_len;
	ngx_int_t rc;

	/*
	 * The handler is called with a datagram peeked from the listening
	 * socket appended to the preread buffer after the datagrams parsed
	 * earlier: their offset is kept in ctx->parsed, because the preread
	 * machinery resets the buffer after every peek.  A peeked datagram
	 * can belong to another client, so it is only used when it looks
	 * exactly like a continuation of the same QUIC connection: a QUIC v1
	 * Initial packet with the same destination connection ID.  Datagrams
	 * that do not match are ignored by asking for more data again, until
	 * preread_timeout fires and the session is closed, as with any
	 * other preread timeout.
	 */

	if (ctx->parsed >= (size_t) (end - pos)) {
		return NGX_AGAIN;
	}

	pkt = pos + ctx->parsed;

	/* the preread buffer is reset after every peek */
	ctx->parsed = 0;

	if (end - pkt < 6) {
		return NGX_AGAIN;
	}

	if (! (pkt[0] & QP_PKT_LONG) || ! (pkt[0] & QP_PKT_FIXED_BIT)) {
		return NGX_AGAIN;
	}

	if ((pkt[1] << 24) + (pkt[2] << 16) + (pkt[3] << 8) + pkt[4] != QP_VERSION_V1 || (pkt[0] & QP_PKT_TYPE) != QP_PKT_INITIAL) {
		return NGX_AGAIN;
	}

	p = pkt + 5;

	if (*p != ctx->dcid_len || (size_t) (end - p) < 1 + ctx->dcid_len || ngx_memcmp (p + 1, ctx->dcid_data, ctx->dcid_len) != 0) {
		return NGX_AGAIN;
	}

	p += 1 + ctx->dcid_len;

	if (p >= end) {
		return NGX_AGAIN;
	}

	scid_len = *p++;

	if ((size_t) (end - p) < scid_len) {
		return NGX_AGAIN;
	}

	p += scid_len;

	rc = ngx_stream_quic_preread_process (ctx, pkt, p, end);

	if (rc != NGX_OK) {
		return rc;
	}

	if (ctx->host.len > 0 || ctx->hello_done) {
		return NGX_OK;
	}

	return NGX_AGAIN;
}

static ngx_int_t
ngx_stream_quic_preread_process(ngx_stream_quic_preread_ctx_t *ctx,
	u_char *start,
	u_char *pos,
	u_char *end) {
	u_char *p, *pn, *pkt_end, *cipher, *ad, *plain, *last;
	size_t ad_len, pn_len, len, i;
	uint64_t varint, fr_len, pn_value;
	uint32_t flags;
	ngx_int_t rc;
	u_char mask[QP_HP_SAMPLE_LEN];
	u_char nonce[QP_IV_LEN];

	/*
	 * The packet starts at "start"; "pos" points at the token length
	 * varint of a QUIC v1 Initial packet (RFC 9000, section 17.2.2).
	 * The Initial packet is decrypted, its CRYPTO frames are appended
	 * to the ClientHello reassembly buffer and the ClientHello parse
	 * is retried on what is available.
	 */

	p = ngx_stream_quic_preread_read_varint (pos, end, &varint);
	if (p == NULL) {
		return NGX_OK;
	}

	/* token */
	if (varint > (uint64_t) (end - p)) {
		return NGX_OK;
	}

	p += varint;

	p = ngx_stream_quic_preread_read_varint (p, end, &varint);
	if (p == NULL) {
		return NGX_OK;
	}

	/* length of packet number and payload */
	if (varint > (uint64_t) (end - p)) {
		return NGX_OK;
	}

	pkt_end = p + varint;
	pn = p;

	if ((size_t) (pkt_end - pn) < QP_HP_SAMPLE_OFFSET + QP_HP_SAMPLE_LEN) {
		/* too small for a sample and an AEAD tag */
		return NGX_OK;
	}

	if (!ctx->keys_ready) {
		if (ngx_stream_quic_preread_derive_keys (ctx) != NGX_OK) {
			return NGX_ERROR;
		}
	}

	/* header protection, RFC 9001, sections 5.4.2, 5.4.3 */
	if (ngx_stream_quic_preread_hp_mask (mask, ctx->hp, pn + QP_HP_SAMPLE_OFFSET, ctx->log) != NGX_OK) {
		return NGX_ERROR;
	}

	flags = start[0] ^ (mask[0] & QP_PKT_LONG_HP_MASK);
	pn_len = (flags & QP_PKT_PN_MASK) + 1;

	if ((size_t) (pkt_end - pn) < pn_len + QP_TAG_LEN + 1) {
		/* no room for a non-empty payload */
		return NGX_OK;
	}

	/* packet number, assumed gap-free as this is the first flight */
	pn_value = 0;

	for (i = 0; i < pn_len; i++) {
		pn_value = (pn_value << 8) + (pn[i] ^ mask[i + 1]);
	}

	/* the associated data is the whole cleartext header including
	 * the packet number */
	ad_len = (pn - start) + pn_len;

	ad = ngx_pnalloc (ctx->pool, ad_len);
	if (ad == NULL) {
		return NGX_ERROR;
	}

	ngx_memcpy (ad, start, ad_len);
	ad[0] = (u_char)flags;

	for (i = 0; i < pn_len; i++) {
		ad[(pn - start) + i] = pn[i] ^ mask[i + 1];
	}

	/* nonce, RFC 9001, section 5.3 */
	ngx_memcpy (nonce, ctx->iv, QP_IV_LEN);

	for (i = 0; i < 8; i++) {
		nonce[QP_IV_LEN - 8 + i] ^= (u_char) ((pn_value >> (8 *(7 - i))) & 0xff);
	}

	/* packet protection, RFC 9001, section 5.2 */
	cipher = pn + pn_len;
	len = pkt_end - cipher - QP_TAG_LEN;

	plain = ngx_pnalloc (ctx->pool, len);
	if (plain == NULL) {
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_gcm_open (ctx->key, nonce, ad, ad_len, cipher, len, cipher + len, plain, ctx->log) != NGX_OK) {
		ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: failed to decrypt initial packet");
		return NGX_OK;
	}

	/*
	 * Walk frames and collect the CRYPTO stream, which contains the
	 * TLS ClientHello from offset 0.  Only PADDING, PING and CRYPTO
	 * frames are walked: other frame types cannot be skipped safely
	 * without their length tables.
	 */

	p = plain;
	last = plain + len;

	while (p < last) {

		if (*p == QP_FT_PADDING || *p == QP_FT_PING) {
			p++;
			continue;
		}

		if (*p != QP_FT_CRYPTO) {
			break;
		}

		p++;

		/* crypto offset */
		p = ngx_stream_quic_preread_read_varint (p, last, &varint);
		if (p == NULL) {
			break;
		}

		/* crypto length */
		p = ngx_stream_quic_preread_read_varint (p, last, &fr_len);
		if (p == NULL) {
			break;
		}

		if (fr_len > (uint64_t) (last - p)) {
			break;
		}

		/*
		 * The frame carries a chunk of the crypto stream at an
		 * arbitrary offset: clients may fragment the ClientHello and
		 * send the frames out of stream order within one packet.
		 * Chunks are placed by their offset, so retransmissions and
		 * overlaps are naturally idempotent.
		 */

		rc = ngx_stream_quic_preread_add_chunk (ctx, varint, p, (size_t)fr_len);

		if (rc == NGX_ERROR) {
			return NGX_ERROR;
		}

		if (rc == NGX_DECLINED) {
			/* the ClientHello is too big to care about */
			ctx->hello_done = 1;
			break;
		}

		p += fr_len;
	}

	if (ctx->hello_len < 4 || ctx->hello[0] != 1) {
		/* no ClientHello data, or not a client_hello message */
		ctx->hello_done = 1;
		return NGX_OK;
	}

	rc = ngx_stream_quic_preread_parse_hello (ctx,
		ctx->hello + ctx->hello_parsed,
		ctx->hello + ctx->hello_len);

	if (rc == NGX_ERROR) {
		return NGX_ERROR;
	}

	if (rc == NGX_AGAIN) {
		/* the ClientHello is still incomplete */
		ctx->hello_parsed = ctx->hello_len;

	} else {
		/* the ClientHello was parsed to the end, with or without SNI */
		ctx->hello_done = 1;
	}

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_add_chunk(ngx_stream_quic_preread_ctx_t *ctx,
	uint64_t off,
	u_char *data,
	size_t len) {
	size_t i, n;

	/*
	 * Place the chunk at its stream offset and advance hello_len, the
	 * contiguous prefix of the reassembled ClientHello.  The buffer
	 * and its coverage bitmap are allocated once, on the first chunk.
	 */

	if (off > QP_HELLO_MAX || len > QP_HELLO_MAX - (size_t)off) {
		return NGX_DECLINED;
	}

	if (ctx->hello == NULL) {
		ctx->hello = ngx_pnalloc (ctx->pool,
			QP_HELLO_MAX + QP_HELLO_MAX / 8);
		if (ctx->hello == NULL) {
			return NGX_ERROR;
		}

		ctx->map = ctx->hello + QP_HELLO_MAX;
		ngx_memset (ctx->map, 0, QP_HELLO_MAX / 8);
	}

	ngx_memcpy (ctx->hello + off, data, len);

	for (i = 0; i < len; i++) {
		ctx->map[(off + i) >> 3] |= (u_char) (1 << ((off + i) & 7));
	}

	n = ctx->hello_len;

	while (n < QP_HELLO_MAX && (ctx->map[n >> 3] & (1 << (n & 7)))) {
		n++;
	}

	ctx->hello_len = n;

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_grow_buffer(ngx_stream_session_t *s) {
	ngx_buf_t *b, *nb;
	ngx_connection_t *c;
	ngx_stream_core_srv_conf_t *cscf;

	/*
	 * The preread buffer of a datagram session is allocated to the
	 * size of the first datagram, so it must be enlarged for the
	 * preread phase to be able to peek the next datagram into it.
	 * The old buffer is left to the session pool.
	 */

	c = s->connection;
	b = c->buffer;

	if ((size_t) (b->end - b->last) >= QP_MIN_PEEK_ROOM) {
		return NGX_OK;
	}

	cscf = ngx_stream_get_module_srv_conf (s, ngx_stream_core_module);

	if ((size_t) (b->last - b->pos) + QP_MIN_PEEK_ROOM > cscf->preread_buffer_size) {
		return NGX_DECLINED;
	}

	nb = ngx_create_temp_buf (c->pool, cscf->preread_buffer_size);
	if (nb == NULL) {
		return NGX_ERROR;
	}

	nb->last = ngx_cpymem (nb->last, b->pos, b->last - b->pos);
	c->buffer = nb;

	return NGX_OK;
}

static u_char *
ngx_stream_quic_preread_read_varint(u_char *pos, u_char *end, uint64_t *out) {
	u_char first;
	uint64_t value;
	size_t len, i;

	/* variable-length integers, RFC 9000, section 16 */

	if (pos >= end) {
		return NULL;
	}

	first = *pos;
	len = 1u << (first >> 6);

	if ((size_t) (end - pos) < len) {
		return NULL;
	}

	value = first & 0x3f;

	for (i = 1; i < len; i++) {
		value = (value << 8) + pos[i];
	}

	*out = value;

	return pos + len;
}

static ngx_int_t
ngx_stream_quic_preread_derive_keys(ngx_stream_quic_preread_ctx_t *ctx) {
	u_char is[QP_SHA256_LEN];
	u_char secret[QP_SHA256_LEN];
	size_t is_len;

	/*
	 * QUIC v1 initial secrets, RFC 9001, sections 5.1, 5.2: the
	 * initial secret is derived from the DCID with HKDF and expanded
	 * into the client secret, then into the key, iv and hp keys.
	 */

	is_len = QP_SHA256_LEN;

	if (ngx_stream_quic_preread_hkdf_extract (is, &is_len, ctx->dcid_data, ctx->dcid_len, qp_v1_salt, sizeof (qp_v1_salt), ctx->log) != NGX_OK) {
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_hkdf_expand (secret, QP_SHA256_LEN, is, is_len, QP_LABEL_CLIENT_IN, ctx->log) != NGX_OK) {
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_hkdf_expand (ctx->key, QP_KEY_LEN, secret, QP_SHA256_LEN, QP_LABEL_QUIC_KEY, ctx->log) != NGX_OK) {
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_hkdf_expand (ctx->iv, QP_IV_LEN, secret, QP_SHA256_LEN, QP_LABEL_QUIC_IV, ctx->log) != NGX_OK) {
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_hkdf_expand (ctx->hp, QP_KEY_LEN, secret, QP_SHA256_LEN, QP_LABEL_QUIC_HP, ctx->log) != NGX_OK) {
		return NGX_ERROR;
	}

	ctx->keys_ready = 1;

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_hkdf_extract(u_char *out, size_t *out_len, const u_char *ikm, size_t ikm_len, const u_char *salt, size_t salt_len, ngx_log_t *log) {
	EVP_PKEY_CTX *pctx;

	pctx = EVP_PKEY_CTX_new_id (EVP_PKEY_HKDF, NULL);
	if (pctx == NULL) {
		goto failed;
	}

	if (EVP_PKEY_derive_init (pctx) <= 0 || EVP_PKEY_CTX_hkdf_mode (pctx, EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) <= 0 || EVP_PKEY_CTX_set_hkdf_md (pctx, EVP_sha256 ()) <= 0 || EVP_PKEY_CTX_set1_hkdf_salt (pctx, salt, salt_len) <= 0 || EVP_PKEY_CTX_set1_hkdf_key (pctx, ikm, ikm_len) <= 0 || EVP_PKEY_derive (pctx, out, out_len) <= 0) {
		goto failed;
	}

	EVP_PKEY_CTX_free (pctx);

	return NGX_OK;

failed:

	if (pctx) {
		EVP_PKEY_CTX_free (pctx);
	}

	ngx_log_error (NGX_LOG_ERR, log, 0, "quic preread: HKDF extract failed");

	return NGX_ERROR;
}

static ngx_int_t
ngx_stream_quic_preread_hkdf_expand(u_char *out, size_t out_len, const u_char *prk, size_t prk_len, const char *label, ngx_log_t *log) {
	u_char info[32];
	size_t label_len, info_len;
	EVP_PKEY_CTX *pctx;

	/* HKDF-Expand-Label, RFC 8446, section 7.1 */

	label_len = ngx_strlen (label);
	info_len = 2 + 1 + label_len + 1;

	info[0] = 0;
	info[1] = (u_char)out_len;
	info[2] = (u_char)label_len;
	ngx_memcpy (info + 3, label, label_len);
	info[3 + label_len] = 0;

	pctx = EVP_PKEY_CTX_new_id (EVP_PKEY_HKDF, NULL);
	if (pctx == NULL) {
		goto failed;
	}

	if (EVP_PKEY_derive_init (pctx) <= 0 || EVP_PKEY_CTX_hkdf_mode (pctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) <= 0 || EVP_PKEY_CTX_set_hkdf_md (pctx, EVP_sha256 ()) <= 0 || EVP_PKEY_CTX_set1_hkdf_key (pctx, prk, prk_len) <= 0 || EVP_PKEY_CTX_add1_hkdf_info (pctx, info, info_len) <= 0 || EVP_PKEY_derive (pctx, out, &out_len) <= 0) {
		goto failed;
	}

	EVP_PKEY_CTX_free (pctx);

	return NGX_OK;

failed:

	if (pctx) {
		EVP_PKEY_CTX_free (pctx);
	}

	ngx_log_error (NGX_LOG_ERR, log, 0, "quic preread: HKDF expand failed");

	return NGX_ERROR;
}

static ngx_int_t
ngx_stream_quic_preread_hp_mask(u_char *mask, const u_char *hp, const u_char *sample, ngx_log_t *log) {
	EVP_CIPHER_CTX *ctx;
	int len;

	/* AES-based header protection, RFC 9001, section 5.4.3 */

	ctx = EVP_CIPHER_CTX_new ();
	if (ctx == NULL) {
		goto failed;
	}

	if (EVP_EncryptInit_ex (ctx, EVP_aes_128_ecb (), NULL, hp, NULL) != 1 || EVP_CIPHER_CTX_set_padding (ctx, 0) != 1 || EVP_EncryptUpdate (ctx, mask, &len, sample, QP_HP_SAMPLE_LEN) != 1 || len != QP_HP_SAMPLE_LEN) {
		goto failed;
	}

	EVP_CIPHER_CTX_free (ctx);

	return NGX_OK;

failed:

	if (ctx) {
		EVP_CIPHER_CTX_free (ctx);
	}

	ngx_log_error (NGX_LOG_ERR, log, 0, "quic preread: header protection failed");

	return NGX_ERROR;
}

static ngx_int_t
ngx_stream_quic_preread_gcm_open(const u_char *key, const u_char *nonce, const u_char *ad, size_t ad_len, const u_char *in, size_t in_len, const u_char *tag, u_char *out, ngx_log_t *log) {
	EVP_CIPHER_CTX *ctx;
	int len;

	/* AEAD_AES_128_GCM, RFC 9001, section 5.3 */

	ctx = EVP_CIPHER_CTX_new ();
	if (ctx == NULL) {
		goto failed;
	}

	if (EVP_DecryptInit_ex (ctx, EVP_aes_128_gcm (), NULL, NULL, NULL) != 1 || EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_SET_IVLEN, QP_IV_LEN, NULL) != 1 || EVP_DecryptInit_ex (ctx, NULL, NULL, key, nonce) != 1 || EVP_DecryptUpdate (ctx, NULL, &len, ad, ad_len) != 1 || EVP_DecryptUpdate (ctx, out, &len, in, in_len) != 1 || EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_TAG, QP_TAG_LEN, (void *)tag) != 1 || EVP_DecryptFinal_ex (ctx, NULL, &len) != 1) {
		goto failed;
	}

	EVP_CIPHER_CTX_free (ctx);

	return NGX_OK;

failed:

	if (ctx) {
		EVP_CIPHER_CTX_free (ctx);
	}

	ngx_log_error (NGX_LOG_ERR, log, 0, "quic preread: AEAD open failed");

	return NGX_ERROR;
}

static ngx_int_t
ngx_stream_quic_preread_parse_hello(ngx_stream_quic_preread_ctx_t *ctx,
	u_char *pos,
	u_char *last) {
	size_t left, n, size, ext;
	u_char *dst, *p;
	ngx_uint_t state;

	/*
	 * TLS ClientHello, RFC 8446, section 4.1.2, carried by the QUIC
	 * CRYPTO stream without the record layer, RFC 9001, section 4.
	 * The state machine mirrors the one of ssl_preread.
	 */

	enum {
		sw_start = 0,
		sw_header, /* handshake msg_type, length */
		sw_version, /* legacy_version */
		sw_random, /* random */
		sw_sid_len, /* session_id length */
		sw_sid, /* session_id */
		sw_cs_len, /* cipher_suites length */
		sw_cs, /* cipher_suites */
		sw_cm_len, /* compression_methods length */
		sw_cm, /* compression_methods */
		sw_ext_len, /* extensions length */
		sw_ext, /* extension */
		sw_ext_header, /* extension_type, extension_data length */
		sw_sni_len, /* SNI length */
		sw_sni_host_head, /* SNI name_type, host_name length */
		sw_sni_host, /* SNI host_name */
		sw_alpn_len, /* ALPN length */
		sw_alpn_proto_len, /* ALPN protocol_name length */
		sw_alpn_proto_data /* ALPN protocol_name */
	};

	ngx_log_debug2 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: state %ui left %z", ctx->state, ctx->left);

	state = ctx->state;
	size = ctx->size;
	left = ctx->left;
	ext = ctx->ext;
	dst = ctx->dst;
	p = ctx->buf;

	for (;;) {
		n = ngx_min ((size_t) (last - pos), size);

		if (dst) {
			dst = ngx_cpymem (dst, pos, n);
		}

		pos += n;
		size -= n;
		left -= n;

		if (size != 0) {
			break;
		}

		switch (state) {

		case sw_start:
			state = sw_header;
			dst = p;
			size = 4;
			left = size;
			break;

		case sw_header:
			if (p[0] != 1) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: not a client hello");
				return NGX_DECLINED;
			}

			state = sw_version;
			dst = NULL;
			size = 2;
			left = (p[1] << 16) + (p[2] << 8) + p[3];
			break;

		case sw_version:
			state = sw_random;
			dst = NULL;
			size = 32;
			break;

		case sw_random:
			state = sw_sid_len;
			dst = p;
			size = 1;
			break;

		case sw_sid_len:
			state = sw_sid;
			dst = NULL;
			size = p[0];
			break;

		case sw_sid:
			state = sw_cs_len;
			dst = p;
			size = 2;
			break;

		case sw_cs_len:
			state = sw_cs;
			dst = NULL;
			size = (p[0] << 8) + p[1];
			break;

		case sw_cs:
			state = sw_cm_len;
			dst = p;
			size = 1;
			break;

		case sw_cm_len:
			state = sw_cm;
			dst = NULL;
			size = p[0];
			break;

		case sw_cm:
			if (left == 0) {
				/* no extensions */
				return NGX_OK;
			}

			state = sw_ext_len;
			dst = p;
			size = 2;
			break;

		case sw_ext_len:
			if (left != (size_t) (p[0] << 8) + p[1]) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: extensions length error");
				return NGX_DECLINED;
			}

			/* fall through */

		case sw_ext:
			if (left == 0) {
				return NGX_OK;
			}

			state = sw_ext_header;
			dst = p;
			size = 4;
			break;

		case sw_ext_header:
			ext = (p[2] << 8) + p[3];

			if (p[0] == 0 && p[1] == 0) {
				/* SNI extension */
				if (ctx->host.data != NULL) {
					ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: duplicate SNI");
					return NGX_DECLINED;
				}

				state = sw_sni_len;
				dst = p;
				size = 2;
				break;
			}

			if (p[0] == 0 && p[1] == 16) {
				/* ALPN extension */
				if (ctx->alpn.data != NULL) {
					ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: duplicate ALPN");
					return NGX_DECLINED;
				}

				state = sw_alpn_len;
				dst = p;
				size = 2;
				break;
			}

			state = sw_ext;
			dst = NULL;
			size = ext;
			break;

		case sw_sni_len:
			if (ext < 5 || ext != 2 + (size_t) (p[0] << 8) + p[1]) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: SNI format error");
				return NGX_DECLINED;
			}
			ext -= 2;

			state = sw_sni_host_head;
			dst = p;
			size = 3;
			break;

		case sw_sni_host_head:
			if (p[0] != 0) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: SNI hostname type is not DNS");
				return NGX_DECLINED;
			}

			size = (p[1] << 8) + p[2];

			if (ext < 3 + size) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: SNI format error");
				return NGX_DECLINED;
			}
			ext -= 3 + size;

			ctx->host.data = ngx_pnalloc (ctx->pool, size);
			if (ctx->host.data == NULL) {
				return NGX_ERROR;
			}

			state = sw_sni_host;
			dst = ctx->host.data;
			break;

		case sw_sni_host:
			ctx->host.len = (p[1] << 8) + p[2];

			ngx_log_debug1 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: SNI %V", &ctx->host);

			state = sw_ext;
			dst = NULL;
			size = ext;
			break;

		case sw_alpn_len:
			if (ext < 4 || ext != 2 + (size_t) (p[0] << 8) + p[1]) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: ALPN format error");
				return NGX_DECLINED;
			}
			ext -= 2;

			ctx->alpn.data = ngx_pnalloc (ctx->pool, ext);
			if (ctx->alpn.data == NULL) {
				return NGX_ERROR;
			}

			state = sw_alpn_proto_len;
			dst = p;
			size = 1;
			break;

		case sw_alpn_proto_len:
			size = p[0];

			if (size == 0) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: ALPN empty protocol");
				return NGX_DECLINED;
			}

			if (ext < 1 + size) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: ALPN format error");
				return NGX_DECLINED;
			}
			ext -= 1 + size;

			state = sw_alpn_proto_data;
			dst = ctx->alpn.data + ctx->alpn.len;
			break;

		case sw_alpn_proto_data:
			ctx->alpn.len += p[0];

			ngx_log_debug1 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: ALPN protocols \"%V\"", &ctx->alpn);

			if (ext) {
				ctx->alpn.data[ctx->alpn.len++] = ',';

				state = sw_alpn_proto_len;
				dst = p;
				size = 1;
				break;
			}

			state = sw_ext;
			dst = NULL;
			size = 0;
			break;

		default:
			return NGX_DECLINED;
		}

		if (left < size) {
			ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0, "quic preread: failed to parse handshake");
			return NGX_DECLINED;
		}
	}

	/* ran out of data; the state is saved in the context and the
	 * parse is resumed with the next portion of the ClientHello,
	 * reassembled from the following datagrams */

	ctx->state = state;
	ctx->size = size;
	ctx->left = left;
	ctx->ext = ext;
	ctx->dst = dst;

	return NGX_AGAIN;
}

static ngx_int_t
ngx_stream_quic_preread_servername(ngx_stream_session_t *s,
	ngx_str_t *servername) {
	ngx_int_t rc;
	ngx_str_t host;
	ngx_connection_t *c;
	ngx_stream_core_srv_conf_t *cscf;

	c = s->connection;

	if (servername->len == 0) {
		return NGX_OK;
	}

	host = *servername;

	rc = ngx_stream_validate_host (&host, c->pool, 0);

	if (rc == NGX_ERROR) {
		return NGX_ERROR;
	}

	if (rc == NGX_DECLINED) {
		return NGX_OK;
	}

	rc = ngx_stream_find_virtual_server (s, &host, &cscf);

	if (rc == NGX_ERROR) {
		return NGX_ERROR;
	}

	if (rc == NGX_DECLINED) {
		return NGX_OK;
	}

	s->srv_conf = cscf->ctx->srv_conf;

	ngx_set_connection_log (c, cscf->error_log);

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_variable(ngx_stream_session_t *s,
	ngx_stream_variable_value_t *v,
	uintptr_t data) {
	ngx_str_t *val;
	ngx_stream_quic_preread_ctx_t *ctx;

	ctx = ngx_stream_get_module_ctx (s, ngx_stream_quic_preread_module);

	if (ctx == NULL) {
		v->not_found = 1;
		return NGX_OK;
	}

	switch (data) {

	case QP_VAR_VERSION:
		val = &ctx->version_str;
		break;

	case QP_VAR_SNI:
		val = &ctx->host;
		break;

	case QP_VAR_ALPN:
		val = &ctx->alpn;
		break;

	case QP_VAR_DCID:
		val = &ctx->dcid;
		break;

	case QP_VAR_SCID:
		val = &ctx->scid;
		break;

	default:
		v->not_found = 1;
		return NGX_OK;
	}

	v->valid = 1;
	v->no_cacheable = 0;
	v->not_found = 0;
	v->len = val->len;
	v->data = val->data;

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_add_variables(ngx_conf_t *cf) {
	ngx_stream_variable_t *var, *v;

	for (v = ngx_stream_quic_preread_vars; v->name.len; v++) {
		var = ngx_stream_add_variable (cf, &v->name, v->flags);
		if (var == NULL) {
			return NGX_ERROR;
		}

		var->get_handler = v->get_handler;
		var->data = v->data;
	}

	return NGX_OK;
}

static void *
ngx_stream_quic_preread_create_srv_conf(ngx_conf_t *cf) {
	ngx_stream_quic_preread_srv_conf_t *conf;

	conf = ngx_pcalloc (cf->pool, sizeof (ngx_stream_quic_preread_srv_conf_t));
	if (conf == NULL) {
		return NULL;
	}

	conf->enabled = NGX_CONF_UNSET;

	return conf;
}

static char *
ngx_stream_quic_preread_merge_srv_conf(ngx_conf_t *cf, void *parent, void *child) {
	ngx_stream_quic_preread_srv_conf_t *prev = parent;
	ngx_stream_quic_preread_srv_conf_t *conf = child;

	ngx_conf_merge_value (conf->enabled, prev->enabled, 0);

	return NGX_CONF_OK;
}

static ngx_int_t
ngx_stream_quic_preread_init(ngx_conf_t *cf) {
	ngx_stream_handler_pt *h;
	ngx_stream_core_main_conf_t *cmcf;

	cmcf = ngx_stream_conf_get_module_main_conf (cf, ngx_stream_core_module);

	h = ngx_array_push (&cmcf->phases[NGX_STREAM_PREREAD_PHASE].handlers);
	if (h == NULL) {
		return NGX_ERROR;
	}

	*h = ngx_stream_quic_preread_handler;

	return NGX_OK;
}
