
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
 * is passed to the upstream, unmodified.  The ClientHello is parsed
 * from CRYPTO frames that may be fragmented and out of stream order
 * within the datagram.  The preread completes on the first datagram:
 * waiting for a ClientHello split across datagrams cannot be combined
 * with transparent UDP forwarding in the stock preread architecture,
 * so such connections are routed by the default branch — see the
 * comment in the handler.  The QUIC connection itself is never
 * terminated, similar to how ssl_preread never terminates TLS.
 */

#include "ngx_stream_quic_preread.h"

typedef struct {
	ngx_flag_t enabled;
} ngx_stream_quic_preread_srv_conf_t;

static ngx_int_t ngx_stream_quic_preread_handler(ngx_stream_session_t *s);
static ngx_int_t ngx_stream_quic_preread_servername(ngx_stream_session_t *s,
	ngx_str_t *servername);
static ngx_int_t ngx_stream_quic_preread_variable(ngx_stream_session_t *s,
	ngx_stream_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_stream_quic_preread_add_variables(ngx_conf_t *cf);
static void *ngx_stream_quic_preread_create_srv_conf(ngx_conf_t *cf);
static char *ngx_stream_quic_preread_merge_srv_conf(ngx_conf_t *cf,
	void *parent, void *child);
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

	{ ngx_string ("quic_preread_version"), NULL,
		ngx_stream_quic_preread_variable, QP_VAR_VERSION, 0, 0 },

	{ ngx_string ("quic_preread_server_name"), NULL,
		ngx_stream_quic_preread_variable, QP_VAR_SNI, 0, 0 },

	{ ngx_string ("quic_preread_alpn_protocols"), NULL,
		ngx_stream_quic_preread_variable, QP_VAR_ALPN, 0, 0 },

	{ ngx_string ("quic_preread_dcid"), NULL,
		ngx_stream_quic_preread_variable, QP_VAR_DCID, 0, 0 },

	{ ngx_string ("quic_preread_scid"), NULL,
		ngx_stream_quic_preread_variable, QP_VAR_SCID, 0, 0 },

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

		/* no packet processed yet; the next expected packet number
		 * is zero */
		ctx->largest_pn = (uint64_t) -1;
	}

	/*
	 * The buffer is never consumed or modified here: the datagram is
	 * later passed to the upstream by the proxy module, unchanged.
	 * The walk covers the whole visible buffer; processing is
	 * idempotent, so repeated views of the same datagram are
	 * harmless on both preread paths of nginx.
	 */

	rc = ngx_stream_quic_preread_walk (ctx, c->buffer->pos, c->buffer->last);

	if (rc == NGX_ERROR) {
		return NGX_ERROR;
	}

	if (ctx->dcid_len == 0) {
		/* not a datagram this module can say anything about: not
		 * QUIC, or not a QUIC v1 Initial */
		ngx_stream_set_ctx (s, NULL, ngx_stream_quic_preread_module);
		return NGX_DECLINED;
	}

	/*
	 * The preread always completes on this first datagram; the
	 * module never asks for more.  Waiting for a ClientHello that
	 * spans several datagrams cannot be combined with transparent
	 * UDP proxying in the stock preread architecture:
	 *
	 * - where nginx peeks (Linux with EPOLLRDHUP, kqueue), the
	 *   peeking preread clears the buffer as soon as the handler
	 *   finishes.  For TCP that is harmless, the bytes stay in the
	 *   socket and the proxy reads them again; for a UDP session
	 *   the first datagram was consumed by recvmsg() at session
	 *   creation and exists only in that buffer, so it would be
	 *   discarded and an empty datagram forwarded instead
	 *   (verified experimentally by tests/e2e/07);
	 *
	 * - where nginx receives into the buffer (select, poll, epoll
	 *   without RDHUP), every datagram that arrives during the wait
	 *   is appended to the buffer, and the proxy would forward the
	 *   accumulated bytes as one datagram.
	 *
	 * Either way a datagram boundary would be lost, so the module
	 * extracts what the first datagram carries — a ClientHello
	 * complete in one datagram, as curl and the browsers send it —
	 * and a split ClientHello leaves the server name empty and
	 * routes by the default branch.  The connection itself is
	 * always fully transparent: every datagram, first to last, is
	 * forwarded upstream individually, byte-identical, in order.
	 */

	if (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN) {
		ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, c->log, 0,
			"quic preread: incomplete ClientHello, proceeding");
	}

	/* the datagram was recognized as QUIC, the SNI (if any) may
	 * select a virtual server */
	return ngx_stream_quic_preread_servername (s, &ctx->host);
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
	ngx_stream_variable_value_t *v, uintptr_t data) {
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
ngx_stream_quic_preread_merge_srv_conf(ngx_conf_t *cf, void *parent,
	void *child) {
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
