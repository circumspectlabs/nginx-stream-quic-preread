
/*
 * TLS ClientHello handling of the quic_preread module: reassembly of
 * the CRYPTO stream and the hello state machine.
 */

#include "ngx_stream_quic_preread.h"

ngx_int_t
ngx_stream_quic_preread_add_chunk(ngx_stream_quic_preread_ctx_t *ctx,
	uint64_t off, u_char *data, size_t len) {
	size_t i, n;

	/*
	 * Place the chunk at its stream offset and advance hello_len, the
	 * contiguous prefix of the reassembled ClientHello.  The buffer
	 * and its coverage bitmap are allocated once, on the first chunk.
	 *
	 * Overlapping bytes must be identical to what is stored already:
	 * a retransmission repeats the same stream, and a conflict means
	 * the chunk is bogus (the initial keys are public, so anyone can
	 * forge Initial packets), so the conflicting chunk is rejected and
	 * the stored data is kept.
	 */

	if (off > QP_HELLO_MAX || len > QP_HELLO_MAX - (size_t)off) {
		return NGX_DECLINED;
	}

	if (ctx->hello == NULL) {
		ctx->hello = ngx_pnalloc (ctx->pool, QP_HELLO_MAX + QP_HELLO_MAX / 8);
		if (ctx->hello == NULL) {
			return NGX_ERROR;
		}

		ctx->map = ctx->hello + QP_HELLO_MAX;
		ngx_memset (ctx->map, 0, QP_HELLO_MAX / 8);
	}

	for (i = 0; i < len; i++) {
		if ((ctx->map[(off + i) >> 3] & (1 << ((off + i) & 7)))
			&& ctx->hello[off + i] != data[i])
		{
			ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
				"quic preread: conflicting CRYPTO data");
			return NGX_BUSY;
		}
	}

	ngx_memcpy (ctx->hello + off, data, len);

	for (i = 0; i < len; i++) {
		ctx->map[(off + i) >> 3] |= (u_char)(1 << ((off + i) & 7));
	}

	n = ctx->hello_len;

	while (n < QP_HELLO_MAX && (ctx->map[n >> 3] & (1 << (n & 7)))) {
		n++;
	}

	ctx->hello_len = n;
	ctx->crypto_seen = 1;

	return NGX_OK;
}

ngx_int_t
ngx_stream_quic_preread_parse_hello(ngx_stream_quic_preread_ctx_t *ctx,
	u_char *pos, u_char *last) {
	size_t left, n, size, ext;
	u_char *dst, *p;
	ngx_uint_t state;

	/*
	 * TLS ClientHello, RFC 8446, section 4.1.2, carried by the QUIC
	 * CRYPTO stream without the record layer, RFC 9001, section 4.
	 * The state machine mirrors the one of ssl_preread: it is fed the
	 * contiguous prefix of the reassembled ClientHello starting at
	 * ctx->hello_parsed, saves its state on incomplete input and is
	 * resumed with the next portion.  NGX_OK means the hello was
	 * parsed to the end (with or without SNI), NGX_DECLINED that it
	 * is invalid or unsupported, NGX_AGAIN that more bytes are needed.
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

	ngx_log_debug2 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
		"quic preread: state %ui left %z", ctx->state, ctx->left);

	state = ctx->state;
	size = ctx->size;
	left = ctx->left;
	ext = ctx->ext;
	dst = ctx->dst;
	p = ctx->buf;

	for (;;) {
		n = ngx_min ((size_t)(last - pos), size);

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
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: not a client hello");
				return NGX_DECLINED;
			}

			state = sw_version;
			dst = NULL;
			size = 2;
			left = (p[1] << 16) + (p[2] << 8) + p[3];

			/*
			 * The reassembly buffer stores the complete handshake
			 * message, the four-byte header included, so a body
			 * larger than QP_HELLO_MAX - 4 can never be collected
			 * and the hello is rejected up front.  Together with
			 * the extension length check at sw_ext_header this
			 * bounds every extension-derived allocation, whatever
			 * the declared lengths are.
			 */
			if (left > QP_HELLO_MAX - 4) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: client hello too large");
				return NGX_DECLINED;
			}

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
			if (left != (size_t)(p[0] << 8) + p[1]) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: extensions length error");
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

			/*
			 * The extension data must fit the remaining
			 * handshake body: together with the body cap at
			 * sw_header this bounds every extension-derived
			 * length, so no malformed field below can trigger
			 * an allocation above the reassembly limit,
			 * whatever the extension headers declare.
			 */
			if (ext > left) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: extension beyond the handshake body");
				return NGX_DECLINED;
			}

			if (p[0] == 0 && p[1] == 0) {
				/* SNI extension */
				if (ctx->host.data != NULL) {
					ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
						"quic preread: duplicate SNI");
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
					ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
						"quic preread: duplicate ALPN");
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
			if (ext < 5 || ext != 2 + (size_t)(p[0] << 8) + p[1]) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: SNI format error");
				return NGX_DECLINED;
			}
			ext -= 2;

			state = sw_sni_host_head;
			dst = p;
			size = 3;
			break;

		case sw_sni_host_head:
			if (p[0] != 0) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: SNI hostname type is not DNS");
				return NGX_DECLINED;
			}

			/*
			 * The buffer is sized from the declared hostname
			 * length, already validated against the enclosing
			 * extension (ext < 3 + size above), which is itself
			 * bounded by the handshake body: the allocation cannot
			 * exceed the reassembly limit.  The name is published
			 * as ctx->host only once the complete host_name field
			 * has been read (sw_sni_host), so a partial name is
			 * never exposed, and its length is never set when the
			 * extension or the hello is rejected.
			 */
			size = (p[1] << 8) + p[2];

			if (size == 0) {
				/* a host_name must not be empty, RFC 6066,
				 * section 3; an empty entry rejects the hello */
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: empty SNI hostname");
				return NGX_DECLINED;
			}

			if (ext < 3 + size) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: SNI format error");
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

			ngx_log_debug1 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
				"quic preread: SNI %V", &ctx->host);

			state = sw_ext;
			dst = NULL;
			size = ext;
			break;

		case sw_alpn_len:
			if (ext < 4 || ext != 2 + (size_t)(p[0] << 8) + p[1]) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: ALPN format error");
				return NGX_DECLINED;
			}
			ext -= 2;

			/*
			 * The staging buffer holds the extension data: every
			 * protocol consumes 1 + length bytes of it and
			 * contributes at most length bytes plus one comma
			 * separator, so the writes can never reach the end of
			 * the allocation.  ext is bounded twice, by the
			 * handshake length and by the extension length check
			 * at sw_ext_header, whatever the fields declare.
			 * Protocol identifiers are opaque bytes; the
			 * comma-separated representation matches ssl_preread
			 * and an identifier containing a comma is ambiguous
			 * in it — a documented limitation of the variable
			 * format.  The list is published as ctx->alpn only
			 * when the complete extension has parsed.
			 */
			ctx->alpn_stage = ngx_pnalloc (ctx->pool, ext);
			if (ctx->alpn_stage == NULL) {
				return NGX_ERROR;
			}

			ctx->alpn_stage_len = 0;

			state = sw_alpn_proto_len;
			dst = p;
			size = 1;
			break;

		case sw_alpn_proto_len:
			size = p[0];

			if (size == 0) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: ALPN empty protocol");
				return NGX_DECLINED;
			}

			if (ext < 1 + size) {
				ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
					"quic preread: ALPN format error");
				return NGX_DECLINED;
			}
			ext -= 1 + size;

			state = sw_alpn_proto_data;
			dst = ctx->alpn_stage + ctx->alpn_stage_len;
			break;

		case sw_alpn_proto_data:
			ctx->alpn_stage_len += p[0];

			if (ext) {
				ctx->alpn_stage[ctx->alpn_stage_len++] = ',';

				state = sw_alpn_proto_len;
				dst = p;
				size = 1;
				break;
			}

			/* the extension is complete: publish the list */
			ctx->alpn.data = ctx->alpn_stage;
			ctx->alpn.len = ctx->alpn_stage_len;

			ngx_log_debug1 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
				"quic preread: ALPN protocols \"%V\"", &ctx->alpn);

			state = sw_ext;
			dst = NULL;
			size = 0;
			break;

		default:
			return NGX_DECLINED;
		}

		if (left < size) {
			ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
				"quic preread: failed to parse handshake");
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

ngx_int_t
ngx_stream_quic_preread_result(ngx_stream_quic_preread_ctx_t *ctx) {
	ngx_int_t rc;

	/*
	 * Whether the outcome of the preread is final: NGX_OK when
	 * nothing more could change it, NGX_AGAIN when more datagrams
	 * would.  The handler completes on the first datagram either way
	 * — waiting cannot be combined with transparent UDP forwarding,
	 * see the comment in ngx_stream_quic_preread_handler() — but the
	 * answer is what the debug log reports, and the unit tests pin
	 * it: crypto_seen without hello_done, including chunks that do
	 * not start at offset zero, means the ClientHello is still
	 * incomplete, which must not be mistaken for a final empty
	 * answer.
	 */

	if (ctx->hello_done) {
		/* parsed to the end, not a ClientHello, or too big */
		rc = NGX_OK;

	} else if (ctx->crypto_seen) {
		/* reassembly is in progress: more datagrams would help */
		rc = NGX_AGAIN;

	} else {
		/* no CRYPTO data at all: a client always starts its crypto
		 * stream with the ClientHello at offset 0, so nothing more
		 * can come of use */
		rc = NGX_OK;
	}

	return rc;
}
