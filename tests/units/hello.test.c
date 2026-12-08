
/*
 * see hello.test.h
 */

#include "support.h"

void
test_split_chunks (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[2];
	size_t hello_len, half, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: CRYPTO split into frames\n");

	hello_len = build_sni_pair (stream, &half, "inframe.test");

	chunks[0].off = 0;
	chunks[0].len = half;
	chunks[1].off = half;
	chunks[1].len = hello_len - half;

	ctx = fresh_ctx ();
	check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 2, stream, hello_len)
		== 0,
		"an Initial with two CRYPTO frames builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "inframe.test", "SNI from the split frames");
	check (ctx->hello_len == hello_len, "the hello is fully reassembled");
}

void
test_out_of_order (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[2];
	size_t hello_len, half, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: CRYPTO frames out of stream order\n");

	hello_len = build_sni_pair (stream, &half, "oorder.test");

	/* the second half first, then the first */
	chunks[0].off = half;
	chunks[0].len = hello_len - half;
	chunks[1].off = 0;
	chunks[1].len = half;

	ctx = fresh_ctx ();
	check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 2, stream, hello_len)
		== 0,
		"an Initial with reversed CRYPTO frames builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "oorder.test", "SNI from the out-of-order frames");
	check (ctx->hello_len == hello_len, "the hello is fully reassembled");
}

void
test_incomplete_header (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: an incomplete handshake header\n");

	build_clienthello (stream, &hello_len, "slow.test", "h3");

	/* only the first three bytes of the ClientHello: fewer than the
	 * four-byte handshake header, and the parse must wait */
	chunks[0].off = 0;
	chunks[0].len = 3;

	ctx = fresh_ctx ();
	check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"an Initial with a 3-byte CRYPTO chunk builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check (ctx->hello_done == 0,
		"a short chunk is not mistaken for a final answer");
	check (ctx->hello_len == 3, "the three bytes are kept");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"result: more data would complete the header");

	/* the rest of the ClientHello arrives in the next datagram */
	chunks[0].off = 3;
	chunks[0].len = hello_len - 3;

	check (build_initial (pkt, &n, 8, 1, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"the continuation Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the continuation walks");
	check_str (&ctx->host, "slow.test", "SNI after the header completes");
	check (ctx->hello_len == hello_len, "the hello is fully reassembled");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK, "result: done");
}

void
test_no_sni (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: a ClientHello without SNI\n");

	/* no SNI extension, only ALPN */
	build_clienthello (stream, &hello_len, NULL, "h3");

	chunks[0].off = 0;
	chunks[0].len = hello_len;

	ctx = fresh_ctx ();
	check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"an Initial without SNI builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check (ctx->host.data == NULL, "no SNI is set");
	check (ctx->host.len == 0, "the SNI variable is empty");
	check_str (&ctx->alpn, "h3", "ALPN still parses");
	check (ctx->hello_done == 1, "hello_done is set");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done, no SNI can come");
}

void
test_multi_alpn (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: SNI with multiple ALPN protocols\n");

	build_clienthello (stream, &hello_len, "multi.test", "h3,h3-29");

	chunks[0].off = 0;
	chunks[0].len = hello_len;

	ctx = fresh_ctx ();
	check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"an Initial with a two-protocol ALPN list builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "multi.test", "SNI");
	check_str (&ctx->alpn, "h3,h3-29", "the full ALPN list");
	check (ctx->hello_done == 1, "hello_done is set");
}

void
test_sni_before_alpn (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, n, alpn_at, i;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: SNI parsed before the ALPN data is available\n");

	build_clienthello (stream, &hello_len, "early.test", "h3");

	/* the offset at which the ALPN extension starts, right after
	 * the SNI extension: 0x00 0x10, the extension type */
	alpn_at = 0;

	for (i = 0; i + 1 < hello_len; i++) {
		if (stream[i] == 0 && stream[i + 1] == 16) {
			alpn_at = i;
			break;
		}
	}

	check (alpn_at > 0 && alpn_at < hello_len, "the ALPN offset is found");

	ctx = fresh_ctx ();

	/* the first datagram ends right after the SNI extension: the
	 * SNI is parsed, but the preread must not finish yet */
	chunks[0].off = 0;
	chunks[0].len = alpn_at;
	check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"the Initial with the SNI part builds");

	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the SNI part walks");
	check_str (&ctx->host, "early.test", "the SNI is already parsed");
	check (ctx->alpn.data == NULL, "no ALPN yet");
	check (ctx->hello_done == 0, "the preread is not done");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"more datagrams would complete the ALPN; the outcome is not final at the SNI");

	/* the rest arrives in the next datagram */
	chunks[0].off = alpn_at;
	chunks[0].len = hello_len - alpn_at;
	check (build_initial (pkt, &n, 8, 1, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"the Initial with the ALPN part builds");

	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the ALPN part walks");
	check_str (&ctx->host, "early.test", "the SNI is kept");
	check_str (&ctx->alpn, "h3", "the ALPN list is complete");
	check (ctx->hello_done == 1, "hello_done is set");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK, "result: done");
}

void
test_oversized_hello (void) {
	u_char pkt[1200];
	size_t n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: a ClientHello too large to reassemble\n");

	/* a handshake header declaring a body of 70007 bytes: far
	 * beyond the 16 kByte reassembly buffer, so the hello can
	 * never be collected, whatever its fields declare */
	{
		u_char payload[] = { 0x06, 0x00, 0x08,
			0x01, 0x01, 0x11, 0x70, /* 70007 bytes of body */
			0x03, 0x03, 0xaa, 0xbb };

		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 1, payload,
			sizeof (payload), 1200) == 0,
			"the oversized-hello Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks without harm");
		check (ctx->hello_len == 8, "the chunk is stored, the parse declines");
		check (ctx->host.len == 0, "no SNI is taken");
		check (ctx->host.data == NULL, "no SNI is ever allocated");
		check (ctx->hello_done == 1, "the answer is final");
		check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
			"result: done, not a hang");
	}
}

void
test_alpn_edges (void) {
	u_char pkt[1200], payload[700];
	u_char *p;
	size_t n, plen, i;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: ALPN allocation and representation edges\n");

	/* a maximum-length ALPN identifier, 255 bytes */
	{
		static u_char stream[600];
		char big[256];
		size_t hello_len;

		memset (big, 'a', sizeof (big));
		big[255] = 0;

		build_clienthello (stream, &hello_len, "big.test", big);

		p = payload;
		*p++ = 0x06; /* CRYPTO */
		*p++ = 0x00; /* offset 0 */

		if (hello_len < 0x40) {
			*p++ = (u_char)hello_len;

		} else {
			*p++ = (u_char)(0x40 | (hello_len >> 8));
			*p++ = (u_char)(hello_len & 0xff);
		}

		memcpy (p, stream, hello_len);
		p += hello_len;
		plen = p - payload;

		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200)
			== 0,
			"the 255-byte ALPN Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks");
		check (ctx->alpn.len == 255, "the identifier is complete");
		check (ctx->alpn.data != NULL && ctx->alpn.data[254] == 'a',
			"the identifier bytes are intact");
		check_str (&ctx->host, "big.test", "SNI beside it");
	}

	/* a binary identifier containing a comma: the comma-separated
	 * representation is ambiguous for such identifiers, the same
	 * way it is for ssl_preread; the bytes are preserved as-is and
	 * the write stays inside the allocation */
	{
		static const u_char hello[] = {
			0x01, 0x00, 0x00, 0x39, /* client_hello, body 57 */
			0x03, 0x03, /* legacy_version */
			0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
			0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
			0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
			0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, /* random */
			0x00, /* session_id: empty */
			0x00, 0x04, 0x13, 0x01, 0x13, 0x02, /* cipher_suites */
			0x01, 0x00, /* compression_methods */
			0x00, 0x0c, /* extensions: 12 bytes */
			0x00, 0x10, /* ALPN */
			0x00, 0x08, /* extension data: 8 */
			0x00, 0x06, /* list: 6 */
			0x05, 'a', ',', 'b', 'c', 'd' /* one identifier, 5 bytes */
		};

		p = payload;
		*p++ = 0x06; /* CRYPTO */
		*p++ = 0x00; /* offset 0 */
		*p++ = 0x3d; /* length 61: the whole hello, minimal below 64 */
		memcpy (p, hello, sizeof (hello));
		p += sizeof (hello);
		plen = p - payload;

		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200)
			== 0,
			"the binary-identifier Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks");
		check (ctx->alpn.len == 5, "the identifier length is 5, not split");
		check (ctx->alpn.data != NULL && memcmp (ctx->alpn.data, "a,bcd", 5) == 0,
			"the identifier bytes pass through unharmed");
	}
}

void
test_truncated_fields (void) {
	u_char pkt[1200], stream[512];
	qp_chunk_t chunks[1];
	size_t hello_len, cut, i, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: truncated SNI and ALPN fields\n");

	/* a SNI declaring a 100-byte name with only 50 bytes present:
	 * the partial name is never completed and never exposed; the
	 * consistent builder makes the hello, the datagram simply ends
	 * in the middle of the name */
	{
		static u_char big[600];
		char name[101];
		size_t hello_len;

		memset (name, 'n', 100);
		name[100] = 0;

		build_clienthello (big, &hello_len, name, NULL);

		chunks[0].off = 0;
		chunks[0].len = hello_len - 50; /* cut in the middle of the name */

		ctx = fresh_ctx ();
		check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, big, hello_len)
			== 0,
			"the truncated-SNI Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks without harm");
		check (ctx->host.len == 0,
			"the partial name is never exposed as the SNI");
		check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
			"the outcome stays open on the incomplete data");
	}

	/* an ALPN list truncated in the middle of the second protocol:
	 * the SNI is kept, and the incomplete ALPN extension publishes
	 * nothing, not even the completed first protocol */
	build_clienthello (stream, &hello_len, "trunc.test", "h3,h3-29");

	for (cut = 0; cut + 5 < hello_len; cut++) {
		if (memcmp (stream + cut, "h3-29", 5) == 0) {
			break;
		}
	}

	check (cut + 5 <= hello_len, "the second ALPN protocol is found");

	chunks[0].off = 0;
	chunks[0].len = cut + 2; /* 'h', '3' then the cut, mid-protocol */

	ctx = fresh_ctx ();
	check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"the mid-ALPN Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check_str (&ctx->host, "trunc.test", "the completed SNI is kept");
	check (ctx->alpn.data == NULL && ctx->alpn.len == 0,
		"the incomplete ALPN extension publishes nothing");
	check (ctx->hello_done == 0, "the parse is not done");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"the outcome stays open, the accepted partial extraction");
}

void
test_hello_limit (void) {
	u_char pkt[1200], payload[64], *p;
	size_t n, plen, body;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: the total message size limit\n");

	/*
	 * The reassembly buffer holds the complete handshake message,
	 * the four-byte header included, so a declared body may be at
	 * most QP_HELLO_MAX - 4.  The datagrams below carry only the
	 * handshake header and a few body bytes: what matters is the
	 * declared length, not the delivered bytes.
	 */

	for (body = QP_HELLO_MAX - 5; body <= QP_HELLO_MAX; body++) {
		p = payload;
		*p++ = QP_FT_CRYPTO;
		*p++ = 0; /* offset 0 */
		*p++ = 8; /* 8 delivered bytes */
		*p++ = 1; /* client_hello */
		*p++ = (u_char)(body >> 16);
		*p++ = (u_char)((body >> 8) & 0xff);
		*p++ = (u_char)(body & 0xff);
		*p++ = 0x03;
		*p++ = 0x03;
		plen = p - payload;

		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200)
			== 0,
			"the declared-length Initial builds");

		if (body <= QP_HELLO_MAX - 4) {
			check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
				"it walks");
			check (ctx->hello_len == 8,
				"a body up to QP_HELLO_MAX - 4 is accepted");
			check (ctx->hello_done == 0,
				"the parse continues to wait for the declared bytes");
			check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
				"the outcome stays open");

		} else {
			check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
				"it walks without harm");
			check (ctx->hello_done == 1,
				"a total message above QP_HELLO_MAX is rejected up front");
			check (ctx->host.data == NULL, "no SNI is ever allocated");
			check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
				"result: done, the answer is final");
		}
	}
}

void
test_empty_sni (void) {
	u_char pkt[1200], payload[128], *p;
	size_t n, plen;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: empty and edge-case SNI hostnames\n");

	/* an empty host_name: rejected, the hello yields no SNI at
	 * all, and the ALPN extension behind it is never reached */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0; /* offset 0 */
	*p++ = 58; /* 58 delivered bytes, the whole hello below */
	*p++ = 1; /* client_hello */
	*p++ = 0; *p++ = 0; *p++ = 54; /* body 54 */
	*p++ = 0x03; *p++ = 0x03;
	{
		size_t i;

		for (i = 0; i < 32; i++) { /* random */
			*p++ = (u_char)(0x40 + i);
		}
	}
	*p++ = 0; /* session_id: empty */
	*p++ = 0; *p++ = 4; /* cipher_suites length */
	*p++ = 0x13; *p++ = 0x01; *p++ = 0x13; *p++ = 0x02;
	*p++ = 1; *p++ = 0; /* compression_methods */
	*p++ = 0; *p++ = 9; /* extensions total: 9 */
	*p++ = 0; *p++ = 0; /* SNI */
	*p++ = 0; *p++ = 5; /* extension data: 5 */
	*p++ = 0; *p++ = 3; /* list: 3 */
	*p++ = 0; /* host_name */
	*p++ = 0; *p++ = 0; /* name length: zero */
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the empty-hostname Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->host.data == NULL && ctx->host.len == 0,
		"an empty host_name is rejected");
	check (ctx->alpn.data == NULL,
		"the ALPN extension behind it is never reached");
	check (ctx->hello_done == 1, "the rejection is final");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK, "result: done");

	/* a one-byte hostname: extracted normally */
	{
		static u_char stream[512];
		size_t hello_len;

		build_clienthello (stream, &hello_len, "x", NULL);

		p = payload;
		*p++ = QP_FT_CRYPTO;
		*p++ = 0;
		p += put_varint (p, hello_len);
		memcpy (p, stream, hello_len);
		p += hello_len;
		plen = p - payload;

		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200)
			== 0,
			"the one-byte-hostname Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks");
		check_str (&ctx->host, "x", "a one-byte hostname is extracted");
		check (ctx->hello_done == 1, "hello_done is set");
	}

	/* a hostname length exceeding the SNI extension boundary: the
	 * declared name cannot fit the extension, so the hello is
	 * rejected */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0; /* offset 0 */
	*p++ = 58; /* the whole hello below */
	*p++ = 1; /* client_hello */
	*p++ = 0; *p++ = 0; *p++ = 54; /* body 54 */
	*p++ = 0x03; *p++ = 0x03;
	{
		size_t i;

		for (i = 0; i < 32; i++) { /* random */
			*p++ = (u_char)(0x40 + i);
		}
	}
	*p++ = 0; /* session_id: empty */
	*p++ = 0; *p++ = 4; /* cipher_suites length */
	*p++ = 0x13; *p++ = 0x01; *p++ = 0x13; *p++ = 0x02;
	*p++ = 1; *p++ = 0; /* compression_methods */
	*p++ = 0; *p++ = 9; /* extensions total: 9 */
	*p++ = 0; *p++ = 0; /* SNI */
	*p++ = 0; *p++ = 5; /* extension data: 5 */
	*p++ = 0; *p++ = 3; /* list: 3 */
	*p++ = 0; /* host_name */
	*p++ = 0; *p++ = 200; /* name length: far beyond the extension */
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the boundary-exceeding Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->host.data == NULL && ctx->hello_done == 1,
		"a hostname beyond the SNI extension boundary rejects the hello");
}

static size_t
find_ext (const u_char *hello, size_t len, u_char hi, u_char lo) {
	/* walk the extension chain and return the offset of the
	 * extension with the given type, or 0 when absent: a naive
	 * byte scan is not enough, since extension lengths can hold
	 * the same bytes as a type */
	size_t pos = 4 + 2 + 32; /* hs header, version, random */
	size_t n;

	if (pos >= len) {
		return 0;
	}

	n = hello[pos++]; /* session_id */
	pos += n;

	if (pos + 2 > len) {
		return 0;
	}

	n = ((size_t)hello[pos] << 8) + hello[pos + 1]; /* cipher_suites */
	pos += 2 + n;

	if (pos >= len) {
		return 0;
	}

	n = hello[pos++]; /* compression_methods */
	pos += n;
	pos += 2; /* the extensions total length */

	while (pos + 4 <= len) {
		size_t elen = ((size_t)hello[pos + 2] << 8) + hello[pos + 3];

		if (hello[pos] == hi && hello[pos + 1] == lo) {
			return pos;
		}

		pos += 4 + elen;
	}

	return 0;
}

void
test_ext_bounds (void) {
	u_char pkt[1200], payload[160], *p;
	size_t n, plen, i;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: extension lengths against the handshake body\n");

	/*
	 * The extension length is checked against the remaining
	 * handshake body before any extension state or allocation, so
	 * a field declaring tens of kilobytes is rejected before it
	 * can drive an allocation.  qp_peak_alloc, recorded by the
	 * stub allocators, is the proof: the fixed costs of one walk
	 * (the associated data, the plaintext, the reassembly buffer
	 * with its bitmap) stay around 20 kBytes, while the pre-fix
	 * behavior would allocate the declared 65000 bytes.
	 */

	/* an SNI extension declaring 65530 bytes in a small body:
	 * body = version(2) random(32) sid(1) cs(2+4) cm(1+1)
	 * ext_total(2) + SNI header(4) + list(3) + namelen(2) + "onlyname"
	 * = 62, CRYPTO 66 */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	*p++ = 66;
	*p++ = 1; /* client_hello */
	*p++ = 0; *p++ = 0; *p++ = 62; /* body 62 */
	*p++ = 0x03; *p++ = 0x03;
	for (i = 0; i < 32; i++) { /* random */
		*p++ = (u_char)(0x40 + i);
	}
	*p++ = 0; /* session_id: empty */
	*p++ = 0; *p++ = 4; /* cipher_suites length */
	*p++ = 0x13; *p++ = 0x01; *p++ = 0x13; *p++ = 0x02;
	*p++ = 1; *p++ = 0; /* compression_methods */
	*p++ = 0; *p++ = 17; /* extensions total: the SNI below */
	*p++ = 0; *p++ = 0; /* SNI */
	*p++ = 0xff; *p++ = 0xfa; /* extension data: 65530, way beyond */
	*p++ = 0; *p++ = 3; /* list */
	*p++ = 0; /* host_name */
	*p++ = 0; *p++ = 8; /* name length */
	memcpy (p, "onlyname", 8);
	p += 8;
	plen = p - payload;

	qp_peak_alloc = 0;
	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the huge-SNI-extension Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->host.data == NULL,
		"an extension beyond the handshake body is rejected");
	check (qp_peak_alloc < 20000,
		"the huge declared SNI drives no oversized allocation");
	check (ctx->hello_done == 1, "the rejection is final");

	/* an ALPN extension declaring 65535 bytes: body 54, CRYPTO 58 */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	*p++ = 58;
	*p++ = 1;
	*p++ = 0; *p++ = 0; *p++ = 54;
	*p++ = 0x03; *p++ = 0x03;
	for (i = 0; i < 32; i++) {
		*p++ = (u_char)(0x40 + i);
	}
	*p++ = 0;
	*p++ = 0; *p++ = 4;
	*p++ = 0x13; *p++ = 0x01; *p++ = 0x13; *p++ = 0x02;
	*p++ = 1; *p++ = 0;
	*p++ = 0; *p++ = 9; /* extensions total: the ALPN below */
	*p++ = 0; *p++ = 16; /* ALPN */
	*p++ = 0xff; *p++ = 0xff; /* extension data: 65535 */
	*p++ = 0; *p++ = 6; /* list */
	*p++ = 2;
	memcpy (p, "h3", 2);
	p += 2;
	plen = p - payload;

	qp_peak_alloc = 0;
	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the huge-ALPN-extension Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->alpn.data == NULL,
		"the huge declared ALPN list is rejected");
	check (qp_peak_alloc < 20000,
		"the huge declared ALPN drives no oversized allocation");

	/* an extension exceeding the body by exactly one byte: body 51,
	 * CRYPTO 55, ext_total 6, SNI header declaring 3 data bytes when
	 * only 2 remain */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	*p++ = 55;
	*p++ = 1;
	*p++ = 0; *p++ = 0; *p++ = 51;
	*p++ = 0x03; *p++ = 0x03;
	for (i = 0; i < 32; i++) {
		*p++ = (u_char)(0x40 + i);
	}
	*p++ = 0;
	*p++ = 0; *p++ = 4;
	*p++ = 0x13; *p++ = 0x01; *p++ = 0x13; *p++ = 0x02;
	*p++ = 1; *p++ = 0;
	*p++ = 0; *p++ = 6; /* extensions total: the SNI header + 2 bytes */
	*p++ = 0; *p++ = 0; /* SNI */
	*p++ = 0; *p++ = 3; /* extension data: one byte too many */
	*p++ = 0; *p++ = 3; /* list */
	plen = p - payload;

	qp_peak_alloc = 0;
	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the one-byte-over Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->host.data == NULL,
		"an extension one byte past the body is rejected");
	check (qp_peak_alloc < 20000, "the overlong extension allocates nothing");

	/* a valid extension ending exactly at the body boundary */
	{
		static u_char stream[512];
		size_t hello_len;

		build_clienthello (stream, &hello_len, "edge.test", NULL);

		p = payload;
		*p++ = QP_FT_CRYPTO;
		*p++ = 0;
		p += put_varint (p, hello_len);
		memcpy (p, stream, hello_len);
		p += hello_len;
		plen = p - payload;

		qp_peak_alloc = 0;
		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200)
			== 0,
			"the boundary-exact Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks");
		check_str (&ctx->host, "edge.test",
			"an extension ending exactly at the boundary is accepted");
		check (ctx->hello_done == 1, "hello_done is set");
	}

	/* a datagram cut in the middle of an extension header: the
	 * outcome stays open, and nothing oversized is allocated */
	{
		static u_char stream[512];
		size_t hello_len, cut;
		qp_chunk_t chunks[1];

		build_clienthello (stream, &hello_len, "cut.test", "h3");

		/* the SNI extension ends, the ALPN extension header begins */
		cut = find_ext (stream, hello_len, 0, 16);

		check (cut > 0 && cut < hello_len, "the ALPN offset is found");

		chunks[0].off = 0;
		chunks[0].len = cut + 2; /* two of the four header bytes */

		qp_peak_alloc = 0;
		ctx = fresh_ctx ();
		check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream,
			hello_len) == 0,
			"the mid-extension-header Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks without harm");
		check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
			"a truncated extension header leaves the outcome open");
		check (qp_peak_alloc < 20000,
			"a truncated extension header allocates nothing oversized");
	}
}

void
test_alpn_atomic (void) {
	u_char pkt[1200], payload[128], *p;
	size_t n, plen, hello_len, i;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: ALPN published only as a complete extension\n");

	/*
	 * The list is staged and published when the whole extension
	 * parsed: an incomplete or malformed ALPN extension exposes
	 * nothing, while a complete SNI extension before it stays.
	 */

	/* truncation at every protocol boundary of an "h3,h3-29" list */
	{
		static u_char stream[512];
		static const size_t cuts[] = {
			0, /* in the extension header */
			4, /* in the list length */
			5, /* at the first protocol length */
			6, /* in the first identifier */
			8, /* exactly after the first identifier */
			9, /* at the second protocol length */
			11, /* in the second identifier */
		};
		size_t alpn_at, c, k;

		build_clienthello (stream, &hello_len, "atomic.test", "h3,h3-29");

		alpn_at = find_ext (stream, hello_len, 0, 16);

		check (alpn_at > 0 && alpn_at < hello_len, "the ALPN offset is found");

		for (k = 0; k < sizeof (cuts) / sizeof (cuts[0]); k++) {
			qp_chunk_t chunks[1];

			c = alpn_at + cuts[k];

			if (c > hello_len) {
				c = hello_len;
			}

			chunks[0].off = 0;
			chunks[0].len = c;

			ctx = fresh_ctx ();
			check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream,
				hello_len) == 0,
				"the ALPN-truncated Initial builds");
			check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
				"it walks without harm");
			check_str (&ctx->host, "atomic.test",
				"the completed SNI survives every ALPN truncation");
			check (ctx->alpn.data == NULL && ctx->alpn.len == 0,
				"an incomplete ALPN extension publishes nothing");
		}

		/* the complete list publishes both protocols */
		{
			qp_chunk_t chunks[1];

			chunks[0].off = 0;
			chunks[0].len = hello_len;

			ctx = fresh_ctx ();
			check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream,
				hello_len) == 0,
				"the complete-ALPN Initial builds");
			check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
				"it walks");
			check_str (&ctx->alpn, "h3,h3-29",
				"the complete list publishes in full");
		}
	}

	/* a malformed second protocol: a zero-length identifier after a
	 * complete first one rejects the extension as a whole */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	*p++ = 61;
	*p++ = 1; /* client_hello */
	*p++ = 0; *p++ = 0; *p++ = 57; /* body 57 */
	*p++ = 0x03; *p++ = 0x03;
	for (i = 0; i < 32; i++) {
		*p++ = (u_char)(0x40 + i);
	}
	*p++ = 0; /* session_id */
	*p++ = 0; *p++ = 4;
	*p++ = 0x13; *p++ = 0x01; *p++ = 0x13; *p++ = 0x02;
	*p++ = 1; *p++ = 0; /* compression_methods */
	*p++ = 0; *p++ = 10; /* extensions total: 10 */
	*p++ = 0; *p++ = 16; /* ALPN */
	*p++ = 0; *p++ = 6; /* extension data: 6 */
	*p++ = 0; *p++ = 4; /* list: 4 */
	*p++ = 2; /* "h3" */
	*p++ = 'h';
	*p++ = '3';
	*p++ = 0; /* the second protocol length: zero, malformed */
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the malformed-second-protocol Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->alpn.data == NULL,
		"a malformed second protocol publishes nothing, "
		"not even the valid first one");
	check (ctx->hello_done == 1, "the rejection is final");

	/* a duplicate ALPN extension: the first is published, the
	 * duplicate rejects the hello deterministically.  body layout:
	 * version(2) random(32) sid(1) cs(2+4) cm(1+1) ext_total(2)
	 * + first ALPN: header(4) + data(list 2 + len 1 + "h3" 2 = 5)
	 * + second ALPN header(4)  →  body 58, CRYPTO 62 */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	*p++ = 62;
	*p++ = 1; /* client_hello */
	*p++ = 0; *p++ = 0; *p++ = 58; /* body 58 */
	*p++ = 0x03; *p++ = 0x03;
	for (i = 0; i < 32; i++) {
		*p++ = (u_char)(0x40 + i);
	}
	*p++ = 0; /* session_id */
	*p++ = 0; *p++ = 4;
	*p++ = 0x13; *p++ = 0x01; *p++ = 0x13; *p++ = 0x02;
	*p++ = 1; *p++ = 0; /* compression_methods */
	*p++ = 0; *p++ = 13; /* extensions total: 9 + 4 */
	*p++ = 0; *p++ = 16; /* ALPN, the first */
	*p++ = 0; *p++ = 5; /* extension data: 5 */
	*p++ = 0; *p++ = 3; /* list: 3 */
	*p++ = 2; /* protocol length */
	*p++ = 'h';
	*p++ = '3';
	*p++ = 0; *p++ = 16; /* ALPN, the duplicate */
	*p++ = 0; *p++ = 0; /* its data length: irrelevant */
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the duplicate-ALPN Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check_str (&ctx->alpn, "h3",
		"the first complete ALPN extension is published");
	check (ctx->hello_done == 1,
		"the duplicate ALPN rejects the hello deterministically");
}

void
test_buffer_limits (void) {
	static u_char buf[QP_HELLO_MAX];
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("hello: reassembly buffer limits\n");

	memset (buf, 0x55, sizeof (buf));
	ctx = fresh_ctx ();

	check (ngx_stream_quic_preread_add_chunk (ctx, 32, buf, 16) == NGX_OK
		&& ctx->hello != NULL && ctx->hello_len == 0,
		"a future chunk is placed without advancing the prefix");

	check (ngx_stream_quic_preread_add_chunk (ctx, 0, buf, 16) == NGX_OK
		&& ctx->hello_len == 16,
		"the first chunk starts the prefix");

	check (ngx_stream_quic_preread_add_chunk (ctx, 16, buf, 32) == NGX_OK
		&& ctx->hello_len == 48,
		"the chunk closing a gap advances the prefix");

	check (ngx_stream_quic_preread_add_chunk (ctx, 40, buf, 32) == NGX_OK
		&& ctx->hello_len == 72,
		"an overlapping chunk is idempotent");

	check (ngx_stream_quic_preread_add_chunk (ctx, QP_HELLO_MAX, buf, 1)
		== NGX_DECLINED,
		"a chunk at the limit boundary is declined");

	check (ngx_stream_quic_preread_add_chunk (ctx, QP_HELLO_MAX - 8, buf, 16)
		== NGX_DECLINED,
		"a chunk beyond the limit is declined");

	check (ngx_stream_quic_preread_add_chunk (ctx, QP_HELLO_MAX - 8, buf, 8)
		== NGX_OK,
		"a chunk filling the buffer is accepted");
}
