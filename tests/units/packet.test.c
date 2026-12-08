
/*
 * see packet.test.h
 */

#include "support.h"

void
test_rfc_packet (void) {
	u_char pkt[1200];
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: RFC 9001 A.2 example Initial\n");

	rfc9001_a2_packet (pkt, sizeof (pkt));

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + sizeof (pkt)) == NGX_OK,
		"walk returns NGX_OK");
	check_str (&ctx->host, "example.com", "SNI");
	check_str (&ctx->alpn, "alpn", "ALPN");
	check_str (&ctx->version_str, "v1", "version");
	check_str (&ctx->dcid, "8394c8f03e515708", "dcid");
	check_str (&ctx->scid, "", "scid (empty)");
	check (ctx->hello_done == 1, "hello_done is set");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done");
}

void
test_real_fixtures (void) {
	u_char *d1, *d2, *comb;
	size_t l1, l2;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: real client fixtures\n");

	/* one datagram with fragmented, out-of-order CRYPTO frames */
	d1 = load_fixture ("curl-initial-1.bin", &l1);
	if (d1 == NULL) {
		qp_fails++;
		printf ("  FAIL fixture curl-initial-1.bin is missing\n");
		return;
	}

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, d1, d1 + l1) == NGX_OK,
		"curl Initial walks");
	check_str (&ctx->host, "foo.test", "SNI");
	check_str (&ctx->alpn, "h3,h3-29", "ALPN");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done in one datagram");

	free (d1);

	/* a ClientHello split across two datagrams */
	d1 = load_fixture ("quic-initial-1.bin", &l1);
	d2 = load_fixture ("quic-initial-2.bin", &l2);
	if (d1 == NULL || d2 == NULL) {
		qp_fails++;
		printf ("  FAIL split fixtures are missing\n");
		return;
	}

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, d1, d1 + l1) == NGX_OK,
		"first datagram walks");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"result: more datagrams would complete the hello");

	/* peek style: the second datagram shown alone */
	check (ngx_stream_quic_preread_walk (ctx, d2, d2 + l2) == NGX_OK,
		"second datagram walks");
	check_str (&ctx->host, "foo.test", "SNI after the peek-style split");
	check_str (&ctx->dcid, "2c2932eecf25e878", "dcid");
	check_str (&ctx->scid, "b2fb76acd8a75cf4", "scid");

	/* append style: both datagrams in one buffer, one walk */
	comb = malloc (l1 + l2);
	memcpy (comb, d1, l1);
	memcpy (comb + l1, d2, l2);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, comb, comb + l1 + l2) == NGX_OK,
		"accumulated buffer walks");
	check_str (&ctx->host, "foo.test", "SNI in the append-style buffer");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done");

	/* a foreign datagram in the buffer is skipped, the session waits */
	comb[l1 + 6] ^= 0xff; /* the first byte of the second DCID */

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, comb, comb + l1 + l2) == NGX_OK,
		"foreign datagram walks without harm");
	check (ctx->host.len == 0, "the foreign datagram yields no SNI");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"result: the outcome is not final");

	comb[l1 + 6] ^= 0xff;

	free (comb);
	free (d1);
	free (d2);
}

void
test_coalesced (void) {
	u_char stream[512], pkt1[1200], pkt2[1200], dgram[2600];
	qp_chunk_t chunks1[1], chunks2[1];
	size_t hello_len, half, n1, n2, len;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: coalesced packets in one datagram\n");

	hello_len = build_sni_pair (stream, &half, "split.test");

	chunks1[0].off = 0;
	chunks1[0].len = half;
	chunks2[0].off = half;
	chunks2[0].len = hello_len - half;

	check (build_initial (pkt1, &n1, 8, 0, 1, 0, chunks1, 1, stream,
		hello_len) == 0,
		"first Initial builds");
	check (build_initial (pkt2, &n2, 8, 1, 1, 0, chunks2, 1, stream,
		hello_len) == 0,
		"second Initial builds");

	memcpy (dgram, pkt1, n1);
	memcpy (dgram + n1, pkt2, n2);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + n1 + n2) == NGX_OK,
		"coalesced datagram walks");
	check_str (&ctx->host, "split.test", "SNI across two coalesced packets");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK, "result: done");

	/* the same with a Handshake packet in between: it is skipped by
	 * its length field, without any attempt to decrypt it */
	len = build_handshake_packet (dgram + n1);

	memcpy (dgram + n1 + len, pkt2, n2);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + n1 + len + n2)
		== NGX_OK,
		"datagram with a Handshake packet walks");
	check_str (&ctx->host, "split.test",
		"SNI across packets with a Handshake between");
}

void
test_ack_first (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, n;
	int ack;

	printf ("packet: ACK frames before CRYPTO\n");

	build_clienthello (stream, &hello_len, "ack.test", "h3");

	chunks[0].off = 0;
	chunks[0].len = hello_len;

	for (ack = 1; ack <= 2; ack++) {
		ngx_stream_quic_preread_ctx_t *ctx = fresh_ctx ();

		check (build_initial (pkt, &n, 8, 0, 1, ack, chunks, 1, stream,
			hello_len) == 0,
			ack == 1 ? "Initial with an ACK frame builds"
				: "Initial with an ACK_ECN frame builds");

		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			ack == 1 ? "the ACK-initial packet walks"
				: "the ACK_ECN-initial packet walks");

		check_str (&ctx->host, "ack.test",
			ack == 1 ? "SNI behind the ACK frame"
				: "SNI behind the ACK_ECN frame");
	}

	/* malformed ACK frames live in test_malformed_frames, which also
	 * pins the reconstruction anchor around them */
}

void
test_short_dcid (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, n;
	size_t dcid_len;

	printf ("packet: Initial DCID length rules\n");

	build_clienthello (stream, &hello_len, "short.test", NULL);
	chunks[0].off = 0;
	chunks[0].len = hello_len;

	/* a client Initial carries a DCID of 8..20 bytes, RFC 9000,
	 * section 7.2; shorter ones establish nothing and are declined */
	for (dcid_len = 0; dcid_len <= 4; dcid_len += 4) {
		ngx_stream_quic_preread_ctx_t *ctx = fresh_ctx ();

		check (build_initial (pkt, &n, dcid_len, 0, 1, 0, chunks, 1,
			stream, hello_len) == 0,
			dcid_len == 0 ? "Initial with an empty DCID builds"
				: "Initial with a 4-byte DCID builds");

		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the short-DCID Initial walks without harm");

		check (ctx->dcid_len == 0,
			dcid_len == 0 ? "an empty DCID establishes no identity"
				: "a 4-byte DCID establishes no identity");
		check (ctx->keys_ready == 0, "no keys are derived");
		check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
			"result: done, no identity");
	}

	/* 8 bytes, the client minimum, and 20, the protocol maximum */
	for (dcid_len = 8; dcid_len <= 20; dcid_len += 12) {
		ngx_stream_quic_preread_ctx_t *ctx = fresh_ctx ();

		check (build_initial (pkt, &n, dcid_len, 0, 1, 0, chunks, 1,
			stream, hello_len) == 0,
			dcid_len == 8 ? "Initial with an 8-byte DCID builds"
				: "Initial with a 20-byte DCID builds");

		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the Initial walks");

		check_str (&ctx->host, "short.test",
			dcid_len == 8 ? "SNI with an 8-byte DCID" : "SNI with a 20-byte DCID");
	}
}

void
test_malformed (void) {
	u_char stream[512], pkt[1200], *p;
	qp_chunk_t chunks[1];
	size_t hello_len, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: malformed input\n");

	/* a truncated long header: no identity, nothing parsed */
	p = (u_char *) "\xc0\x00\x00\x00\x01";
	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, p, p + 5) == NGX_OK,
		"a 5-byte datagram walks");
	check (ctx->dcid_len == 0, "no identity from a truncated header");

	/* an impossible DCID length */
	p = (u_char *) "\xc0\x00\x00\x00\x01\xff";
	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, p, p + 6) == NGX_OK,
		"a 255-byte DCID claim walks");
	check (ctx->dcid_len == 0, "no identity from a bad DCID length");

	/* a valid Initial truncated after its header: the length field
	 * claims more than the datagram holds */
	build_clienthello (stream, &hello_len, "gone.test", NULL);
	chunks[0].off = 0;
	chunks[0].len = hello_len;
	check (build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"Initial builds");

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + 100) == NGX_OK,
		"a truncated Initial walks without harm");
	check (ctx->dcid_len == 0,
		"a truncated Initial establishes no identity");
	check (ctx->keys_ready == 0, "no crypto is attempted on it");
	check (ctx->hello_len == 0, "nothing is collected from the truncation");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done, not a hang");

	/* a CRYPTO frame whose length exceeds the payload */
	{
		u_char payload[] = { 0x06, 0x00, 0x00, 0x7f, 0x01, 0x02 };
		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 1, payload,
			sizeof (payload), 1200) == 0,
			"over-long CRYPTO Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the over-long CRYPTO walks without harm");
		check (ctx->hello_len == 0, "nothing collected");
		check (ctx->largest_pn == 0,
			"the authenticated packet is still anchored");
	}

	/* an unknown frame type before CRYPTO stops the walk safely */
	{
		u_char payload[] = { 0x55, 0x01, 0x02, 0x03, 0x06, 0x00, 0x00,
			0x01, 0x01 };
		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 1, payload,
			sizeof (payload), 1200) == 0,
			"unknown-frame Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the unknown frame type stops the walk without harm");
		check (ctx->hello_len == 0, "nothing collected past the unknown frame");
	}

	/* a length field claiming far more than the datagram */
	p = (u_char *) "\xc0\x00\x00\x00\x01\x08" "\x01\x02\x03\x04\x05\x06\x07\x08"
		"\x00" /* scid_len */
		"\x00" /* token len */
		"\xc0\xff\xff\xff"; /* 4-byte varint, ~2^30 */
	n = 20;
	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, p, p + n) == NGX_OK,
		"a huge length claim walks without harm");
	check (ctx->dcid_len == 0,
		"a huge length claim establishes no identity");
	check (ctx->keys_ready == 0, "no crypto is attempted");

	/* a token length claiming far more than the datagram: the
	 * structural layout is invalid, so no identity is committed */
	p = (u_char *) "\xc0\x00\x00\x00\x01\x08" "\x01\x02\x03\x04\x05\x06\x07\x08"
		"\x08" "\x11\x12\x13\x14\x15\x16\x17\x18"
		"\x7f\xff" /* token length 16383 */
		"\x00\x00\x00\x00";
	n = 30;
	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, p, p + n) == NGX_OK,
		"a huge token length claim walks without harm");
	check (ctx->dcid_len == 0,
		"a huge token length claim establishes no identity");
	check (ctx->keys_ready == 0, "no crypto is attempted");

	/* the same malformed Initial coalesced in front of a valid one:
	 * the walk stops at the malformed packet, whose boundary cannot
	 * be determined, and the datagram says nothing about any
	 * connection */
	{
		u_char stream2[512], valid[1200], dgram[2600];
		qp_chunk_t chunks2[1];
		size_t hello_len2, n_valid;

		build_clienthello (stream2, &hello_len2, "behind.test", NULL);
		chunks2[0].off = 0;
		chunks2[0].len = hello_len2;
		check (build_initial (valid, &n_valid, 8, 0, 1, 0, chunks2, 1,
			stream2, hello_len2) == 0,
			"the valid Initial behind builds");

		memcpy (dgram, p, n); /* the malformed-token Initial */
		memcpy (dgram + n, valid, n_valid);

		ctx = fresh_ctx ();
		check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + n + n_valid)
			== NGX_OK,
			"the malformed-then-valid datagram walks without harm");
		check (ctx->dcid_len == 0,
			"no identity is taken from the malformed leading packet");
		check (ctx->host.len == 0, "no SNI is taken");
	}
}

static void
put_varint8 (u_char *p, uint64_t v) {
	/* the 8-byte QUIC varint encoding, RFC 9000, section 16 */
	p[0] = (u_char)(0xc0 | (v >> 56));
	p[1] = (u_char)(v >> 48);
	p[2] = (u_char)(v >> 40);
	p[3] = (u_char)(v >> 32);
	p[4] = (u_char)(v >> 24);
	p[5] = (u_char)(v >> 16);
	p[6] = (u_char)(v >> 8);
	p[7] = (u_char)v;
}

void
test_out_of_window (void) {
	u_char stream[512], pkt[1200], pkt2[1200], dgram[2600], payload[800];
	u_char *p;
	size_t hello_len, half, n, n2, plen;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: CRYPTO outside the reassembly window\n");

	/*
	 * A CRYPTO chunk outside the reassembly window is ignored, not
	 * treated as a malformation: the walk continues, the packet
	 * keeps its atomicity, and whether the ClientHello is really
	 * too large is decided by the TLS handshake header.
	 */

	hello_len = build_sni_pair (stream, &half, "window.test");

	/* a valid ClientHello chunk, then a wholly out-of-window chunk */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, hello_len);
	memcpy (p, stream, hello_len);
	p += hello_len;
	*p++ = QP_FT_CRYPTO;
	put_varint8 (p, QP_HELLO_MAX + 100); /* offset, 8-byte varint */
	p += 8;
	*p++ = 16; /* length */
	memset (p, 0x5a, 16);
	p += 16;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the Initial with an out-of-window chunk builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "window.test",
		"SNI extracted with an out-of-window chunk after it");
	check (ctx->hello_len == hello_len, "only the in-window chunk is kept");
	check (ctx->hello_done == 1, "the complete hello finishes the parse");

	/* the out-of-window chunk first, the ClientHello after it */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	put_varint8 (p, QP_HELLO_MAX + 100);
	p += 8;
	*p++ = 16;
	memset (p, 0x5a, 16);
	p += 16;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, hello_len);
	memcpy (p, stream, hello_len);
	p += hello_len;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the Initial with the out-of-window chunk first builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "window.test",
		"SNI extracted with an out-of-window chunk before it");

	/* out-of-window followed by a malformed ACK: the packet is
	 * rejected as a whole, nothing commits */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	put_varint8 (p, QP_HELLO_MAX + 100);
	p += 8;
	*p++ = 16;
	memset (p, 0x5a, 16);
	p += 16;
	*p++ = QP_FT_ACK;
	*p++ = 5; *p++ = 2; *p++ = 1; *p++ = 3; /* the gap is missing */
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_exact_initial (pkt, &n, 8, 0, 1, payload, plen) == 0,
		"the out-of-window-then-malformed Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
		"the malformed packet commits nothing, out-of-window or not");

	/* an out-of-window packet coalesced before a valid one */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	put_varint8 (p, QP_HELLO_MAX + 100);
	p += 8;
	*p++ = 16;
	memset (p, 0x5a, 16);
	p += 16;
	plen = p - payload;

	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the out-of-window packet builds");

	{
		qp_chunk_t chunks[1];

		chunks[0].off = 0;
		chunks[0].len = hello_len;
		check (build_initial (pkt2, &n2, 8, 1, 1, 0, chunks, 1, stream,
			hello_len) == 0,
			"the valid coalesced packet builds");
	}

	memcpy (dgram, pkt, n);
	memcpy (dgram + n, pkt2, n2);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + n + n2) == NGX_OK,
		"the coalesced out-of-window-then-valid datagram walks");
	check_str (&ctx->host, "window.test",
		"SNI from the valid packet after an out-of-window one");

	/* a chunk crossing the window boundary: only the in-window
	 * portion is staged, and a later valid packet still completes
	 * the ClientHello */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	p += put_varint (p, QP_HELLO_MAX - 4);
	*p++ = 20; /* 20 bytes, only 4 fit the window */
	memset (p, 0xa5, 20);
	p += 20;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the boundary-crossing Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->hello != NULL && ctx->hello_len == 0,
		"the crossing portion is clipped, the prefix stays empty");
	check ((ctx->map[(QP_HELLO_MAX - 1) >> 3]
			& (u_char)(1 << ((QP_HELLO_MAX - 1) & 7))) != 0,
		"the in-window tail of the crossing chunk is stored");
	check (ctx->hello_done == 0,
		"a crossing chunk alone does not finish the parse");

	{
		qp_chunk_t chunks[1];

		chunks[0].off = 0;
		chunks[0].len = hello_len;
		check (build_initial (pkt2, &n2, 8, 1, 1, 0, chunks, 1, stream,
			hello_len) == 0,
			"the completing packet builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt2, pkt2 + n2) == NGX_OK,
			"it walks");
		check_str (&ctx->host, "window.test",
			"SNI completes after a boundary-crossing chunk");
	}

	/* the maximum varint offset and length: ignored safely, and the
	 * sum cannot overflow (both are below 2^62) */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	put_varint8 (p, 0x3fffffffffffffffULL); /* the maximum varint */
	p += 8;
	put_varint8 (p, 0x3fffffffffffffffULL);
	p += 8;
	*p++ = 0x5a;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_exact_initial (pkt, &n, 8, 0, 1, payload, plen) == 0,
		"the maximum-varint Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm, no overflow");
	check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
		"the maximum-varint chunk is ignored");

	/* an out-of-window chunk does not finish the parse: with an
	 * incomplete ClientHello chunk beside it the outcome stays
	 * open, not done */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	put_varint8 (p, QP_HELLO_MAX + 100);
	p += 8;
	*p++ = 16;
	memset (p, 0x5a, 16);
	p += 16;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	*p++ = 3; /* three bytes of a handshake header */
	*p++ = 1;
	*p++ = 0;
	*p++ = 0;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the out-of-window-plus-incomplete Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"the outcome stays open: an out-of-window chunk alone "
		"does not finish the preread");
}

void
test_ack_variants (void) {
	u_char stream[512], pkt[1200], payload[600];
	u_char *p;
	size_t hello_len, n, plen;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: ACK frame field parsing\n");

	/*
	 * The ACK format is Largest Acknowledged, ACK Delay, Range
	 * Count, First ACK Range, then per additional range a Gap and a
	 * Range, RFC 9000, section 19.3.  The key property: a valid ACK
	 * followed by CRYPTO must not desynchronize the frame parser.
	 * All the values below are single-byte varints (under 0x40).
	 */

	build_clienthello (stream, &hello_len, "ackfields.test", NULL);

	/* zero additional ranges, a nonzero First ACK Range */
	p = payload;
	*p++ = QP_FT_ACK;
	*p++ = 5; /* largest acknowledged */
	*p++ = 2; /* ack delay */
	*p++ = 0; /* 0 additional ranges */
	*p++ = 3; /* first ack range */
	*p++ = QP_FT_CRYPTO;
	*p++ = 0; /* offset 0 */
	p += put_varint (p, hello_len);
	memcpy (p, stream, hello_len);
	p += hello_len;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the nonzero-First-Range ACK Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "ackfields.test",
		"SNI behind an ACK with a nonzero First ACK Range");
	check (ctx->hello_len == hello_len, "the hello is complete");

	/* one additional range with nonzero fields */
	p = payload;
	*p++ = QP_FT_ACK;
	*p++ = 9; /* largest acknowledged */
	*p++ = 1; /* ack delay */
	*p++ = 1; /* 1 additional range */
	*p++ = 2; /* first ack range */
	*p++ = 4; /* gap */
	*p++ = 3; /* additional ack range */
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, hello_len);
	memcpy (p, stream, hello_len);
	p += hello_len;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the one-range ACK Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "ackfields.test", "SNI behind a one-range ACK");

	/* several additional ranges */
	p = payload;
	*p++ = QP_FT_ACK;
	*p++ = 30;
	*p++ = 0;
	*p++ = 3; /* 3 additional ranges */
	*p++ = 1;
	*p++ = 2; *p++ = 1; /* gap, range */
	*p++ = 2; *p++ = 2; /* gap, range */
	*p++ = 3; *p++ = 3; /* gap, range */
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, hello_len);
	memcpy (p, stream, hello_len);
	p += hello_len;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the three-range ACK Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "ackfields.test", "SNI behind a three-range ACK");

	/* ACK_ECN with all three counters */
	p = payload;
	*p++ = QP_FT_ACK_ECN;
	*p++ = 5; /* largest acknowledged */
	*p++ = 2; /* ack delay */
	*p++ = 0; /* 0 additional ranges */
	*p++ = 3; /* first ack range */
	*p++ = 7; /* ECT(0) count */
	*p++ = 11; /* ECT(1) count */
	*p++ = 13; /* CE count */
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, hello_len);
	memcpy (p, stream, hello_len);
	p += hello_len;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the ACK_ECN Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "ackfields.test", "SNI behind an ACK_ECN");

	/* non-minimal varint encodings in the ACK fields */
	p = payload;
	*p++ = QP_FT_ACK;
	*p++ = 0x40; *p++ = 5; /* largest acknowledged, two bytes */
	*p++ = 0x40; *p++ = 2; /* ack delay */
	*p++ = 0x40; *p++ = 0; /* 0 additional ranges */
	*p++ = 0x40; *p++ = 3; /* first ack range */
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, hello_len);
	memcpy (p, stream, hello_len);
	p += hello_len;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the non-minimal-ACK Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "ackfields.test",
		"SNI behind ACK fields in non-minimal encodings");

	/* truncated fields: the frame is malformed, the packet
	 * contributes nothing and its number still anchors */
	{
		static const struct {
			const char *desc;
			u_char fields[8];
			size_t nfields;
		} trunc[] = {
			{ "truncated First ACK Range",
				{ 5, 2, 1 }, 3 },
			{ "truncated Gap",
				{ 5, 2, 1, 3, 4 }, 5 },
			{ "truncated ACK Range",
				{ 5, 2, 1, 3, 4, 1 }, 6 },
		};
		size_t t;

		for (t = 0; t < sizeof (trunc) / sizeof (trunc[0]); t++) {
			u_char bad[32];
			size_t nbad = 0;

			bad[nbad++] = QP_FT_ACK;

			for (size_t k = 0; k < trunc[t].nfields; k++) {
				bad[nbad++] = trunc[t].fields[k];
			}

			ctx = fresh_ctx ();
			check (build_exact_initial (pkt, &n, 8, 0, 1, bad, nbad) == 0,
				"the truncated-ACK Initial builds");
			check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
				"it walks without harm");
			check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
				"nothing is collected from the truncated ACK");
			check (ctx->largest_pn == 0,
				"the AEAD-verified packet number is still anchored");
		}
	}

	/* truncated ACK_ECN counters */
	{
		u_char bad[] = { QP_FT_ACK_ECN, 5, 2, 0, 3, 7 };

		ctx = fresh_ctx ();
		check (build_exact_initial (pkt, &n, 8, 0, 1, bad, sizeof (bad)) == 0,
			"the truncated-ACK_ECN Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks without harm");
		check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
			"nothing is collected from the truncated ACK_ECN");
		check (ctx->largest_pn == 0,
			"the AEAD-verified packet number is still anchored");
	}
}

void
test_frame_atomicity (void) {
	u_char stream[512], pkt[1200], payload[600];
	u_char *p;
	size_t hello_len, half, n, plen;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: frame-walk atomicity\n");

	hello_len = build_sni_pair (stream, &half, "atomic.test");

	/*
	 * A packet rejected because of a malformed supported frame or a
	 * conflicting overlap commits nothing: the CRYPTO chunks of the
	 * same packet are staged and only committed when the whole walk
	 * is clean.
	 */

	/* valid CRYPTO followed by a malformed ACK: nothing commits */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, half);
	memcpy (p, stream, half);
	p += half;
	*p++ = QP_FT_ACK;
	*p++ = 5; /* largest */
	*p++ = 2; /* delay */
	*p++ = 1; /* 1 additional range */
	*p++ = 3; /* first ack range */
	/* the gap is missing: truncated */
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_exact_initial (pkt, &n, 8, 0, 1, payload, plen) == 0,
		"the CRYPTO-then-malformed-ACK Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
		"the valid CRYPTO chunk before the malformed ACK commits nothing");

	/* valid CRYPTO followed by a truncated CRYPTO: nothing commits */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, half);
	memcpy (p, stream, half);
	p += half;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	*p++ = 0x7f; /* a length varint that continues past the end */
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_exact_initial (pkt, &n, 8, 0, 1, payload, plen) == 0,
		"the CRYPTO-then-truncated-CRYPTO Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
		"the valid CRYPTO chunk before the truncated CRYPTO commits nothing");

	/* two conflicting chunks in one packet: the packet rejects as a
	 * whole, nothing commits, and the correct retransmission after
	 * it still works */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, half);
	memcpy (p, stream, half);
	p += half;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	*p++ = 8; /* 8 bytes of conflicting data at offset 0 */
	memcpy (p, "ZZZZZZZZ", 8);
	p += 8;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the self-conflicting Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks without harm");
	check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
		"the self-conflicting packet commits nothing");

	/* the same data, split into two valid chunks of one packet:
	 * both commit, and the SNI completes */
	p = payload;
	*p++ = QP_FT_CRYPTO;
	*p++ = 0;
	p += put_varint (p, half);
	memcpy (p, stream, half);
	p += half;
	*p++ = QP_FT_CRYPTO;
	p += put_varint (p, half);
	p += put_varint (p, hello_len - half);
	memcpy (p, stream + half, hello_len - half);
	p += hello_len - half;
	plen = p - payload;

	ctx = fresh_ctx ();
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"the two-chunk Initial builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "atomic.test",
		"multiple valid CRYPTO frames in one packet all commit");

	/* the rejected packet, then a valid packet with the same data:
	 * the retransmission is accepted, byte-identical overlap and all */
	{
		qp_chunk_t chunks[1];

		ctx = fresh_ctx ();

		/* the packet with the malformed trailing frame, again */
		p = payload;
		*p++ = QP_FT_CRYPTO;
		*p++ = 0;
		p += put_varint (p, half);
		memcpy (p, stream, half);
		p += half;
		*p++ = QP_FT_ACK;
		*p++ = 5; *p++ = 2; *p++ = 1; *p++ = 3; /* gap missing */
		plen = p - payload;

		check (build_exact_initial (pkt, &n, 8, 0, 1, payload, plen) == 0,
			"the rejected Initial rebuilds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks without harm");
		check (ctx->hello_len == 0,
			"the rejected packet contributed nothing");

		/* the corrected retransmission of the same CRYPTO data */
		chunks[0].off = 0;
		chunks[0].len = half;
		check (build_initial (pkt, &n, 8, 1, 1, 0, chunks, 1, stream,
			hello_len) == 0,
			"the retransmission builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the retransmission walks");
		check (ctx->hello_len == half,
			"the retransmitted data is accepted after the rejection");
	}
}

void
test_short_protected (void) {
	u_char stream[512], pkt[1200], valid[1200], dgram[2600];
	qp_chunk_t chunks[1];
	size_t hello_len, n, n_valid;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: structurally short protected regions\n");

	build_clienthello (stream, &hello_len, "short.test", NULL);
	chunks[0].off = 0;
	chunks[0].len = hello_len;

	/*
	 * A structurally short Initial — the protected region cannot
	 * hold the header-protection sample — establishes no identity,
	 * but its boundary is known, so a coalesced valid Initial after
	 * it still works.  The protected region is built via a total
	 * length that leaves exactly the wanted bytes after the
	 * header.
	 */

	/* a length varint of zero: pkt_end == pn start */
	{
		u_char *d = pkt;
		size_t k;

		*d++ = 0xc3; /* Initial, pn_len 4 */
		*d++ = 0; *d++ = 0; *d++ = 0; *d++ = 1;
		*d++ = 8;
		for (k = 0; k < 8; k++) { *d++ = (u_char)(0xd0 + k); }
		*d++ = 0; /* scid_len */
		*d++ = 0; /* token len */
		*d++ = 0; /* length: zero protected bytes */
		n = d - pkt;

		ctx = fresh_ctx ();
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"a zero-length Initial walks without harm");
		check (ctx->dcid_len == 0,
			"a zero-length protected region establishes no identity");
		check (ctx->keys_ready == 0, "no keys are derived");
	}

	/* protected region shorter than the sample: skip, and a valid
	 * coalesced Initial after it still yields its SNI */
	check (build_initial (valid, &n_valid, 8, 0, 1, 0, chunks, 1, stream,
		hello_len) == 0,
		"the valid Initial builds");

	{
		u_char *d = pkt;
		size_t k;

		*d++ = 0xc3; /* Initial, pn_len 4 */
		*d++ = 0; *d++ = 0; *d++ = 0; *d++ = 1;
		*d++ = 8;
		for (k = 0; k < 8; k++) { *d++ = (u_char)(0xd0 + k); }
		*d++ = 0; /* scid_len */
		*d++ = 0; /* token len */
		*d++ = 10; /* protected region: 10 bytes, less than 20 */
		for (k = 0; k < 10; k++) { *d++ = (u_char)k; } /* filler */
		n = d - pkt;

		memcpy (dgram, pkt, n);
		memcpy (dgram + n, valid, n_valid);

		ctx = fresh_ctx ();
		check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + n + n_valid)
			== NGX_OK,
			"the short-then-valid coalesced datagram walks");
		check_str (&ctx->host, "short.test",
			"the valid Initial after a short one still yields its SNI");
	}

	/* the sample exactly, with a 4-byte packet number: the packet
	 * number and tag fit, but no payload byte does; the packet is
	 * structurally valid, so the identity is exposed, and there is
	 * nothing to collect from it */
	{
		ctx = fresh_ctx ();
		check (build_initial_payload (pkt, &n, 8, 0, 4, (const u_char *)"",
			0, 46) == 0,
			"the exactly-fitting empty Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"it walks");
		check (ctx->dcid_len == 8,
			"a structurally valid Initial exposes its connection IDs");
		check (ctx->crypto_seen == 0, "there is no CRYPTO data in it");
		check (ctx->host.len == 0, "no SNI");
		check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
			"result: done, no CRYPTO can come of it");
	}
}

void
test_nonminimal_frames (void) {
	u_char stream[512], pkt[1200], payload[600];
	u_char *p;
	size_t hello_len, n, plen;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: non-minimal frame type encodings\n");

	/* frame types are variable-length integers: PADDING, PING, ACK
	 * and CRYPTO in their non-minimal two-byte encodings must be
	 * recognized by value, RFC 9000, sections 12.4, 16 */
	build_clienthello (stream, &hello_len, "nm.test", NULL);

	p = payload;
	*p++ = 0x40; *p++ = 0x00; /* PADDING */
	*p++ = 0x40; *p++ = 0x01; /* PING */
	*p++ = 0x40; *p++ = 0x02; /* ACK type */
	*p++ = 0x00; *p++ = 0x00; /* largest acknowledged, delay */
	*p++ = 0x00; /* 0 additional ranges */
	*p++ = 0x00; /* first ack range */
	*p++ = 0x40; *p++ = 0x06; /* CRYPTO type */
	*p++ = 0x40; *p++ = 0x00; /* offset 0, non-minimal */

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
	check (build_initial_payload (pkt, &n, 8, 0, 1, payload, plen, 1200) == 0,
		"an Initial with non-minimal frame types builds");
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"it walks");
	check_str (&ctx->host, "nm.test", "SNI behind non-minimal frame types");
	check (ctx->hello_len == hello_len, "the hello is fully reassembled");
	check (ctx->hello_done == 1, "hello_done is set");
}

void
test_anchor_poisoning (void) {
	u_char stream[512], pkt1[1200], pkt2[1200], pkt3[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, half, n1, n2, n3;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: an unauthenticated packet never becomes the anchor\n");

	/*
	 * A forged datagram whose authentication fails must not move
	 * the packet-number anchor: with a poisoned anchor, the
	 * truncated packet numbers of the legitimate packets that
	 * follow decode to wrong values, their nonces do not match and
	 * the connection's ClientHello can never be collected.  Here a
	 * corrupt-tag packet claiming number 200 is followed by the
	 * legitimate continuation, packet number 5, which must still
	 * decrypt.
	 */

	hello_len = build_sni_pair (stream, &half, "poison.test");

	/* packet 0: the first half of the ClientHello */
	chunks[0].off = 0;
	chunks[0].len = half;
	check (build_initial (pkt1, &n1, 8, 0, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"packet 0 builds");

	/* packet 200: a valid packet whose tag is then corrupted */
	{
		u_char ping[] = { 0x01 };

		check (build_initial_payload (pkt2, &n2, 8, 200, 4, ping,
			sizeof (ping), 1200) == 0,
			"packet 200 builds");
	}

	pkt2[700] ^= 0xff; /* corrupt the ciphertext, not the header */

	/* packet 5: the second half of the ClientHello */
	chunks[0].off = half;
	chunks[0].len = hello_len - half;
	check (build_initial (pkt3, &n3, 8, 5, 1, 0, chunks, 1, stream, hello_len)
		== 0,
		"packet 5 builds");

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, pkt1, pkt1 + n1) == NGX_OK,
		"packet 0 walks");

	check (ngx_stream_quic_preread_walk (ctx, pkt2, pkt2 + n2) == NGX_OK,
		"the corrupt packet walks without harm");
	check (ctx->largest_pn == 0,
		"the corrupt packet does not move the anchor");

	check (ngx_stream_quic_preread_walk (ctx, pkt3, pkt3 + n3) == NGX_OK,
		"packet 5 still walks");
	check_str (&ctx->host, "poison.test",
		"SNI completes after a forged packet was rejected");
	check (ctx->hello_len == hello_len, "the hello is fully reassembled");
	check (ctx->largest_pn == 5, "the anchor follows the real packets");
}

void
test_malformed_frames (void) {
	u_char pkt[1200];
	size_t n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: malformed supported frames\n");

	/* a truncated ACK: one range is declared, but no range fields
	 * follow; the packet is authenticated, so its number anchors
	 * the reconstruction, but it is not cleanly processed */
	{
		u_char payload[] = { 0x02, 0x00, 0x00, 0x01 };

		ctx = fresh_ctx ();
		check (build_exact_initial (pkt, &n, 8, 0, 1, payload,
			sizeof (payload)) == 0,
			"the truncated-ACK Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the truncated ACK walks without harm");
		check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
			"no CRYPTO data is taken from it");
		check (ctx->largest_pn == 0,
			"the authenticated packet number is still anchored");
	}

	/* a CRYPTO frame whose length varint continues into the padding
	 * and declares far more than the packet holds */
	{
		u_char payload[] = { 0x06, 0x00, 0x7f };

		ctx = fresh_ctx ();
		check (build_exact_initial (pkt, &n, 8, 0, 1, payload,
			sizeof (payload)) == 0,
			"the truncated-CRYPTO Initial builds");
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the truncated CRYPTO walks without harm");
		check (ctx->hello_len == 0 && ctx->crypto_seen == 0,
			"nothing is taken from the truncated frame");
		check (ctx->largest_pn == 0,
			"the authenticated packet number is still anchored");
	}
}

void
test_versions (void) {
	u_char *p;
	size_t n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: version handling\n");

	/* QUIC v2: never interpreted with v1 salts, types or labels;
	 * it establishes no identity, so the caller declines it */
	p = (u_char *) "\xc0\x70\x9a\x9c\x34\x08" "\x01\x02\x03\x04\x05\x06\x07\x08"
		"\x00" "\x00" "\x00\x10";
	n = 18;
	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, p, p + n) == NGX_OK,
		"a QUIC v2 datagram walks");
	check (ctx->dcid_len == 0, "a v2 datagram establishes no identity");
	check (ctx->keys_ready == 0, "no v1 keys are derived for v2");
	check (ctx->hello_len == 0, "no ClientHello data for v2");
	check (ctx->version_str.len == 0, "the version variable is not set");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done, no identity");

	/* a version negotiation packet: nothing to extract */
	p = (u_char *) "\xc0\x00\x00\x00\x00\x08" "\x01\x02\x03\x04\x05\x06\x07\x08"
		"\x00";
	n = 15;
	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, p, p + n) == NGX_OK,
		"a version negotiation datagram walks");
	check (ctx->dcid_len == 0,
		"a version negotiation datagram establishes no identity");
	check (ctx->keys_ready == 0, "no keys for a version negotiation packet");
}

void
test_decode_pn (void) {
	printf ("packet: packet number reconstruction, RFC 9000 A.2\n");

	check (ngx_stream_quic_preread_decode_pn ((uint64_t) -1, 0, 1) == 0,
		"the first packet decodes to 0");
	check (ngx_stream_quic_preread_decode_pn (0, 1, 1) == 1,
		"the next packet decodes to 1");
	check (ngx_stream_quic_preread_decode_pn (0, 2, 4) == 2,
		"a 4-byte pn passes through");
	check (ngx_stream_quic_preread_decode_pn (255, 0, 1) == 256,
		"a wrap to 256 decodes up");
	check (ngx_stream_quic_preread_decode_pn (255, 255, 1) == 255,
		"a retransmission decodes back down");
	check (ngx_stream_quic_preread_decode_pn (128, 0, 1) == 256,
		"the tie at the window edge decodes up");
	check (ngx_stream_quic_preread_decode_pn (1, 255, 1) == 255,
		"an implausible value never wraps under");

	/* the QUIC packet number limit, RFC 9000, section 12.3 */
	check (ngx_stream_quic_preread_decode_pn (QP_PN_MAX, 0, 4)
		== (uint64_t) -1,
		"a candidate at 2^62 is rejected");
	check (ngx_stream_quic_preread_decode_pn (QP_PN_MAX - 11, 0xfffffff7, 4)
		== QP_PN_MAX - 8,
		"a packet number just below the maximum decodes");

	/* a candidate whose window bump would cross the limit is kept
	 * as the older candidate instead of being bumped and rejected */
	{
		uint64_t expected = QP_PN_MAX - 11 + 1;
		uint64_t retained = (expected & ~(uint64_t) 0xffffffff) | 0x10;

		check (ngx_stream_quic_preread_decode_pn (QP_PN_MAX - 11, 0x10, 4)
			== retained,
			"a window bump past the maximum is suppressed, "
			"the older candidate kept");
	}
}

void
test_pn_reference (void) {
	/*
	 * Differential test against a straightforward reference
	 * implementation of the RFC 9000, sections 17.2, A.2
	 * reconstruction, including the packet-number limit: values
	 * that would land above 2^62 - 1 are reported as invalid, and
	 * a window bump that would cross the limit is suppressed, so
	 * the older valid candidate is kept.
	 */

	static const uint64_t anchors[] = {
		(uint64_t) -1, 0, 1, 2, 62, 63, 64, 126, 127, 128, 254, 255, 256,
		4095, 4096, 65534, 65535, 65536, 1 << 20,
		QP_PN_MAX - 2, QP_PN_MAX - 1, QP_PN_MAX,
		0x3fffffffff000000ULL, 0x3fffffffff800000ULL,
		0x3fffffffffffffffULL - 0x1234,
	};
	uint64_t truncated;
	size_t len, a, mismatches = 0;
	uint64_t mod, ref;

	printf ("packet: reconstruction differential sweep\n");

	for (len = 1; len <= 4; len++) {
		uint64_t win = (uint64_t) 1 << (8 * len);
		uint64_t hwin = win >> 1;
		uint64_t mask = win - 1;

		for (a = 0; a < sizeof (anchors) / sizeof (anchors[0]); a++) {
			for (truncated = 0; truncated < 256; truncated++) {
				uint64_t expected, cand;

				if (anchors[a] == (uint64_t) -1) {
					expected = 0;

				} else {
					expected = anchors[a] + 1;
				}

				cand = (expected & ~mask) | truncated;

				if (cand < expected) {
					if (cand + win - expected <= expected - cand
						&& cand + win <= QP_PN_MAX)
					{
						cand += win;
					}

				} else if (cand - expected > hwin && cand >= win) {
					cand -= win;
				}

				ref = cand > QP_PN_MAX ? (uint64_t) -1 : cand;

				mod = ngx_stream_quic_preread_decode_pn (anchors[a],
					truncated, len);

				if (mod != ref) {
					mismatches++;
				}
			}

			/* window-edge and tie values, per length */
			{
				static const uint64_t edges[] = { 0, 1, 0x3e, 0x3f, 0x40,
					0x7e, 0x7f, 0x80, 0x81, 0xfe, 0xff };
				size_t e;

				for (e = 0; e < sizeof (edges) / sizeof (edges[0]); e++) {
					uint64_t t = (mask & ~0xff) | edges[e];
					uint64_t expected, cand;

					if (anchors[a] == (uint64_t) -1) {
						expected = 0;

					} else {
						expected = anchors[a] + 1;
					}

					cand = (expected & ~mask) | (t & mask);

					if (cand < expected) {
						if (cand + win - expected <= expected - cand
							&& cand + win <= QP_PN_MAX)
						{
							cand += win;
						}

					} else if (cand - expected > hwin && cand >= win) {
						cand -= win;
					}

					ref = cand > QP_PN_MAX ? (uint64_t) -1 : cand;

					mod = ngx_stream_quic_preread_decode_pn (anchors[a],
						t & mask, len);

					if (mod != ref) {
						mismatches++;
					}
				}
			}
		}
	}

	check (mismatches == 0,
		"the reconstruction matches the reference implementation");
}

void
test_repeated_walk (void) {
	u_char stream[512], pkt1[1200], pkt2[1200];
	qp_chunk_t chunks1[1], chunks2[1];
	size_t hello_len, half, n1, n2;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: repeated and accumulated invocations\n");

	hello_len = build_sni_pair (stream, &half, "again.test");

	chunks1[0].off = 0;
	chunks1[0].len = half;
	chunks2[0].off = half;
	chunks2[0].len = hello_len - half;

	build_initial (pkt1, &n1, 8, 0, 1, 0, chunks1, 1, stream, hello_len);
	build_initial (pkt2, &n2, 8, 1, 1, 0, chunks2, 1, stream, hello_len);

	/*
	 * Duplicate packets are covered by test_duplicate_packets; this
	 * suite pins the buffer-layout idempotence: the same packets,
	 * coalesced into one accumulated view, walked twice.
	 */
	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, pkt1, pkt1 + n1) == NGX_OK
		&& ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"the first datagram leaves the hello incomplete");

	check (ngx_stream_quic_preread_walk (ctx, pkt2, pkt2 + n2) == NGX_OK,
		"the continuation walks");
	check_str (&ctx->host, "again.test", "SNI after the peek-style split");
	check (ctx->largest_pn == 1, "the largest packet number is anchored");

	/* an accumulated buffer, as platforms that receive into the
	 * preread buffer present it, walked whole, twice */
	{
		u_char dgram[2600];

		memcpy (dgram, pkt1, n1);
		memcpy (dgram + n1, pkt2, n2);

		check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + n1 + n2)
			== NGX_OK,
			"the accumulated buffer walks");
		check_str (&ctx->host, "again.test", "SNI in the accumulated buffer");

		check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + n1 + n2)
			== NGX_OK,
			"the accumulated buffer walks again");
		check_str (&ctx->host, "again.test",
			"the SNI survives the repeated accumulated walk");
		check (ctx->hello_len == hello_len,
			"the repeated accumulated walk leaves the hello unchanged");
	}
}

void
test_out_of_order_pn (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, half, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: packet numbers arriving 0, 2, 1\n");

	hello_len = build_sni_pair (stream, &half, "ooo.test");

	/* pn 0 carries the first half */
	chunks[0].off = 0;
	chunks[0].len = half;
	build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"packet 0 walks");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN, "the outcome is not final");

	/* pn 2 carries the second half and arrives before pn 1's part:
	 * stored out of order, must not be dropped for being newer */
	chunks[0].off = half * 2;
	chunks[0].len = hello_len - half * 2;
	build_initial (pkt, &n, 8, 2, 1, 0, chunks, 1, stream, hello_len);

	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"packet 2 walks");
	check (ctx->hello_len == half,
		"the later chunk does not extend the prefix");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"the gap keeps the outcome not final");

	/* pn 1 fills the missing middle: older than 2, must be used */
	chunks[0].off = half;
	chunks[0].len = half;
	build_initial (pkt, &n, 8, 1, 1, 0, chunks, 1, stream, hello_len);

	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"packet 1 walks");
	check (ctx->hello_len == hello_len, "the gap is closed");
	check_str (&ctx->host, "ooo.test", "SNI after 0, 2, 1");
	check (ctx->largest_pn == 2, "the anchor stays at the largest seen");
}

void
test_duplicate_packets (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, half, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: duplicate Initial packets\n");

	hello_len = build_sni_pair (stream, &half, "dupe.test");

	chunks[0].off = 0;
	chunks[0].len = half;
	build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the first datagram walks");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN, "the outcome is not final");

	/* an exact retransmission of the same packet */
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the duplicate walks");
	check (ctx->hello_len == half,
		"the duplicate leaves the reassembly unchanged");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN,
		"the outcome is still not final, no false completion");

	/* the real continuation, then its duplicate */
	chunks[0].off = half;
	chunks[0].len = hello_len - half;
	build_initial (pkt, &n, 8, 1, 1, 0, chunks, 1, stream, hello_len);

	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the continuation walks");
	check_str (&ctx->host, "dupe.test", "SNI after the first duplicate");
	check (ctx->hello_done == 1, "done after the continuation");

	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the continuation duplicate walks");
	check_str (&ctx->host, "dupe.test", "the SNI survives the duplicate");
	check (ctx->hello_len == hello_len,
		"the duplicate continuation leaves the hello unchanged");
}

void
test_overlap_fragments (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: overlapping CRYPTO fragments\n");

	build_clienthello (stream, &hello_len, "overlap.test", "h3");

	ctx = fresh_ctx ();

	/* pn 0 carries the first half */
	chunks[0].off = 0;
	chunks[0].len = hello_len / 2;
	build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len);

	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the first half walks");
	check (ngx_stream_quic_preread_result (ctx) == NGX_AGAIN, "the outcome is not final");

	/* pn 1 re-sends the first half identically and adds the rest:
	 * a valid overlapping retransmission */
	chunks[0].off = 0;
	chunks[0].len = hello_len;
	build_initial (pkt, &n, 8, 1, 1, 0, chunks, 1, stream, hello_len);

	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the overlapping continuation walks");
	check (ctx->hello_len == hello_len, "the identical overlap is accepted");
	check_str (&ctx->host, "overlap.test", "SNI after the identical overlap");
	check (ctx->hello_done == 1, "done");

	/* a conflicting fragment: the same offset range, other bytes; the
	 * stored data is kept and the conflicting chunk is rejected */
	{
		u_char payload[64]
			= { 0x06, 0x00, 0x00, 0x08, 'Z', 'Z', 'Z', 'Z', 'Z', 'Z', 'Z', 'Z' };

		ctx = fresh_ctx ();

		chunks[0].off = 0;
		chunks[0].len = hello_len / 2;
		build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len);
		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the first half walks again");

		check (build_initial_payload (pkt, &n, 8, 1, 1, payload,
			12, 1200) == 0,
			"the conflicting Initial builds");

		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the conflicting Initial walks without harm");
		check (ctx->hello_len == hello_len / 2,
			"the conflicting chunk is rejected, the stored data kept");
		check (ctx->hello[0] == 1, "the stored hello is intact");

		/* the real continuation still completes the hello */
		chunks[0].off = hello_len / 2;
		chunks[0].len = hello_len - hello_len / 2;
		build_initial (pkt, &n, 8, 2, 1, 0, chunks, 1, stream, hello_len);

		check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
			"the real continuation walks");
		check_str (&ctx->host, "overlap.test",
			"SNI completes after a conflicting fragment was rejected");
	}
}

void
test_non_initial_first (void) {
	u_char stream[512], pkt[1200], hs[128], dgram[1400];
	qp_chunk_t chunks[1];
	size_t hello_len, n, hs_len;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: a non-Initial packet before the Initial\n");

	/* a datagram with only a Handshake packet: no identity, declined */
	hs_len = build_handshake_packet (hs);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, hs, hs + hs_len) == NGX_OK,
		"a Handshake-only datagram walks");
	check (ctx->dcid_len == 0, "a Handshake packet establishes no identity");
	check (ctx->keys_ready == 0, "no keys are derived");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done, no identity");

	/* a Handshake packet coalesced in front of an Initial: the walk
	 * stops at the Handshake, still no identity */
	build_clienthello (stream, &hello_len, "late.test", NULL);
	chunks[0].off = 0;
	chunks[0].len = hello_len;
	build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len);

	memcpy (dgram, hs, hs_len);
	memcpy (dgram + hs_len, pkt, n);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + hs_len + n)
		== NGX_OK,
		"the coalesced Handshake-then-Initial walks");
	check (ctx->dcid_len == 0,
		"a leading Handshake still establishes no identity");

	/* the Initial first, the Handshake coalesced after: the Initial
	 * is processed, the Handshake skipped by its length */
	memcpy (dgram, pkt, n);
	memcpy (dgram + n, hs, hs_len);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, dgram, dgram + n + hs_len)
		== NGX_OK,
		"the coalesced Initial-then-Handshake walks");
	check_str (&ctx->host, "late.test", "SNI from the leading Initial");
}

void
test_invalid_tag (void) {
	u_char stream[512], pkt[1200];
	qp_chunk_t chunks[1];
	size_t hello_len, n;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("packet: an invalid authentication tag\n");

	build_clienthello (stream, &hello_len, "tag.test", NULL);
	chunks[0].off = 0;
	chunks[0].len = hello_len;
	build_initial (pkt, &n, 8, 0, 1, 0, chunks, 1, stream, hello_len);

	/* corrupt one byte of the ciphertext, inside the protected
	 * payload, away from the header */
	pkt[600] ^= 0xff;

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_walk (ctx, pkt, pkt + n) == NGX_OK,
		"the corrupted Initial walks without harm");
	check (ctx->dcid_len == 8, "the clear header still gives the identity");
	check (ctx->hello_len == 0, "nothing is collected");
	check (ctx->crypto_seen == 0, "no CRYPTO data is seen");
	check (ctx->host.len == 0, "no SNI");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done, the datagram is proxied without a name");
}
