
/*
 * QUIC packet handling of the quic_preread module: long header
 * parsing, iteration over coalesced packets, Initial packet
 * decryption and the frame walk that collects the CRYPTO stream.
 */

#include "ngx_stream_quic_preread.h"

static ngx_int_t ngx_stream_quic_preread_process(
	ngx_stream_quic_preread_ctx_t *ctx, u_char *start, u_char *pn,
	u_char *pkt_end);
static ngx_int_t ngx_stream_quic_preread_frames(
	ngx_stream_quic_preread_ctx_t *ctx, u_char *p, u_char *last);

/*
 * One staged CRYPTO chunk of the packet being walked: a pointer into
 * the packet plaintext, so staging needs no copy.  The cap is far
 * above anything a real client produces (curl's fragmented
 * ClientHello uses about nine frames per packet); a packet with more
 * data-carrying CRYPTO frames than this is treated as malformed, a
 * documented parser limit.
 */
#define QP_MAX_CRYPTO_FRAMES 64

typedef struct {
	uint64_t off;
	u_char *data;
	size_t len;
} ngx_stream_quic_preread_chunk_t;

static ngx_int_t ngx_stream_quic_preread_chunk_conflict(
	ngx_stream_quic_preread_ctx_t *ctx,
	const ngx_stream_quic_preread_chunk_t *staged, size_t nstaged,
	uint64_t off, u_char *data, size_t len);
static ngx_int_t ngx_stream_quic_preread_skip_ack(u_char **pp, u_char *last,
	ngx_uint_t ecn);
static ngx_int_t ngx_stream_quic_preread_try_parse(
	ngx_stream_quic_preread_ctx_t *ctx);

u_char *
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

	if ((size_t)(end - pos) < len) {
		return NULL;
	}

	value = first & 0x3f;

	for (i = 1; i < len; i++) {
		value = (value << 8) + pos[i];
	}

	*out = value;

	return pos + len;
}

uint64_t
ngx_stream_quic_preread_decode_pn(uint64_t largest, uint64_t truncated,
	size_t pn_len) {
	uint64_t expected, pn_win, pn_hwin, pn_mask, candidate;

	/*
	 * Packet number reconstruction, RFC 9000, sections 17.2 and
	 * A.2: the truncated value is decoded to the candidate closest
	 * to the expected packet number, largest + 1.  The largest
	 * value is the module's anchor, kept below 2^62 by the caller,
	 * or (uint64_t) -1 when nothing was processed yet; the
	 * sentinel is handled explicitly, no unsigned wraparound is
	 * relied upon.  A candidate that cannot land below 2^62, the
	 * QUIC packet number limit of RFC 9000, section 12.3, is
	 * reported as (uint64_t) -1.
	 */

	expected = (largest == (uint64_t) -1) ? 0 : largest + 1;

	pn_win = (uint64_t) 1 << (8 * pn_len);
	pn_hwin = pn_win >> 1;
	pn_mask = pn_win - 1;

	candidate = (expected & ~pn_mask) | (truncated & pn_mask);

	if (candidate < expected) {
		/*
		 * The candidate below the expected number is bumped to
		 * the next window when it is the closer one — unless
		 * that would exceed the QUIC packet number limit of
		 * RFC 9000, section 12.3, in which case the original
		 * candidate is kept: an older packet number is valid,
		 * an out-of-range one is not.
		 */
		if (candidate + pn_win - expected <= expected - candidate
			&& candidate + pn_win <= QP_PN_MAX)
		{
			candidate += pn_win;
		}

	} else if (candidate - expected > pn_hwin && candidate >= pn_win) {
		candidate -= pn_win;
	}

	/* the backstop: a reconstruction that still cannot land on a
	 * valid packet number is reported as such */
	if (candidate > QP_PN_MAX) {
		return (uint64_t) -1;
	}

	return candidate;
}

ngx_int_t
ngx_stream_quic_preread_walk(ngx_stream_quic_preread_ctx_t *ctx, u_char *pos,
	u_char *end) {
	u_char *p, *q, *pkt_end, *dcid_at, *scid_at;
	size_t dcid_len, scid_len;
	uint64_t varint;
	uint32_t flags, version;
	ngx_int_t rc;

	/*
	 * Walk every QUIC packet in [pos, end): a datagram may contain
	 * multiple coalesced packets, and the buffer holds the session's
	 * first datagram, the only one the handler ever looks at.  The
	 * walk is idempotent anyway — a packet seen again decrypts to
	 * the same bytes and its CRYPTO chunks are verified against
	 * what is stored — so a repeated invocation is harmless, and
	 * packets arriving out of order are processed rather than
	 * dropped.
	 *
	 * The complete structural layout of a packet — both connection
	 * IDs, the Initial token, the packet length — is parsed and
	 * validated before anything is committed: only then is the
	 * identity taken, and only from a QUIC v1 Initial whose DCID is
	 * 8..20 bytes long (RFC 9000, sections 7.2, 17.2.2); a datagram
	 * starting with anything else — Handshake, 0-RTT, Retry, an
	 * unsupported version, a malformed Initial — is left without
	 * identity and no misleading variable is exposed, and no v1
	 * salt or packet type is ever applied to another version.
	 * Initial packets with a foreign DCID are skipped; their packet
	 * boundaries are still walked, so a coalesced packet of another
	 * connection does not stop the walk.  A malformed packet whose
	 * boundary cannot be determined stops the walk.
	 *
	 * Parser tolerance, not protocol validation: the reserved bits
	 * of the long header (RFC 9000, section 17.2) are not checked,
	 * and frame types in non-minimal varint encodings — which
	 * RFC 9000, section 12.4 forbids senders from producing — are
	 * accepted, since the varint decode is unambiguous.  The walk
	 * recognizes structure; it does not validate the packet as an
	 * endpoint would.
	 */

	p = pos;

	while ((size_t)(end - p) >= 5) {

		flags = p[0];

		/* a short header packet ends the datagram; a packet with
		 * the fixed bit cleared is not a QUIC packet.  The other
		 * reserved bits are tolerated, see the comment above */
		if (! (flags & QP_PKT_LONG) || ! (flags & QP_PKT_FIXED_BIT)) {
			break;
		}

		/* u_char promotes to signed int, so the bytes are cast to
		 * uint32_t before shifting into the high bits */
		version = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16)
			| ((uint32_t)p[3] << 8) | (uint32_t)p[4];

		q = p + 5;

		/* destination and source connection IDs, RFC 9000,
		 * section 17.2: 0..20 bytes each */
		if ((size_t)(end - q) < 2) {
			break;
		}

		dcid_len = *q++;
		if (dcid_len > QP_CID_LEN_MAX || (size_t)(end - q) < dcid_len + 1) {
			break;
		}

		dcid_at = q;

		scid_len = q[dcid_len];
		q += dcid_len + 1;

		if (scid_len > QP_CID_LEN_MAX || (size_t)(end - q) < scid_len) {
			break;
		}

		scid_at = q;
		q += scid_len;

		/*
		 * Only QUIC v1 is understood: other versions cannot be
		 * decrypted with the v1 salt and their packet layout,
		 * although similar, is not ours to interpret, so the walk
		 * stops rather than skipping them by guesswork.
		 */

		if (version != QP_VERSION_V1) {
			break;
		}

		/* a Retry packet has no length field and never carries
		 * CRYPTO; it ends the datagram (RFC 9000, section 17.2.5) */
		if ((flags & QP_PKT_TYPE) == 0x30) {
			break;
		}

		if ((flags & QP_PKT_TYPE) == QP_PKT_INITIAL) {
			/* token, RFC 9000, section 17.2.2 */
			q = ngx_stream_quic_preread_read_varint (q, end, &varint);
			if (q == NULL || varint > (uint64_t)(end - q)) {
				break;
			}

			q += varint;
		}

		/* length of packet number and payload, RFC 9000, section 17.2 */
		q = ngx_stream_quic_preread_read_varint (q, end, &varint);
		if (q == NULL || varint > (uint64_t)(end - q)) {
			break;
		}

		pkt_end = q + varint;

		/*
		 * The protected region must be able to hold the
		 * header-protection sample (RFC 9001, section 5.4.2), the
		 * smallest thing a usable Initial needs; a shorter one is
		 * structurally invalid and establishes no identity, but
		 * its boundary is known, so the walk continues with the
		 * next coalesced packet.
		 */
		if ((flags & QP_PKT_TYPE) == QP_PKT_INITIAL
			&& (size_t)(pkt_end - q) < QP_HP_SAMPLE_OFFSET + QP_HP_SAMPLE_LEN)
		{
			p = pkt_end;
			continue;
		}

		/* the structural layout of this packet is validated; the
		 * identity is committed only now, and only from a valid
		 * Initial with an 8..20-byte DCID.  The identity is
		 * cleartext long-header information, exposed whatever the
		 * packet protection verifies: the connection IDs are
		 * visible on the wire to any observer, so an invalid tag
		 * hides nothing, and the module does not require a verified
		 * tag to report them.  This is not an authentication
		 * claim — the initial keys are public (see the comment in
		 * ngx_stream_quic_preread_process) — only the statement
		 * that the packet is a structurally valid Initial.
		 */
		if (ctx->dcid_len == 0) {
			if ((flags & QP_PKT_TYPE) != QP_PKT_INITIAL || dcid_len < 8) {
				break;
			}

			ctx->version = version;

			ctx->version_str.data = ctx->version_buf;
			ctx->version_buf[0] = 'v';
			ctx->version_buf[1] = '1';
			ctx->version_str.len = 2;

			ngx_memcpy (ctx->dcid_data, dcid_at, dcid_len);
			ctx->dcid_len = dcid_len;

			(void)ngx_hex_dump (ctx->dcid_buf, ctx->dcid_data, dcid_len);
			ctx->dcid.len = dcid_len * 2;
			ctx->dcid.data = ctx->dcid_buf;

			(void)ngx_hex_dump (ctx->scid_buf, scid_at, scid_len);
			ctx->scid.len = scid_len * 2;
			ctx->scid.data = ctx->scid_buf;

			ngx_log_debug2 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
				"quic preread: version: %xD, packet type: %xd",
				ctx->version, flags & QP_PKT_TYPE);
		}

		if ((flags & QP_PKT_TYPE) == QP_PKT_INITIAL
			&& dcid_len == ctx->dcid_len
			&& ngx_memcmp (dcid_at, ctx->dcid_data, dcid_len) == 0)
		{
			rc = ngx_stream_quic_preread_process (ctx, p, q, pkt_end);

			if (rc == NGX_ERROR) {
				return NGX_ERROR;
			}

			/* NGX_DECLINED, an unverified or frame-malformed
			 * packet, is skipped: its boundaries are known and the
			 * walk continues with the next packet */
		}

		p = pkt_end;
	}

	rc = ngx_stream_quic_preread_try_parse (ctx);

	if (rc != NGX_OK) {
		return rc;
	}

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_process(ngx_stream_quic_preread_ctx_t *ctx,
	u_char *start, u_char *pn, u_char *pkt_end) {
	u_char *cipher, *ad, *plain;
	size_t ad_len, pn_len, len, i;
	uint64_t pn_value;
	uint32_t flags;
	ngx_int_t rc;
	u_char mask[QP_HP_SAMPLE_LEN];
	u_char nonce[QP_IV_LEN];

	/*
	 * Decrypt one Initial packet, [start, pkt_end), whose packet
	 * number field starts at pn, and collect its CRYPTO frames.
	 * The packet is protected with the initial keys derived from
	 * the destination connection ID, RFC 9001, section 5.
	 */

	if ((size_t)(pkt_end - pn) < QP_HP_SAMPLE_OFFSET + QP_HP_SAMPLE_LEN
		|| (size_t)(pkt_end - pn) < QP_TAG_LEN + 1)
	{
		/* too small for a sample, a packet number and a tag */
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

	if ((size_t)(pkt_end - pn) < pn_len + QP_TAG_LEN + 1) {
		/*
		 * The protected region holds the packet number and the
		 * tag but no payload byte.  A decrypted Initial with an
		 * empty payload is not protocol-valid (RFC 9000,
		 * section 12.4), but the module is not an endpoint: the
		 * packet was structurally recognizable, its number is
		 * AEAD-verified, and it simply contributes no frames.
		 */
		return NGX_OK;
	}

	/* the packet number is reconstructed from the truncated value
	 * and the largest packet number processed so far, RFC 9000,
	 * sections 17.2, A.2 */
	pn_value = 0;

	for (i = 0; i < pn_len; i++) {
		pn_value = (pn_value << 8) + (pn[i] ^ mask[i + 1]);
	}

	pn_value = ngx_stream_quic_preread_decode_pn (ctx->largest_pn, pn_value,
		pn_len);

	if (pn_value == (uint64_t) -1) {
		/* the reconstruction cannot land on a valid packet number
		 * below 2^62: the packet is malformed, its tag is never
		 * even tried, and the anchor stays untouched */
		ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
			"quic preread: invalid packet number");
		return NGX_DECLINED;
	}

	/*
	 * A packet that is not newer than the largest one seen is
	 * processed all the same: packets arrive out of order, and a
	 * lower number may carry the missing CRYPTO fragment.
	 * Processing is idempotent — the packet decrypts to the same
	 * bytes every time and add_chunk() verifies overlapping data
	 * against what is stored — so duplicates are harmless and
	 * re-processed rather than tracked in a window.
	 */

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
		nonce[QP_IV_LEN - 8 + i] ^= (u_char)((pn_value >> (8 * (7 - i))) & 0xff);
	}

	/* packet protection, RFC 9001, section 5.2 */
	cipher = pn + pn_len;
	len = (size_t)(pkt_end - cipher) - QP_TAG_LEN;

	plain = ngx_pnalloc (ctx->pool, len);
	if (plain == NULL) {
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_gcm_open (ctx->key, nonce, ad, ad_len, cipher,
		len, cipher + len, plain, ctx->log)
		!= NGX_OK)
	{
		/*
		 * An expected rejection of an untrusted datagram.  The
		 * packet number must never become the reconstruction
		 * anchor on a rejected packet: anyone who can inject
		 * datagrams into the flow knows the DCID and can derive
		 * the keys, so a rejected packet's claimed number is
		 * meaningless, and taking it as the anchor could shift
		 * the reconstruction window and break the decryption of
		 * the legitimate packets that follow.  This is a
		 * correctness measure, not an authentication check.
		 */
		ngx_log_debug0 (NGX_LOG_DEBUG_STREAM, ctx->log, 0,
			"quic preread: failed to decrypt initial packet");
		return NGX_DECLINED;
	}

	rc = ngx_stream_quic_preread_frames (ctx, plain, plain + len);

	if (rc == NGX_ERROR) {
		return NGX_ERROR;
	}

	/*
	 * The packet number is covered by the AEAD associated data, so
	 * after a verified tag it is integrity-protected under the
	 * initial keys even when a frame turned out malformed, and the
	 * anchor is advanced for every verified packet so that the
	 * reconstruction stays correct under reordering.  Verified
	 * means exactly that: the initial keys are publicly derivable
	 * from the DCID and the salt, so verification proves the packet
	 * was protected with those keys, not that it came from the
	 * client — an in-path attacker can produce verified packets.
	 * (uint64_t) -1 is the nothing-seen-yet sentinel.
	 */
	if (ctx->largest_pn == (uint64_t) -1 || pn_value > ctx->largest_pn) {
		ctx->largest_pn = pn_value;
	}

	return rc;
}

static ngx_int_t
ngx_stream_quic_preread_chunk_conflict(ngx_stream_quic_preread_ctx_t *ctx,
	const ngx_stream_quic_preread_chunk_t *staged, size_t nstaged,
	uint64_t off, u_char *data, size_t len) {
	size_t i, j, from, to;
	uint64_t end;

	/*
	 * Whether the chunk [off, off + len) conflicts with data that a
	 * commit would have to coexist with: the already stored
	 * reassembly bytes and the earlier chunks of the same packet.
	 * Overlaps must be byte-identical; a conflict means the packet
	 * contradicts what was accepted before, and it is rejected as a
	 * whole so that it contributes nothing.
	 */

	if (ctx->hello != NULL) {
		for (i = 0; i < len; i++) {
			if ((ctx->map[(off + i) >> 3] & (1 << ((off + i) & 7)))
				&& ctx->hello[off + i] != data[i])
			{
				return NGX_BUSY;
			}
		}
	}

	end = off + len;

	for (j = 0; j < nstaged; j++) {
		from = (size_t) (off > staged[j].off ? off : staged[j].off);
		to = (size_t) (end < staged[j].off + staged[j].len
			? end : staged[j].off + staged[j].len);

		for (i = from; i < to; i++) {
			if (data[i - off] != staged[j].data[i - staged[j].off]) {
				return NGX_BUSY;
			}
		}
	}

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_frames(ngx_stream_quic_preread_ctx_t *ctx, u_char *p,
	u_char *last) {
	uint64_t ftype, off, len;
	size_t nstaged, i;
	ngx_int_t rc;
	ngx_stream_quic_preread_chunk_t staged[QP_MAX_CRYPTO_FRAMES];

	/*
	 * Walk the frames of one decrypted Initial packet and collect
	 * the CRYPTO stream, which contains the TLS ClientHello from
	 * offset 0.  Frame types are variable-length integers, RFC 9000,
	 * sections 12.4, 16, and non-minimal encodings of the supported
	 * types are accepted; other frame types are not skipped, since
	 * their encoding is not known to the module, and the walk of
	 * this packet stops.
	 *
	 * The walk is atomic per packet: CRYPTO chunks are staged as
	 * pointers into the plaintext, validated against the stored
	 * reassembly and against each other, and committed only when
	 * the whole packet was walked cleanly or stopped at an unknown
	 * frame type.  A packet rejected because of a truncated or
	 * malformed supported frame, or a conflicting overlap, commits
	 * nothing; data accepted by earlier packets is never rolled
	 * back.  CRYPTO chunks outside the reassembly window are
	 * ignored, not treated as a malformation: whether the
	 * ClientHello exceeds the window is decided by the TLS
	 * handshake header, in ngx_stream_quic_preread_parse_hello.
	 *
	 * NGX_OK means the packet was accepted, NGX_DECLINED that it
	 * was rejected and contributed nothing.
	 */

	nstaged = 0;

	while (p < last) {

		p = ngx_stream_quic_preread_read_varint (p, last, &ftype);
		if (p == NULL) {
			/* a truncated frame type */
			return NGX_DECLINED;
		}

		switch (ftype) {

		case QP_FT_PADDING:
		case QP_FT_PING:
			continue;

		case QP_FT_ACK:
		case QP_FT_ACK_ECN:
			if (ngx_stream_quic_preread_skip_ack (&p, last,
				ftype == QP_FT_ACK_ECN ? 1 : 0) != NGX_OK)
			{
				return NGX_DECLINED;
			}

			continue;

		case QP_FT_CRYPTO:
			break;

		default:
			/* an unknown frame type stops the walk of this
			 * packet, an accepted limitation; what came before
			 * it was valid and is committed */
			goto commit;
		}

		p = ngx_stream_quic_preread_read_varint (p, last, &off);
		if (p == NULL) {
			return NGX_DECLINED;
		}

		p = ngx_stream_quic_preread_read_varint (p, last, &len);
		if (p == NULL || len > (uint64_t)(last - p)) {
			/* a CRYPTO length beyond the packet payload */
			return NGX_DECLINED;
		}

		if (len == 0) {
			/* an empty chunk carries nothing */
			p += len;
			continue;
		}

		/*
		 * The reassembly window is [0, QP_HELLO_MAX): whether the
		 * ClientHello actually exceeds the window is decided by the
		 * TLS handshake header, not by a CRYPTO offset, so a chunk
		 * outside the window is simply not collected and the walk
		 * continues with the remaining frames.  A chunk crossing
		 * the boundary keeps its in-window portion.  The offset
		 * and length are varints below 2^62, so the sum cannot
		 * overflow.
		 */
		if (off >= QP_HELLO_MAX) {
			/* wholly outside the window */
			p += len;
			continue;
		}

		if (off + len > QP_HELLO_MAX) {
			/* crossing the boundary: keep the in-window portion */
			len = QP_HELLO_MAX - off;
		}

		if (nstaged == QP_MAX_CRYPTO_FRAMES) {
			/* more data-carrying CRYPTO frames than any real
			 * client produces, a documented parser limit */
			return NGX_DECLINED;
		}

		if (ngx_stream_quic_preread_chunk_conflict (ctx, staged, nstaged,
			off, p, (size_t)len) != NGX_OK)
		{
			/* a conflicting overlap: the packet contradicts
			 * what was accepted before */
			return NGX_DECLINED;
		}

		staged[nstaged].off = off;
		staged[nstaged].data = p;
		staged[nstaged].len = (size_t)len;
		nstaged++;

		p += len;
	}

commit:

	/*
	 * The staged chunks were validated against the stored data and
	 * against each other, so the commit itself cannot fail through
	 * the overlap checks; the one failure it can hit is the
	 * reassembly buffer allocation, an internal error.  The chunks
	 * committed before a failure stay committed: the preread
	 * completes on this datagram regardless, so a partial commit
	 * is terminal and never mixed with a later packet's data.
	 */
	for (i = 0; i < nstaged; i++) {
		rc = ngx_stream_quic_preread_add_chunk (ctx, staged[i].off,
			staged[i].data, staged[i].len);

		if (rc != NGX_OK) {
			return NGX_ERROR;
		}
	}

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_skip_ack(u_char **pp, u_char *last, ngx_uint_t ecn) {
	u_char *p;
	uint64_t ranges, varint, i;

	/*
	 * ACK and ACK_ECN frames, RFC 9000, sections 19.2, 19.3:
	 * Largest Acknowledged, ACK Delay, ACK Range Count, First ACK
	 * Range, then per additional range a Gap and an ACK Range; an
	 * ACK_ECN frame ends with the three ECN counts.  Every field is
	 * a variable-length integer, so each read is bounds-checked and
	 * the declared range count is naturally bounded by the bytes
	 * the packet holds.  This is structural skipping, not ACK range
	 * arithmetic validation: the module never acts on the
	 * acknowledged ranges, so their semantics are not checked.
	 * *pp is already past the frame type, which the caller decoded
	 * as a variable-length integer.
	 */

	p = *pp;

	/* largest acknowledged */
	p = ngx_stream_quic_preread_read_varint (p, last, &varint);
	if (p == NULL) {
		return NGX_DECLINED;
	}

	/* ack delay */
	p = ngx_stream_quic_preread_read_varint (p, last, &varint);
	if (p == NULL) {
		return NGX_DECLINED;
	}

	/* ack range count: the number of additional ranges */
	p = ngx_stream_quic_preread_read_varint (p, last, &ranges);
	if (p == NULL) {
		return NGX_DECLINED;
	}

	/* first ack range: the range starting at the largest
	 * acknowledged, present even when the range count is zero */
	p = ngx_stream_quic_preread_read_varint (p, last, &varint);
	if (p == NULL) {
		return NGX_DECLINED;
	}

	for (i = 0; i < ranges; i++) {
		/* gap */
		p = ngx_stream_quic_preread_read_varint (p, last, &varint);
		if (p == NULL) {
			return NGX_DECLINED;
		}

		/* additional ack range */
		p = ngx_stream_quic_preread_read_varint (p, last, &varint);
		if (p == NULL) {
			return NGX_DECLINED;
		}
	}

	if (ecn) {
		/* ECT(0), ECT(1) and CE counts */
		for (i = 0; i < 3; i++) {
			p = ngx_stream_quic_preread_read_varint (p, last, &varint);
			if (p == NULL) {
				return NGX_DECLINED;
			}
		}
	}

	*pp = p;

	return NGX_OK;
}

static ngx_int_t
ngx_stream_quic_preread_try_parse(ngx_stream_quic_preread_ctx_t *ctx) {
	ngx_int_t rc;

	/*
	 * Feed the contiguous prefix of the reassembled ClientHello to
	 * the state machine, resuming from where it stopped.  A parse
	 * error, an allocation failure, propagates to the caller; a
	 * malformed ClientHello is a terminal answer, not an error.
	 */

	if (ctx->hello_done || ctx->hello_len <= ctx->hello_parsed) {
		return NGX_OK;
	}

	rc = ngx_stream_quic_preread_parse_hello (ctx, ctx->hello + ctx->hello_parsed,
		ctx->hello + ctx->hello_len);

	if (rc == NGX_ERROR) {
		return NGX_ERROR;
	}

	if (rc == NGX_AGAIN) {
		/* the ClientHello is still incomplete; the next portion
		 * starts after everything consumed so far, and the
		 * partially read fields live in the parser state */
		ctx->hello_parsed = ctx->hello_len;

	} else {
		/* the ClientHello was parsed to the end, with or without
		 * SNI, or is invalid */
		ctx->hello_done = 1;
	}

	return NGX_OK;
}
