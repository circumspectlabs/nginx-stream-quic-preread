
/*
 * Internal interface of the quic_preread stream module, shared by its
 * source files and by the unit tests.  Not installed, not exported:
 * everything here is private to the module.
 */

#ifndef _NGX_STREAM_QUIC_PREREAD_H_INCLUDED_
#define _NGX_STREAM_QUIC_PREREAD_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_stream.h>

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
#define QP_TAG_LEN 16 /* AES-128 */
#define QP_KEY_LEN 16
#define QP_HP_SAMPLE_LEN 16
#define QP_HP_SAMPLE_OFFSET 4
#define QP_SHA256_LEN 32

/* frame types walked in Initial packets, RFC 9000, section 19 */
#define QP_FT_PADDING 0x00
#define QP_FT_PING 0x01
#define QP_FT_ACK 0x02
#define QP_FT_ACK_ECN 0x03
#define QP_FT_CRYPTO 0x06

/* an upper limit on the ClientHello reassembly buffer */
#define QP_HELLO_MAX 16384

/* QUIC packet numbers are below 2^62, RFC 9000, section 12.3 */
#define QP_PN_MAX (((uint64_t) 1 << 62) - 1)

/* variable indexes */
#define QP_VAR_VERSION 0
#define QP_VAR_SNI 1
#define QP_VAR_ALPN 2
#define QP_VAR_DCID 3
#define QP_VAR_SCID 4

typedef struct {
	ngx_str_t host; /* SNI */
	ngx_str_t alpn; /* ALPN list, comma-joined */

	/*
	 * The ALPN list is staged here and only published as ctx->alpn
	 * when the complete extension parsed cleanly, so an incomplete
	 * or malformed ALPN extension exposes nothing, while a
	 * complete SNI extension parsed before it stays available.
	 */
	u_char *alpn_stage;
	size_t alpn_stage_len;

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
	 * The identity (version, both connection IDs) is established
	 * only from a QUIC v1 Initial packet of the first datagram whose
	 * DCID is 8..20 bytes long, the Initial-specific rules of
	 * RFC 9000, sections 7.2, 17.2.2; anything else (Handshake, 0-RTT,
	 * Retry, unsupported versions) leaves the identity unset, so the
	 * datagram is declined and proxied without a server name.  Later
	 * packets of the same datagram are only used when their DCID
	 * matches, so a coalesced packet of another connection is
	 * skipped without harm.
	 *
	 * ClientHello reassembly: a large ClientHello does not fit into
	 * a single datagram, and clients may also fragment its CRYPTO
	 * stream into frames sent in an arbitrary order, so the bytes
	 * are placed by their stream offset into hello[], tracked by the
	 * coverage bitmap in map[], and hello_len is the contiguous
	 * prefix received so far, of which hello_parsed has already been
	 * fed to the parser.  crypto_seen is set once any CRYPTO bytes
	 * are stored, even when they do not extend the prefix; hello_done
	 * means no further data can change the outcome: the ClientHello
	 * was parsed to the end, is not a ClientHello, or is too big to
	 * care about.
	 *
	 * largest_pn is the largest AEAD-verified Initial packet number
	 * processed; it anchors packet number reconstruction, and since
	 * processing is idempotent (a packet already seen is decrypted
	 * again to the same bytes and its chunks are verified against
	 * what is stored), repeated packets are harmless.
	 */
	u_char *hello;
	u_char *map;
	size_t hello_len;
	size_t hello_parsed;
	uint64_t largest_pn;
	ngx_uint_t crypto_seen : 1;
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

/* ngx_stream_quic_preread_packet.c */

u_char *ngx_stream_quic_preread_read_varint(u_char *pos, u_char *end,
	uint64_t *out);

/*
 * Reconstructs the packet number of RFC 9000, sections 17.2, A.2.
 * Returns (uint64_t) -1 when the reconstruction cannot land on a
 * valid packet number below 2^62.
 */
uint64_t ngx_stream_quic_preread_decode_pn(uint64_t largest, uint64_t truncated,
	size_t pn_len);

ngx_int_t ngx_stream_quic_preread_walk(ngx_stream_quic_preread_ctx_t *ctx,
	u_char *pos, u_char *end);

/* ngx_stream_quic_preread_hello.c */

ngx_int_t ngx_stream_quic_preread_add_chunk(
	ngx_stream_quic_preread_ctx_t *ctx, uint64_t off, u_char *data,
	size_t len);
ngx_int_t ngx_stream_quic_preread_parse_hello(
	ngx_stream_quic_preread_ctx_t *ctx, u_char *pos, u_char *last);
ngx_int_t ngx_stream_quic_preread_result(
	ngx_stream_quic_preread_ctx_t *ctx);

/* ngx_stream_quic_preread_crypto.c */

ngx_int_t ngx_stream_quic_preread_hkdf_extract(u_char *out, size_t *out_len,
	const u_char *ikm, size_t ikm_len, const u_char *salt, size_t salt_len,
	ngx_log_t *log);
ngx_int_t ngx_stream_quic_preread_hkdf_expand(u_char *out, size_t out_len,
	const u_char *prk, size_t prk_len, const char *label, ngx_log_t *log);
ngx_int_t ngx_stream_quic_preread_derive_keys(
	ngx_stream_quic_preread_ctx_t *ctx);
ngx_int_t ngx_stream_quic_preread_hp_mask(u_char *mask, const u_char *hp,
	const u_char *sample, ngx_log_t *log);
ngx_int_t ngx_stream_quic_preread_gcm_open(const u_char *key, const u_char *nonce,
	const u_char *ad, size_t ad_len, const u_char *in, size_t in_len,
	const u_char *tag, u_char *out, ngx_log_t *log);

/* QUIC v1 initial secrets salt, RFC 9001, section 5.2 */
extern const u_char qp_v1_salt[20];

#endif /* _NGX_STREAM_QUIC_PREREAD_H_INCLUDED_ */
