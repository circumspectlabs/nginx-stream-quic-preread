
/*
 * Shared helpers of the unit tests: assertions, fixtures, contexts
 * and independent builders of QUIC v1 Initial packets.  The builders
 * implement the packet protection with OpenSSL directly, so the
 * module is tested against another implementation of the spec.
 */

#ifndef _QP_TEST_SUPPORT_H_INCLUDED_
#define _QP_TEST_SUPPORT_H_INCLUDED_

#include <ngx_stream_quic_preread.h>

extern int qp_checks;
extern int qp_fails;

void check (int cond, const char *what);
void check_str (ngx_str_t *val, const char *expected, const char *what);

u_char *load_fixture (const char *name, size_t *len);
ngx_stream_quic_preread_ctx_t *fresh_ctx (void);

/* decode a hex string into out; returns the byte count */
size_t unhex (const char *hex, u_char *out);

/* write a QUIC varint (up to two-byte values); returns bytes written */
size_t put_varint (u_char *p, uint64_t v);

/* a TLS ClientHello with the given SNI (NULL for none) and an
 * optional single ALPN protocol (NULL for none) */
void build_clienthello (u_char *out, size_t *len, const char *sni,
	const char *alpn);

/* the same, with the offset at which to split the hello in half;
 * returns the full hello length */
size_t build_sni_pair (u_char *stream, size_t *half, const char *sni);

/* one chunk of the crypto stream at offset "off" */
typedef struct {
	uint64_t off;
	size_t len;
} qp_chunk_t;

/* ack_mode: 0 none, 1 an ACK frame first, 2 an ACK_ECN frame first */
int build_initial (u_char *out, size_t *outlen, size_t dcid_len, uint64_t pn,
	size_t pn_len, int ack_mode, const qp_chunk_t *chunks, int nchunks,
	const u_char *stream, size_t stream_len);

/* the same, with the plaintext payload given directly, for frames
 * the chunk builder cannot express; total_len is the datagram size */
int build_initial_payload (u_char *out, size_t *outlen, size_t dcid_len,
	uint64_t pn, size_t pn_len, const u_char *payload, size_t payload_len,
	size_t total_len);

/* build_initial_payload with the total chosen so the plaintext ends
 * exactly after the payload: no PADDING follows, so a truncated frame
 * at the end of the payload is genuinely truncated */
int build_exact_initial (u_char *out, size_t *outlen, size_t dcid_len,
	uint64_t pn, size_t pn_len, const u_char *payload, size_t payload_len);

/* a fake QUIC v1 Handshake packet, for coalesced-datagram tests;
 * returns its length */
size_t build_handshake_packet (u_char *out);

/* the client Initial of RFC 9001, Appendix A.2 (1200 bytes) */
void rfc9001_a2_packet (u_char *out, size_t len);

#endif /* _QP_TEST_SUPPORT_H_INCLUDED_ */
