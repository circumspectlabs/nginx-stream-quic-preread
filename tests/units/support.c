
/*
 * Implementation of the unit test helpers; see support.h.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "support.h"

int qp_checks;
int qp_fails;
size_t qp_peak_alloc;
void *qp_pool_ledger[NGX_POOL_LEDGER_MAX];
size_t qp_pool_ledger_n;

static void
die (const char *what) {
	fprintf (stderr, "test support failed: %s\n", what);
	exit (2);
}

void
check (int cond, const char *what) {
	qp_checks++;

	if (cond) {
		printf ("  ok   %s\n", what);
	} else {
		qp_fails++;
		printf ("  FAIL %s\n", what);
	}
}

void
check_str (ngx_str_t *val, const char *expected, const char *what) {
	qp_checks++;

	if (val->len == strlen (expected)
		&& (val->len == 0 || memcmp (val->data, expected, val->len) == 0))
	{
		printf ("  ok   %s: \"%.*s\"\n", what, (int)val->len, val->data);
	} else {
		qp_fails++;
		printf ("  FAIL %s: \"%.*s\" (expected \"%s\")\n", what, (int)val->len,
			(char *)val->data, expected);
	}
}

u_char *
load_fixture (const char *name, size_t *len) {
	char path[512];
	FILE *f;
	u_char *buf;

	snprintf (path, sizeof (path), "tests/units/fixtures/%s", name);

	f = fopen (path, "rb");
	if (f == NULL) {
		return NULL;
	}

	fseek (f, 0, SEEK_END);
	*len = ftell (f);
	fseek (f, 0, SEEK_SET);

	buf = malloc (*len);
	if (buf == NULL || fread (buf, 1, *len, f) != *len) {
		fclose (f);
		die ("fread");
	}

	fclose (f);
	return buf;
}

ngx_stream_quic_preread_ctx_t *
fresh_ctx (void) {
	static ngx_pool_t pool;
	ngx_stream_quic_preread_ctx_t *ctx;

	ctx = calloc (1, sizeof (*ctx));
	if (ctx == NULL) {
		die ("calloc");
	}

	ctx->pool = &pool;
	ctx->log = NULL;
	ctx->largest_pn = (uint64_t) -1;

	return ctx;
}

size_t
unhex (const char *hex, u_char *out) {
	size_t i, n = strlen (hex) / 2;

	for (i = 0; i < n; i++) {
		unsigned v;

		if (sscanf (hex + 2 * i, "%2x", &v) != 1) {
			die ("unhex");
		}

		out[i] = (u_char)v;
	}

	return n;
}

/*
 * the builders below protect packets with an implementation of the
 * spec of their own, independent of the module
 */

/* QUIC v1 initial secrets salt, RFC 9001, section 5.2 */
static const unsigned char v1_salt[20] = {
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

static void
hkdf_expand_label (u_char *out, size_t out_len, const u_char *secret,
	size_t secret_len, const char *label) {
	unsigned char info[64];
	unsigned char mac[32];
	unsigned int mac_len;
	size_t label_len;

	/* HKDF-Expand-Label, RFC 8446, section 7.1; no key exceeds one
	 * HMAC block */
	label_len = strlen (label);

	if (2 + 1 + label_len + 1 + 1 > sizeof (info)) {
		die ("hkdf info");
	}

	info[0] = (u_char)(out_len >> 8);
	info[1] = (u_char)(out_len & 0xff);
	info[2] = (u_char)label_len;
	memcpy (info + 3, label, label_len);
	info[3 + label_len] = 0; /* empty context */
	info[4 + label_len] = 1; /* the block counter */

	if (HMAC (EVP_sha256 (), secret, (int)secret_len, info, 4 + label_len + 1,
		mac, &mac_len)
		== NULL
		|| mac_len != sizeof (mac))
	{
		die ("HMAC");
	}

	memcpy (out, mac, out_len);
}

static void
derive_keys (const u_char *dcid, size_t dcid_len, u_char *key, u_char *iv,
	u_char *hp) {
	u_char is[32], secret[32];
	unsigned int is_len;

	if (HMAC (EVP_sha256 (), v1_salt, sizeof (v1_salt), dcid, (int)dcid_len, is,
		&is_len)
		== NULL
		|| is_len != sizeof (is))
	{
		die ("HKDF extract");
	}

	hkdf_expand_label (secret, 32, is, 32, "tls13 client in");
	hkdf_expand_label (key, 16, secret, 32, "tls13 quic key");
	hkdf_expand_label (iv, 12, secret, 32, "tls13 quic iv");
	hkdf_expand_label (hp, 16, secret, 32, "tls13 quic hp");
}

size_t
put_varint (u_char *p, uint64_t v) {
	if (v < 0x40) {
		p[0] = (u_char)v;
		return 1;
	}

	if (v < 0x4000) {
		p[0] = (u_char)(0x40 | (v >> 8));
		p[1] = (u_char)(v & 0xff);
		return 2;
	}

	die ("varint too large");
	return 0;
}

size_t
build_sni_pair (u_char *stream, size_t *half, const char *sni) {
	size_t len;

	build_clienthello (stream, &len, sni, "h3");
	*half = len / 2;

	return len;
}

void
build_clienthello (u_char *out, size_t *len, const char *sni,
	const char *alpn) {
	u_char *p = out;
	size_t sni_len = sni ? strlen (sni) : 0;
	size_t ext_len;
	size_t at_ext, at_hs, at_body;

	/*
	 * A minimal TLS ClientHello, RFC 8446, section 4.1.2, without
	 * the record layer, as carried by the QUIC crypto stream.  The
	 * alpn parameter accepts a comma-separated list of protocols.
	 */

	if (sni_len > 255) {
		die ("clienthello name too long");
	}

	*p++ = 1; /* client_hello */
	at_hs = p - out; /* the 3-byte handshake length, patched later */
	p += 3;
	at_body = p - out;

	*p++ = 0x03;
	*p++ = 0x03; /* legacy_version */

	for (int i = 0; i < 32; i++) { /* random */
		*p++ = (u_char)(0x40 + i);
	}

	*p++ = 0; /* session_id: empty */
	*p++ = 0;
	*p++ = 4; /* cipher_suites length */
	*p++ = 0x13;
	*p++ = 0x01;
	*p++ = 0x13;
	*p++ = 0x02;
	*p++ = 1; /* compression_methods */
	*p++ = 0;

	at_ext = p - out;
	p += 2; /* the extensions length, patched later */

	ext_len = 0;

	if (sni) {
		size_t sni_ext = 5 + sni_len;

		*p++ = 0;
		*p++ = 0; /* server_name */
		*p++ = (u_char)(sni_ext >> 8);
		*p++ = (u_char)(sni_ext & 0xff); /* extension length */
		*p++ = (u_char)((3 + sni_len) >> 8);
		*p++ = (u_char)((3 + sni_len) & 0xff); /* list length */
		*p++ = 0; /* host_name */
		*p++ = (u_char)(sni_len >> 8);
		*p++ = (u_char)(sni_len & 0xff);
		memcpy (p, sni, sni_len);
		p += sni_len;
		ext_len += 4 + 5 + sni_len;
	}

	if (alpn) {
		/* the ALPN list: every protocol as a length-prefixed entry,
		 * the list length in front, RFC 8446, section 4.2.2 */
		const char *start = alpn;
		size_t list_len = 0;
		size_t count = 0;

		for (;;) {
			const char *comma = strchr (start, ',');
			size_t one = comma ? (size_t)(comma - start) : strlen (start);

			if (one == 0 || one > 255) {
				die ("alpn protocol length");
			}

			list_len += 1 + one;
			count++;

			if (comma == NULL) {
				break;
			}

			start = comma + 1;
		}

		*p++ = 0;
		*p++ = 16; /* ALPN */
		*p++ = (u_char)((2 + list_len) >> 8);
		*p++ = (u_char)((2 + list_len) & 0xff); /* extension length */
		*p++ = (u_char)(list_len >> 8);
		*p++ = (u_char)(list_len & 0xff); /* list length */

		start = alpn;

		for (size_t i = 0; i < count; i++) {
			const char *comma = strchr (start, ',');
			size_t one = comma ? (size_t)(comma - start) : strlen (start);

			*p++ = (u_char)one;
			memcpy (p, start, one);
			p += one;

			if (comma) {
				start = comma + 1;
			}
		}

		ext_len += 4 + 2 + list_len;
	}

	out[at_ext] = (u_char)(ext_len >> 8);
	out[at_ext + 1] = (u_char)(ext_len & 0xff);

	{
		size_t body = (p - out) - at_body;

		out[at_hs] = (u_char)(body >> 16);
		out[at_hs + 1] = (u_char)((body >> 8) & 0xff);
		out[at_hs + 2] = (u_char)(body & 0xff);
	}

	*len = p - out;
}

static int
build_one_initial (u_char *out, size_t *outlen, const u_char *dcid,
	size_t dcid_len, uint64_t pn, size_t pn_len, const u_char *payload,
	size_t payload_len, size_t total_len) {
	u_char key[16], iv[12], hp[16], mask[16], nonce[12], tag[16];
	u_char *p, *pn_at, *body;
	u_char scid[8];
	size_t fixed_len, header_len, len_varint, padded_len, vsize;
	EVP_CIPHER_CTX *ctx;
	int outl;

	/*
	 * One protected QUIC v1 Initial packet: long header, the fixed
	 * DCID pattern, a fixed SCID, no token, pn_len packet number
	 * bytes and the payload, padded with PADDING frames so that the
	 * whole datagram is total_len bytes.  The length field covers
	 * the padding too, or a coalesced-packet walker stops at the
	 * first padding byte.  The length varint size is chosen
	 * consistently with the total: a small packet needs a one-byte
	 * length field.
	 */

	if (pn_len < 1 || pn_len > 4) {
		die ("pn_len");
	}

	if (dcid_len > 20) {
		die ("dcid_len");
	}

	for (size_t i = 0; i < sizeof (scid); i++) {
		scid[i] = (u_char)(0xa0 + i);
	}

	/* the fixed part of the header: flags, version, both length
	 * bytes and CIDs and the (empty, one-byte) token varint */
	fixed_len = 1 + 4 + 1 + dcid_len + 1 + sizeof (scid) + 1;

	/* one-byte length varint, when the numbers agree */
	vsize = 1;
	padded_len = total_len - fixed_len - vsize - pn_len - 16;
	len_varint = pn_len + padded_len + 16;

	if (len_varint >= 0x40) {
		/* two-byte length varint */
		vsize = 2;
		padded_len = total_len - fixed_len - vsize - pn_len - 16;
		len_varint = pn_len + padded_len + 16;
	}

	if (len_varint >= 0x4000 || padded_len < payload_len) {
		die ("packet length account");
	}

	header_len = fixed_len + vsize;

	p = out;

	*p++ = (u_char)(0xc0 | (pn_len - 1)); /* Initial, pn_len */
	*p++ = 0;
	*p++ = 0;
	*p++ = 0;
	*p++ = 1; /* version 1 */
	*p++ = (u_char)dcid_len;
	memcpy (p, dcid, dcid_len);
	p += dcid_len;
	*p++ = sizeof (scid);
	memcpy (p, scid, sizeof (scid));
	p += sizeof (scid);
	p += put_varint (p, 0); /* token: empty */
	p += put_varint (p, len_varint);

	/* the header_len account above assumes a 2-byte length varint */
	if ((size_t)(p - out) != header_len) {
		die ("header length account");
	}

	pn_at = p;

	for (size_t i = 0; i < pn_len; i++) {
		*p++ = (u_char)((pn >> (8 * (pn_len - 1 - i))) & 0xff);
	}

	body = p;

	memcpy (body, payload, payload_len);
	memset (body + payload_len, 0, padded_len - payload_len); /* PADDING */

	/* packet protection, RFC 9001, section 5.3 */
	derive_keys (dcid, dcid_len, key, iv, hp);

	memcpy (nonce, iv, 12);
	for (size_t i = 0; i < 8; i++) {
		nonce[12 - 8 + i] ^= (u_char)((pn >> (8 * (7 - i))) & 0xff);
	}

	ctx = EVP_CIPHER_CTX_new ();
	if (ctx == NULL) {
		die ("EVP_CIPHER_CTX_new");
	}

	if (EVP_EncryptInit_ex (ctx, EVP_aes_128_gcm (), NULL, NULL, NULL) != 1
		|| EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1
		|| EVP_EncryptInit_ex (ctx, NULL, NULL, key, nonce) != 1
		|| EVP_EncryptUpdate (ctx, NULL, &outl, out, (int)(body - out)) != 1
		|| EVP_EncryptUpdate (ctx, body, &outl, body, (int)padded_len) != 1
		|| outl != (int)padded_len
		|| EVP_EncryptFinal_ex (ctx, body + outl, &outl) != 1
		|| outl != 0
		|| EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1)
	{
		die ("AEAD encrypt");
	}

	EVP_CIPHER_CTX_free (ctx);

	memcpy (body + padded_len, tag, 16);
	p = body + padded_len + 16;

	if ((size_t)(p - out) != total_len) {
		die ("packet length account");
	}

	/* header protection, RFC 9001, sections 5.4.2, 5.4.3; the sample
	 * is 16 bytes of the protected payload, 4 bytes into the packet
	 * number field */
	ctx = EVP_CIPHER_CTX_new ();
	if (ctx == NULL) {
		die ("EVP_CIPHER_CTX_new");
	}

	if (EVP_EncryptInit_ex (ctx, EVP_aes_128_ecb (), NULL, hp, NULL) != 1
		|| EVP_CIPHER_CTX_set_padding (ctx, 0) != 1
		|| EVP_EncryptUpdate (ctx, mask, &outl, pn_at + 4, 16) != 1
		|| outl != 16)
	{
		die ("header protection");
	}

	EVP_CIPHER_CTX_free (ctx);

	out[0] ^= (u_char)(mask[0] & 0x0f);

	for (size_t i = 0; i < pn_len; i++) {
		pn_at[i] ^= mask[i + 1];
	}

	*outlen = p - out;

	return 0;
}

int
build_initial (u_char *out, size_t *outlen, size_t dcid_len, uint64_t pn,
	size_t pn_len, int ack_mode, const qp_chunk_t *chunks, int nchunks,
	const u_char *stream, size_t stream_len) {
	u_char payload[4096];
	u_char *p = payload;
	u_char dcid[20];

	if (ack_mode == 1) {
		/* ACK: largest 0, delay 0, 0 additional ranges */
		memcpy (p, "\x02\x00\x00\x00\x00", 5);
		p += 5;

	} else if (ack_mode == 2) {
		/* ACK_ECN: the ACK fields plus three zero counts */
		memcpy (p, "\x03\x00\x00\x00\x00\x00\x00\x00", 8);
		p += 8;
	}

	for (int i = 0; i < nchunks; i++) {
		if (chunks[i].off + chunks[i].len > stream_len) {
			die ("chunk beyond stream");
		}

		*p++ = QP_FT_CRYPTO;
		p += put_varint (p, chunks[i].off);
		p += put_varint (p, chunks[i].len);
		memcpy (p, stream + chunks[i].off, chunks[i].len);
		p += chunks[i].len;
	}

	for (size_t i = 0; i < dcid_len; i++) {
		dcid[i] = (u_char)(0xd0 + i);
	}

	return build_one_initial (out, outlen, dcid, dcid_len, pn, pn_len, payload,
		(size_t)(p - payload), 1200);
}

int
build_initial_payload (u_char *out, size_t *outlen, size_t dcid_len,
	uint64_t pn, size_t pn_len, const u_char *payload, size_t payload_len,
	size_t total_len) {
	u_char dcid[20];

	for (size_t i = 0; i < dcid_len; i++) {
		dcid[i] = (u_char)(0xd0 + i);
	}

	return build_one_initial (out, outlen, dcid, dcid_len, pn, pn_len, payload,
		payload_len, total_len);
}

int
build_exact_initial (u_char *out, size_t *outlen, size_t dcid_len, uint64_t pn,
	size_t pn_len, const u_char *payload, size_t payload_len) {
	/*
	 * build_initial_payload with the total chosen so that the
	 * plaintext ends exactly after the payload: no PADDING frames
	 * follow, so a truncated frame at the end of the payload is
	 * genuinely truncated — with padding, the zero bytes would be
	 * consumed as the missing varint fields instead.
	 */

	size_t fixed_len = 1 + 4 + 1 + dcid_len + 1 + 8 + 1; /* scid is 8 */
	size_t total, len_varint, vsize;

	/* the length varint covers pn, the payload and the tag */
	len_varint = pn_len + payload_len + 16;

	if (len_varint >= 0x40) {
		vsize = 2;
	}

	if (len_varint >= 0x4000) {
		die ("exact packet too large");
	}

	total = fixed_len + vsize + pn_len + payload_len + 16;

	return build_initial_payload (out, outlen, dcid_len, pn, pn_len, payload,
		payload_len, total);
}

size_t
build_handshake_packet (u_char *out) {
	u_char *p = out;

	/* a QUIC v1 Handshake packet with a valid length field; its
	 * contents are never decrypted by the module, only skipped */
	*p++ = 0xe0; /* Handshake, pn_len 1 */
	*p++ = 0;
	*p++ = 0;
	*p++ = 0;
	*p++ = 1; /* version 1 */
	*p++ = 8;
	memcpy (p, "\x11\x22\x33\x44\x55\x66\x77\x88", 8);
	p += 8;
	*p++ = 0; /* scid_len */
	p += put_varint (p, 64); /* length: pn + payload + tag */
	p += 64; /* the claimed bytes, so coalesced packets still align */

	return p - out;
}

void
rfc9001_a2_packet (u_char *out, size_t len) {
	/*
	 * The client Initial of RFC 9001, Appendix A.2: DCID
	 * 8394c8f03e515708, packet number 2, a CRYPTO frame with a
	 * ClientHello for example.com, padded to 1200 bytes.  The packet
	 * is kept as a text hex fixture, so it stays reviewable against
	 * the RFC.
	 */

	char path[512];
	char hex[4096];
	FILE *f;
	size_t n, i, j;

	snprintf (path, sizeof (path), "tests/units/fixtures/rfc9001-a2.hex");

	f = fopen (path, "rb");
	if (f == NULL) {
		die ("rfc9001 a2 fixture");
	}

	n = fread (hex, 1, sizeof (hex), f);
	fclose (f);

	/* strip whitespace */
	for (i = 0, j = 0; i < n; i++) {
		if (hex[i] != '\n' && hex[i] != '\r' && hex[i] != ' ') {
			hex[j++] = hex[i];
		}
	}

	hex[j] = 0;

	if (j != 2 * len) {
		die ("rfc9001 a2 hex length");
	}

	if (unhex (hex, out) != len) {
		die ("rfc9001 a2 hex");
	}
}
