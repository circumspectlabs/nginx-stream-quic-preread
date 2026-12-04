/*
 * Builds a QUIC v1 Initial datagram carrying an Encrypted Client
 * Hello (ECH): the outer ClientHello holds only the
 * encrypted_client_hello extension (0xfe0d, the codepoint of
 * draft-ietf-tls-esni) with an opaque payload, and no server_name
 * extension — with ECH the real name is sealed inside the encrypted
 * inner hello, so there is no plaintext SNI at all.  The datagram
 * is written to stdout:
 *
 *     cc -O2 -o mk_ech_initial tests/tools/mk_ech_initial.c -lcrypto
 *     ./mk_ech_initial > /dev/udp/127.0.0.1/443
 *
 * The packet is a well-formed QUIC v1 Initial (RFC 9000, section
 * 17.2.2) protected with the initial keys derived from the DCID
 * (RFC 9001, section 5), so a conforming peer can decrypt it and
 * read the ClientHello — it just cannot learn a server name from it.
 *
 * Everything is deterministic — the connection IDs and the
 * ClientHello fields are fixed — so the same command regenerates
 * tests/units/fixtures/ech-initial-1.bin byte for byte.
 */

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DCID "ech0test"        /* 8 bytes; also derives the keys */
#define SCID "scid0ech"        /* 8 bytes */

#define ECH_DATA_LEN 128       /* the opaque encrypted_client_hello data */
#define DATAGRAM_LEN 1200      /* RFC 9000, section 14.1 */
#define TAG_LEN 16
#define PN_LEN 1

/*
 * ClientHello layout, RFC 8446, section 4.1.2:
 *   handshake header          4
 *   legacy_version + random  34
 *   session_id length         1
 *   cipher_suites length      2 + 2 suites
 *   compression_methods       1 + 1
 *   extensions total length   2
 *   ech extension header      2 + 2
 *   ech extension data      ECH_DATA_LEN
 */
#define HELLO_LEN (4 + 34 + 1 + 6 + 2 + 2 + 4 + ECH_DATA_LEN)

/*   flags(1) version(4) dcid(1+8) scid(1+8) token(1) length(2) */
#define HEADER_LEN 26
#define PAYLOAD_LEN (DATAGRAM_LEN - HEADER_LEN - PN_LEN - TAG_LEN)
#define LENGTH_VARINT (PN_LEN + PAYLOAD_LEN + TAG_LEN)

/* QUIC v1 initial secrets salt, RFC 9001, section 5.2 */
static const unsigned char v1_salt[20] = {
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

static unsigned char pkt[DATAGRAM_LEN];
static unsigned char cipher[PAYLOAD_LEN];
static size_t len;

static void
put8 (unsigned v) {
	pkt[len++] = (unsigned char) v;
}

static void
put16 (unsigned v) {
	put8 (v >> 8);
	put8 (v & 0xff);
}

static void
put24 (unsigned v) {
	put8 (v >> 16);
	put16 (v & 0xffff);
}

static void
putmem (const void *p, size_t n) {
	memcpy (pkt + len, p, n);
	len += n;
}

static void
die (const char *what) {
	fprintf (stderr, "%s failed\n", what);
	exit (1);
}

/*
 * HKDF-Expand-Label, RFC 8446, section 7.1: a single HMAC block is
 * enough, as no requested key exceeds the SHA-256 digest size
 */
static void
hkdf_expand_label (unsigned char *out, int out_len,
                   const unsigned char *secret, int secret_len,
                   const char *label) {
	unsigned char info[64];
	unsigned char mac[32];
	int label_len, info_len;
	unsigned int mac_len;

	label_len = (int) strlen (label);
	info_len = 2 + 1 + label_len + 1;

	info[0] = (unsigned char) (out_len >> 8);
	info[1] = (unsigned char) (out_len & 0xff);
	info[2] = (unsigned char) label_len;
	memcpy (info + 3, label, (size_t) label_len);
	info[3 + label_len] = 0;      /* empty context */
	info[4 + label_len] = 1;      /* the HKDF-Expand block counter */

	/* HMAC() always writes the full digest, so it goes to a buffer
	 * of its own before the out_len bytes are taken from it */
	if (HMAC (EVP_sha256 (), secret, secret_len, info, info_len + 1,
	          mac, &mac_len) == NULL
	    || mac_len != sizeof (mac))
	{
		die ("HMAC");
	}

	memcpy (out, mac, (size_t) out_len);
}

static void
derive_keys (const unsigned char *dcid, size_t dcid_len, unsigned char *key,
             unsigned char *iv, unsigned char *hp) {
	unsigned char is[32], secret[32];
	unsigned int is_len;

	/* initial secret = HKDF-Extract(salt, dcid) = HMAC(salt, dcid) */
	if (HMAC (EVP_sha256 (), v1_salt, sizeof (v1_salt), dcid,
	          (int) dcid_len, is, &is_len) == NULL
	    || is_len != sizeof (is))
	{
		die ("HKDF extract");
	}

	hkdf_expand_label (secret, 32, is, 32, "tls13 client in");
	hkdf_expand_label (key, 16, secret, 32, "tls13 quic key");
	hkdf_expand_label (iv, 12, secret, 32, "tls13 quic iv");
	hkdf_expand_label (hp, 16, secret, 32, "tls13 quic hp");
}

int
main (void) {
	unsigned char key[16], iv[12], hp[16], tag[TAG_LEN];
	unsigned char mask[16];
	EVP_CIPHER_CTX *ctx;
	size_t pn_at, body_at, hello_at, i;
	int outl;

	if (strlen (DCID) != 8 || strlen (SCID) != 8) {
		fprintf (stderr, "internal: connection id length\n");
		return 1;
	}

	/* the long header, RFC 9000, section 17.2 */
	put8 (0xc0);              /* long, fixed bit, Initial, pn_len 1 */
	put16 (0);
	put16 (1);                 /* version: 1 */
	put8 (8);
	putmem (DCID, 8);
	put8 (8);
	putmem (SCID, 8);
	put8 (0);                  /* token length: empty */
	put8 (0x40 | (LENGTH_VARINT >> 8));
	put8 (LENGTH_VARINT & 0xff);
	put8 (0);                  /* packet number 0 */
	pn_at = len - 1;
	body_at = len;

	/* the CRYPTO frame with the ClientHello, RFC 9000, section 19.6 */
	put8 (0x06);
	put8 (0x00);                 /* offset 0 */
	put8 (0x40 | (HELLO_LEN >> 8));
	put8 (HELLO_LEN & 0xff);

	hello_at = len;
	put8 (0x01);                 /* client_hello */
	put24 (HELLO_LEN - 4);
	put16 (0x0303);              /* legacy_version */

	for (i = 0; i < 32; i++) {   /* random */
		put8 (0x60 + i);
	}

	put8 (0);                    /* session_id: empty */
	put16 (4);                   /* cipher_suites */
	put16 (0x1301);
	put16 (0x1302);
	put8 (1);                    /* compression_methods */
	put8 (0);
	put16 (4 + ECH_DATA_LEN);    /* extensions total */
	put16 (0xfe0d);              /* encrypted_client_hello */
	put16 (ECH_DATA_LEN);

	for (i = 0; i < ECH_DATA_LEN; i++) {
		put8 (0xa0 + (i & 0x0f));
	}

	if (len - hello_at != HELLO_LEN) {
		fprintf (stderr, "internal: hello length mismatch\n");
		return 1;
	}

	/* PADDING frames up to the minimum Initial datagram size */
	while (len < body_at + PAYLOAD_LEN) {
		put8 (0);
	}

	if (len != DATAGRAM_LEN - TAG_LEN) {
		fprintf (stderr, "internal: payload length mismatch\n");
		return 1;
	}

	/* packet protection, RFC 9001, section 5.3 */
	derive_keys ((const unsigned char *) DCID, 8, key, iv, hp);

	ctx = EVP_CIPHER_CTX_new ();
	if (ctx == NULL) {
		die ("EVP_CIPHER_CTX_new");
	}

	if (EVP_EncryptInit_ex (ctx, EVP_aes_128_gcm (), NULL, NULL, NULL) != 1
	    || EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1
	    || EVP_EncryptInit_ex (ctx, NULL, NULL, key, iv) != 1   /* pn 0 */
	    || EVP_EncryptUpdate (ctx, NULL, &outl, pkt, (int) body_at) != 1
	    || EVP_EncryptUpdate (ctx, cipher, &outl, pkt + body_at,
	                          PAYLOAD_LEN) != 1
	    || EVP_EncryptFinal_ex (ctx, cipher + outl, &outl) != 1
	    || EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1)
	{
		die ("AEAD encrypt");
	}

	EVP_CIPHER_CTX_free (ctx);

	memcpy (pkt + body_at, cipher, PAYLOAD_LEN);
	memcpy (pkt + body_at + PAYLOAD_LEN, tag, TAG_LEN);
	len += TAG_LEN;

	/* header protection, RFC 9001, sections 5.4.2, 5.4.3 */
	ctx = EVP_CIPHER_CTX_new ();
	if (ctx == NULL) {
		die ("EVP_CIPHER_CTX_new");
	}

	if (EVP_EncryptInit_ex (ctx, EVP_aes_128_ecb (), NULL, hp, NULL) != 1
	    || EVP_CIPHER_CTX_set_padding (ctx, 0) != 1
	    || EVP_EncryptUpdate (ctx, mask, &outl, pkt + pn_at + 4, 16) != 1
	    || outl != 16)
	{
		die ("header protection");
	}

	EVP_CIPHER_CTX_free (ctx);

	pkt[0] ^= mask[0] & 0x0f;
	pkt[pn_at] ^= mask[1];

	if (len != DATAGRAM_LEN) {
		fprintf (stderr, "internal: datagram length mismatch\n");
		return 1;
	}

	if (fwrite (pkt, 1, len, stdout) != len) {
		die ("fwrite");
	}

	return 0;
}
