/*
 * Unit tests for the quic_preread module.
 *
 * The module source is included directly, with the stub nginx
 * headers from tests/units/stub shadowing the real ones, so the
 * static parsing and crypto functions are callable from this file.
 *
 * Run from the repository root (the fixture paths are relative):
 *
 *     cc -I tests/units/stub -o tests/units/units tests/units/units.c \
 *        -lcrypto && tests/units/units
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../src/ngx_stream_quic_preread_module.c"

static int fails;
static int checks;

static void
check(int cond, const char *what) {
	checks++;

	if (cond) {
		printf ("  ok   %s\n", what);
	} else {
		fails++;
		printf ("  FAIL %s\n", what);
	}
}

static void
check_str(ngx_str_t *val, const char *expected, const char *what) {
	checks++;

	if (val->len == strlen (expected) && (val->len == 0 || memcmp (val->data, expected, val->len) == 0)) {
		printf ("  ok   %s: \"%.*s\"\n", what, (int)val->len, val->data);
	} else {
		fails++;
		printf ("  FAIL %s: \"%.*s\" (expected \"%s\")\n",
			what,
			(int)val->len,
			(char *)val->data,
			expected);
	}
}

static u_char *
load_fixture(const char *name, size_t *len) {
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
		free (buf);
		printf ("cannot read %s\n", path);
		exit (2);
	}

	fclose (f);
	return buf;
}

static ngx_stream_quic_preread_ctx_t *
fresh_ctx(void) {
	static ngx_pool_t pool;
	ngx_stream_quic_preread_ctx_t *ctx;

	ctx = ngx_pcalloc (&pool, sizeof (ngx_stream_quic_preread_ctx_t));
	ctx->pool = &pool;
	ctx->log = NULL;

	return ctx;
}

static u_char *
unhex(const char *hex, u_char *out) {
	size_t i, n = strlen (hex) / 2;

	for (i = 0; i < n; i++) {
		unsigned v;
		sscanf (hex + 2 * i, "%2x", &v);
		out[i] = (u_char)v;
	}

	return out;
}

/*
 * U1: variable-length integers, RFC 9000, section 16
 */
static void
u1_read_varint(void) {
	static const struct {
		u_char bytes[8];
		size_t n;
		uint64_t want;
	} vectors[] = {
		{ { 0x19 }, 1, 25 },
		{ { 0x7b, 0x6d }, 2, 15213 },
		{ { 0x9d, 0x31, 0x20, 0x3f }, 4, 0x1d31203fULL },
		{ { 0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c }, 8, 151288809941952652ULL },
};
	u_char buf[8];
	uint64_t got;
	size_t i;
	u_char *p;

	printf ("U1: read_varint\n");

	for (i = 0; i < sizeof (vectors) / sizeof (vectors[0]); i++) {
		memcpy (buf, vectors[i].bytes, vectors[i].n);
		p = ngx_stream_quic_preread_read_varint (buf, buf + vectors[i].n, &got);
		check (p == buf + vectors[i].n && got == vectors[i].want,
			"RFC 9000 vector decoding");
	}

	/* truncated and empty inputs */
	memcpy (buf, vectors[1].bytes, 2);
	check (ngx_stream_quic_preread_read_varint (buf, buf + 1, &got) == NULL,
		"truncated 2-byte integer");

	memcpy (buf, vectors[3].bytes, 8);
	check (ngx_stream_quic_preread_read_varint (buf, buf + 5, &got) == NULL,
		"truncated 8-byte integer");

	check (ngx_stream_quic_preread_read_varint (buf, buf, &got) == NULL,
		"empty input");
}

/*
 * U2: initial packet protection keys derived from the DCID,
 * RFC 9001, sections 5.1, 5.2 (golden values from a verified decode
 * of the fixture datagram)
 */
static void
u2_derive_keys(void) {
	u_char dcid[8], key[16], iv[12], hp[16];
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("U2: derive_keys\n");

	unhex ("2c2932eecf25e878", dcid);
	unhex ("82eef6b0ec7e04133afcdbcb3112733a", key);
	unhex ("dbf44e15fcb418e556710773", iv);
	unhex ("9577aa56944a6520cc645bb539580f9d", hp);

	ctx = fresh_ctx ();
	ngx_memcpy (ctx->dcid_data, dcid, 8);
	ctx->dcid_len = 8;

	check (ngx_stream_quic_preread_derive_keys (ctx) == NGX_OK,
		"derive_keys returns NGX_OK");
	check (ngx_memcmp (ctx->key, key, 16) == 0, "client key matches golden");
	check (ngx_memcmp (ctx->iv, iv, 12) == 0, "client iv matches golden");
	check (ngx_memcmp (ctx->hp, hp, 16) == 0, "client hp matches golden");
	check (ctx->keys_ready == 1, "keys_ready is set");
}

/*
 * U3: a ClientHello that fits into a single datagram (fixture
 * captured from the HTTP/3 curl).  The CRYPTO frames inside it are
 * fragmented and out of stream order, exactly as ngtcp2 sends them.
 */
static void
u3_single_datagram(void) {
	size_t len;
	u_char *d;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("U3: single-datagram parse\n");

	d = load_fixture ("curl-initial-1.bin", &len);
	if (d == NULL) {
		fails++;
		printf ("  FAIL fixture curl-initial-1.bin is missing\n");
		return;
	}

	ctx = fresh_ctx ();

	check (len == 1200, "datagram is 1200 bytes");
	check (ngx_stream_quic_preread_parse (ctx, d, d + len) == NGX_OK,
		"parse returns NGX_OK in one shot");
	check_str (&ctx->host, "foo.test", "SNI");
	check_str (&ctx->alpn, "h3,h3-29", "ALPN");
	check_str (&ctx->version_str, "v1", "version");
	check_str (&ctx->dcid, "1ea352b4713f094adaa577edaa95361a1bee00df", "dcid");
	check_str (&ctx->scid, "f459127deb1312e1c403cbb7821160a88aebdb92", "scid");
	check (ctx->hello_len == 512, "ClientHello fully reassembled");
	check (ctx->hello_done == 1, "hello_done is set");

	free (d);
}

/*
 * U4: a ClientHello split across two datagrams (fixture captured
 * from a real client that splits), reassembled through the
 * NGX_AGAIN / continue () flow, exactly as the preread machinery
 * presents the buffers
 */
static void
u4_split_hello(void) {
	size_t l1, l2;
	u_char *d1, *d2, *comb;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("U4: split ClientHello reassembly\n");

	d1 = load_fixture ("quic-initial-1.bin", &l1);
	d2 = load_fixture ("quic-initial-2.bin", &l2);
	if (d1 == NULL || d2 == NULL) {
		printf ("  SKIP: fixtures missing\n");
		return;
	}

	check (l1 == 1200 && l2 == 1200, "both datagrams are 1200 bytes");

	ctx = fresh_ctx ();

	check (ngx_stream_quic_preread_parse (ctx, d1, d1 + l1) == NGX_AGAIN,
		"first datagram asks for more data");
	check (ctx->waiting == 1 && ctx->parsed == l1,
		"context waits for the continuation");

	comb = malloc (l1 + l2);
	ngx_memcpy (comb, d1, l1);
	ngx_memcpy (comb + l1, d2, l2);

	check (ngx_stream_quic_preread_continue (ctx, comb, comb + l1 + l2) == NGX_OK,
		"second datagram completes the ClientHello");
	check_str (&ctx->host, "foo.test", "SNI");
	check_str (&ctx->alpn, "h3", "ALPN");
	check_str (&ctx->version_str, "v1", "version");
	check_str (&ctx->dcid, "2c2932eecf25e878", "dcid");
	check_str (&ctx->scid, "b2fb76acd8a75cf4", "scid");
	check (ctx->hello_len == 1461, "ClientHello fully reassembled");
	check (ctx->hello_done == 1, "hello_done is set");

	free (comb);
	free (d1);
	free (d2);
}

/*
 * U5: datagrams peeked from the shared listening socket that do not
 * belong to this connection must be ignored without corrupting the
 * context: a foreign DCID, a wrong QUIC version
 */
static void
u5_foreign_datagrams(void) {
	size_t l1, l2;
	u_char *d1, *d2, *mut, *comb;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("U5: foreign datagram rejection\n");

	d1 = load_fixture ("quic-initial-1.bin", &l1);
	d2 = load_fixture ("quic-initial-2.bin", &l2);
	if (d1 == NULL || d2 == NULL) {
		printf ("  SKIP: fixtures missing\n");
		return;
	}

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_parse (ctx, d1, d1 + l1) == NGX_AGAIN,
		"session waits for the continuation");

	/* a foreign DCID inside the peeked datagram: byte 6 is the first
	 * byte of the DCID in a v1 Initial long header */
	mut = malloc (l2);
	ngx_memcpy (mut, d2, l2);
	mut[6] ^= 0xff;

	comb = malloc (l1 + l2);
	ngx_memcpy (comb, d1, l1);
	ngx_memcpy (comb + l1, mut, l2);

	check (ngx_stream_quic_preread_continue (ctx, comb, comb + l1 + l2) == NGX_AGAIN,
		"foreign-DCID datagram is ignored");
	check (ctx->host.len == 0, "context untouched by the foreign datagram");

	/* a wrong version, presented alone after the buffer reset */
	ngx_memcpy (mut, d2, l2);
	mut[1] = 0x1a;
	mut[2] = 0x2a;
	mut[3] = 0x2a;
	mut[4] = 0x2a;

	check (ngx_stream_quic_preread_continue (ctx, mut, mut + l2) == NGX_AGAIN,
		"wrong-version datagram is ignored");
	check (ctx->host.len == 0, "context untouched by the wrong version");

	/* the real continuation still completes the ClientHello */
	check (ngx_stream_quic_preread_continue (ctx, d2, d2 + l2) == NGX_OK,
		"the real continuation still works");
	check_str (&ctx->host, "foo.test", "SNI after the foreign datagrams");

	free (comb);
	free (mut);
	free (d1);
	free (d2);
}

/*
 * U6: datagrams that are not usable QUIC: garbage, an unknown
 * version, a version-negotiation packet
 */
static void
u6_error_paths(void) {
	u_char buf[64];
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("U6: error paths\n");

	/* not a QUIC datagram at all (first byte without the long bit) */
	ngx_memset (buf, 0, sizeof (buf));
	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_parse (ctx, buf, buf + sizeof (buf)) == NGX_DECLINED,
		"garbage is declined");
	check (ctx->version_str.len == 0 && ctx->host.len == 0,
		"no variables set for garbage");

	/* a long header with an unknown version: recognized as QUIC,
	 * no SNI can be extracted */
	ngx_memset (buf, 0, sizeof (buf));
	buf[0] = 0xc0;
	buf[1] = 0x1a;
	buf[2] = 0x2a;
	buf[3] = 0x2a;
	buf[4] = 0x2a;
	buf[5] = 8; /* dcid len */
	ngx_memset (buf + 6, 0xaa, 8);
	buf[14] = 0; /* scid len */

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_parse (ctx, buf, buf + sizeof (buf)) == NGX_OK,
		"unknown version is accepted without SNI");
	check_str (&ctx->version_str, "1a2a2a2a", "version variable");
	check_str (&ctx->dcid, "aaaaaaaaaaaaaaaa", "dcid variable");
	check (ctx->host.len == 0, "no SNI for the unknown version");

	/* a version-negotiation packet */
	ngx_memset (buf, 0, sizeof (buf));
	buf[0] = 0xc0;
	buf[5] = 8;
	ngx_memset (buf + 6, 0x11, 8);

	ctx = fresh_ctx ();
	check (ngx_stream_quic_preread_parse (ctx, buf, buf + sizeof (buf)) == NGX_OK,
		"version negotiation is accepted");
	check_str (&ctx->version_str, "00000000", "version variable");
	check_str (&ctx->dcid, "1111111111111111", "dcid variable");
}

/*
 * U7: ClientHello reassembly buffer mechanics: out-of-order chunks,
 * overlapping chunks, the size limit
 */
static void
u7_add_chunk(void) {
	static u_char buf[QP_HELLO_MAX];
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("U7: add_chunk limits\n");

	ngx_memset (buf, 0x55, sizeof (buf));
	ctx = fresh_ctx ();

	check (ngx_stream_quic_preread_add_chunk (ctx, 32, buf, 16) == NGX_OK && ctx->hello != NULL && ctx->hello_len == 0,
		"a future chunk is placed without advancing the prefix");

	check (ngx_stream_quic_preread_add_chunk (ctx, 0, buf, 16) == NGX_OK && ctx->hello_len == 16,
		"the first chunk starts the prefix");

	check (ngx_stream_quic_preread_add_chunk (ctx, 16, buf, 32) == NGX_OK && ctx->hello_len == 48,
		"the chunk closing a gap advances the prefix");

	check (ngx_stream_quic_preread_add_chunk (ctx, 40, buf, 32) == NGX_OK && ctx->hello_len == 72,
		"an overlapping chunk is idempotent");

	check (ngx_stream_quic_preread_add_chunk (ctx, QP_HELLO_MAX, buf, 1) == NGX_DECLINED,
		"a chunk at the limit boundary is declined");

	check (ngx_stream_quic_preread_add_chunk (ctx, QP_HELLO_MAX - 8, buf, 16) == NGX_DECLINED,
		"a chunk beyond the limit is declined");

	check (ngx_stream_quic_preread_add_chunk (ctx, QP_HELLO_MAX - 8, buf, 8) == NGX_OK,
		"a chunk filling the buffer is accepted");
}

/*
 * U8: an Encrypted Client Hello (ECH): the real server name is
 * sealed inside the encrypted inner hello; the outer hello carries
 * the encrypted_client_hello extension and no server_name.  The
 * module must decrypt the Initial, walk the extensions, skip the
 * unknown one and finish with an empty SNI.
 *
 * The fixture is a genuine, decryptable QUIC v1 Initial built by
 * tests/tools/mk_ech_initial.c.  The hello_len and dcid checks are
 * what distinguish "the ECH hello was parsed" from "the decryption
 * silently failed": both leave the SNI empty, but only the former
 * reassembles the ClientHello.
 */
static void
u8_ech_clienthello(void) {
	size_t len;
	u_char *d;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("U8: ECH client hello\n");

	d = load_fixture ("ech-initial-1.bin", &len);
	if (d == NULL) {
		fails++;
		printf ("  FAIL fixture ech-initial-1.bin is missing\n");
		return;
	}

	ctx = fresh_ctx ();

	check (len == 1200, "datagram is 1200 bytes");
	check (ngx_stream_quic_preread_parse (ctx, d, d + len) == NGX_OK,
		"parse returns NGX_OK in one shot");
	check (ctx->hello_len == 181,
		"the ECH ClientHello was decrypted and reassembled");
	check (ctx->hello != NULL && ctx->hello[0] == 1,
		"the payload starts with a client_hello");
	check_str (&ctx->host, "", "SNI is empty");
	check_str (&ctx->alpn, "", "ALPN is empty");
	check_str (&ctx->version_str, "v1", "version");
	check_str (&ctx->dcid, "6563683074657374", "dcid");
	check (ctx->hello_done == 1, "hello_done is set");

	free (d);
}

int main(void) {
	u1_read_varint ();
	u2_derive_keys ();
	u3_single_datagram ();
	u4_split_hello ();
	u5_foreign_datagrams ();
	u6_error_paths ();
	u7_add_chunk ();
	u8_ech_clienthello ();

	printf ("\nunits: %d checks, %d failed\n", checks, fails);

	return fails? 1: 0;
}
