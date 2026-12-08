
/*
 * see ech.test.h
 */

#include "support.h"

void
test_ech (void) {
	size_t len;
	u_char *d;
	ngx_stream_quic_preread_ctx_t *ctx;

	printf ("ech: an Encrypted Client Hello\n");

	/* built by tests/tools/mk_ech_initial.c; the same command
	 * regenerates it byte for byte */
	d = load_fixture ("ech-initial-1.bin", &len);
	if (d == NULL) {
		qp_fails++;
		printf ("  FAIL fixture ech-initial-1.bin is missing\n");
		return;
	}

	ctx = fresh_ctx ();

	check (len == 1200, "datagram is 1200 bytes");
	check (ngx_stream_quic_preread_walk (ctx, d, d + len) == NGX_OK,
		"the ECH Initial walks in one shot");
	check (ctx->hello_len == 181,
		"the ECH ClientHello was decrypted and reassembled");
	check (ctx->hello != NULL && ctx->hello[0] == 1,
		"the payload starts with a client_hello");
	check_str (&ctx->host, "", "SNI is empty");
	check_str (&ctx->alpn, "", "ALPN is empty");
	check_str (&ctx->version_str, "v1", "version");
	check_str (&ctx->dcid, "6563683074657374", "dcid");
	check (ctx->hello_done == 1, "hello_done is set");
	check (ngx_stream_quic_preread_result (ctx) == NGX_OK,
		"result: done, no SNI can come");

	free (d);
}
