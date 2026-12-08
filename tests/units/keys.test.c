
/*
 * see keys.test.h
 */

#include "support.h"

void
test_keys (void) {
	/* the A.1 test vector, RFC 9001, Appendix A.1 */
	static const char *cid_hex = "8394c8f03e515708";
	static const char *initial_secret_hex
		= "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44";
	static const char *client_secret_hex
		= "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea";
	static const char *key_hex = "1f369613dd76d5467730efcbe3b1a22d";
	static const char *iv_hex = "fa044b2f42a3fd3b46fb255c";
	static const char *hp_hex = "9f50449e04a0e810283a1e9933adedd2";

	u_char cid[8], want[32], out[32];
	ngx_stream_quic_preread_ctx_t *ctx;
	size_t is_len;

	printf ("keys: RFC 9001 A.1 test vector\n");

	unhex (cid_hex, cid);

	/* the labels carry the tls13 prefix of the HkdfLabel structure */
	is_len = sizeof (out);
	check (ngx_stream_quic_preread_hkdf_extract (out, &is_len, cid, sizeof (cid),
		qp_v1_salt, 20, NULL)
		== NGX_OK
		&& is_len == 32,
		"HKDF-Extract over the DCID");

	unhex (initial_secret_hex, want);
	check (memcmp (out, want, 32) == 0, "initial secret matches");

	check (ngx_stream_quic_preread_hkdf_expand (out, 32, want, 32,
		"tls13 client in", NULL)
		== NGX_OK,
		"client secret expansion");

	unhex (client_secret_hex, want);
	check (memcmp (out, want, 32) == 0, "client secret matches");

	/* derive_keys() must produce the same values */
	ctx = fresh_ctx ();
	memcpy (ctx->dcid_data, cid, sizeof (cid));
	ctx->dcid_len = sizeof (cid);

	check (ngx_stream_quic_preread_derive_keys (ctx) == NGX_OK,
		"derive_keys returns NGX_OK");

	unhex (key_hex, want);
	check (memcmp (ctx->key, want, 16) == 0, "client key matches");

	unhex (iv_hex, want);
	check (memcmp (ctx->iv, want, 12) == 0, "client IV matches");

	unhex (hp_hex, want);
	check (memcmp (ctx->hp, want, 16) == 0, "client HP matches");

	check (ctx->keys_ready == 1, "keys_ready is set");
}
