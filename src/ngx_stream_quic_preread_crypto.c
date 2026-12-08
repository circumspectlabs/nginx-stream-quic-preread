
/*
 * Initial packet protection of the quic_preread module: HKDF-based
 * key derivation, header protection and AEAD decryption,
 * RFC 9001, sections 5, 5.4.
 */

#include "ngx_stream_quic_preread.h"

#include <openssl/evp.h>
#include <openssl/kdf.h>

/* HKDF labels, RFC 9001, sections 5.1, 5.2; the labels include the
 * "tls13 " prefix of the HkdfLabel structure on purpose */
#define QP_LABEL_CLIENT_IN "tls13 client in"
#define QP_LABEL_QUIC_KEY "tls13 quic key"
#define QP_LABEL_QUIC_IV "tls13 quic iv"
#define QP_LABEL_QUIC_HP "tls13 quic hp"

/* QUIC v1 initial secrets salt, RFC 9001, section 5.2 */
const u_char qp_v1_salt[20] = {
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
};

ngx_int_t
ngx_stream_quic_preread_derive_keys(ngx_stream_quic_preread_ctx_t *ctx) {
	u_char is[QP_SHA256_LEN];
	u_char secret[QP_SHA256_LEN];
	size_t is_len;

	/*
	 * QUIC v1 initial secrets, RFC 9001, sections 5.1, 5.2: the
	 * initial secret is extracted from the DCID with the initial
	 * salt (HKDF works with any supported DCID length, including
	 * zero, although a client Initial carries at least 8 bytes,
	 * RFC 9000, section 7.2), then expanded into the client
	 * secret, and that into the key, iv and hp keys.
	 */

	is_len = QP_SHA256_LEN;

	if (ngx_stream_quic_preread_hkdf_extract (is, &is_len, ctx->dcid_data,
		ctx->dcid_len, qp_v1_salt, sizeof (qp_v1_salt), ctx->log)
		!= NGX_OK)
	{
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_hkdf_expand (secret, QP_SHA256_LEN, is, is_len,
		QP_LABEL_CLIENT_IN, ctx->log)
		!= NGX_OK)
	{
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_hkdf_expand (ctx->key, QP_KEY_LEN, secret,
		QP_SHA256_LEN, QP_LABEL_QUIC_KEY, ctx->log)
		!= NGX_OK)
	{
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_hkdf_expand (ctx->iv, QP_IV_LEN, secret,
		QP_SHA256_LEN, QP_LABEL_QUIC_IV, ctx->log)
		!= NGX_OK)
	{
		return NGX_ERROR;
	}

	if (ngx_stream_quic_preread_hkdf_expand (ctx->hp, QP_KEY_LEN, secret,
		QP_SHA256_LEN, QP_LABEL_QUIC_HP, ctx->log)
		!= NGX_OK)
	{
		return NGX_ERROR;
	}

	ctx->keys_ready = 1;

	return NGX_OK;
}

ngx_int_t
ngx_stream_quic_preread_hkdf_extract(u_char *out, size_t *out_len,
	const u_char *ikm, size_t ikm_len, const u_char *salt, size_t salt_len,
	ngx_log_t *log) {
	EVP_PKEY_CTX *pctx;

	pctx = EVP_PKEY_CTX_new_id (EVP_PKEY_HKDF, NULL);
	if (pctx == NULL) {
		goto failed;
	}

	if (EVP_PKEY_derive_init (pctx) <= 0
		|| EVP_PKEY_CTX_hkdf_mode (pctx, EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) <= 0
		|| EVP_PKEY_CTX_set_hkdf_md (pctx, EVP_sha256 ()) <= 0
		|| EVP_PKEY_CTX_set1_hkdf_salt (pctx, salt, salt_len) <= 0
		|| EVP_PKEY_CTX_set1_hkdf_key (pctx, ikm, ikm_len) <= 0
		|| EVP_PKEY_derive (pctx, out, out_len) <= 0)
	{
		goto failed;
	}

	EVP_PKEY_CTX_free (pctx);

	return NGX_OK;

failed:

	if (pctx) {
		EVP_PKEY_CTX_free (pctx);
	}

	ngx_log_error (NGX_LOG_ERR, log, 0, "quic preread: HKDF extract failed");

	return NGX_ERROR;
}

ngx_int_t
ngx_stream_quic_preread_hkdf_expand(u_char *out, size_t out_len,
	const u_char *prk, size_t prk_len, const char *label, ngx_log_t *log) {
	u_char info[32];
	size_t label_len, info_len;
	EVP_PKEY_CTX *pctx;

	/* HKDF-Expand-Label, RFC 8446, section 7.1 */

	label_len = ngx_strlen (label);
	info_len = 2 + 1 + label_len + 1;

	info[0] = 0;
	info[1] = (u_char)out_len;
	info[2] = (u_char)label_len;
	ngx_memcpy (info + 3, label, label_len);
	info[3 + label_len] = 0;

	pctx = EVP_PKEY_CTX_new_id (EVP_PKEY_HKDF, NULL);
	if (pctx == NULL) {
		goto failed;
	}

	if (EVP_PKEY_derive_init (pctx) <= 0
		|| EVP_PKEY_CTX_hkdf_mode (pctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) <= 0
		|| EVP_PKEY_CTX_set_hkdf_md (pctx, EVP_sha256 ()) <= 0
		|| EVP_PKEY_CTX_set1_hkdf_key (pctx, prk, prk_len) <= 0
		|| EVP_PKEY_CTX_add1_hkdf_info (pctx, info, info_len) <= 0
		|| EVP_PKEY_derive (pctx, out, &out_len) <= 0)
	{
		goto failed;
	}

	EVP_PKEY_CTX_free (pctx);

	return NGX_OK;

failed:

	if (pctx) {
		EVP_PKEY_CTX_free (pctx);
	}

	ngx_log_error (NGX_LOG_ERR, log, 0, "quic preread: HKDF expand failed");

	return NGX_ERROR;
}

ngx_int_t
ngx_stream_quic_preread_hp_mask(u_char *mask, const u_char *hp, const u_char *sample,
	ngx_log_t *log) {
	EVP_CIPHER_CTX *ctx;
	int len;

	/* AES-based header protection, RFC 9001, section 5.4.3 */

	ctx = EVP_CIPHER_CTX_new ();
	if (ctx == NULL) {
		goto failed;
	}

	if (EVP_EncryptInit_ex (ctx, EVP_aes_128_ecb (), NULL, hp, NULL) != 1
		|| EVP_CIPHER_CTX_set_padding (ctx, 0) != 1
		|| EVP_EncryptUpdate (ctx, mask, &len, sample, QP_HP_SAMPLE_LEN) != 1
		|| len != QP_HP_SAMPLE_LEN)
	{
		goto failed;
	}

	EVP_CIPHER_CTX_free (ctx);

	return NGX_OK;

failed:

	if (ctx) {
		EVP_CIPHER_CTX_free (ctx);
	}

	ngx_log_error (NGX_LOG_ERR, log, 0, "quic preread: header protection failed");

	return NGX_ERROR;
}

ngx_int_t
ngx_stream_quic_preread_gcm_open(const u_char *key, const u_char *nonce,
	const u_char *ad, size_t ad_len, const u_char *in, size_t in_len,
	const u_char *tag, u_char *out, ngx_log_t *log) {
	EVP_CIPHER_CTX *ctx;
	u_char scratch[EVP_MAX_BLOCK_LENGTH];
	int len;

	/*
	 * AEAD_AES_128_GCM, RFC 9001, section 5.3.  A failing tag is an
	 * expected rejection of an untrusted datagram, so the failure is
	 * reported to the caller, which logs it at debug level, instead
	 * of flooding the error log from here.
	 */

	ctx = EVP_CIPHER_CTX_new ();
	if (ctx == NULL) {
		goto failed;
	}

	if (EVP_DecryptInit_ex (ctx, EVP_aes_128_gcm (), NULL, NULL, NULL) != 1
		|| EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_AEAD_SET_IVLEN, QP_IV_LEN, NULL) != 1
		|| EVP_DecryptInit_ex (ctx, NULL, NULL, key, nonce) != 1
		|| EVP_DecryptUpdate (ctx, NULL, &len, ad, ad_len) != 1
		|| EVP_DecryptUpdate (ctx, out, &len, in, in_len) != 1
		|| EVP_CIPHER_CTX_ctrl (ctx, EVP_CTRL_GCM_SET_TAG, QP_TAG_LEN, (void *)tag) != 1
		|| EVP_DecryptFinal_ex (ctx, scratch, &len) != 1)
	{
		goto failed;
	}

	EVP_CIPHER_CTX_free (ctx);

	return NGX_OK;

failed:

	if (ctx) {
		EVP_CIPHER_CTX_free (ctx);
	}

	(void)log;

	return NGX_ERROR;
}
