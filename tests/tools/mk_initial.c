/*
 * A QUIC v1 Initial datagram generator for the e2e tests: writes one
 * crafted datagram to stdout, so the scenarios real clients do not
 * produce on demand can be driven through a real nginx.  The packet
 * builders come from the unit support, the same independent OpenSSL
 * implementation the unit tests use.
 *
 *     cc -I tests/units/stub -I src -I tests/units \
 *         -o mk_initial tests/tools/mk_initial.c tests/units/support.c \
 *         -lcrypto
 *     ./mk_initial <variant> > /dev/udp/127.0.0.1/443
 *
 * Variants, all with SNI foo.test and ALPN h3 unless noted:
 *
 *   coalesced    two coalesced Initial packets in one datagram, the
 *                ClientHello split across them
 *   ack          an ACK frame before the CRYPTO frame
 *   nonminimal   PADDING/PING/ACK/CRYPTO in non-minimal varint
 *                encodings, the CRYPTO offset non-minimal too
 *   handshake    a lone Handshake packet, no Initial at all: the
 *                module must decline it (no identity, no SNI)
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "support.h"

static void
put_frame (u_char *p, size_t *len, uint64_t ftype, uint64_t off,
	uint64_t flen, const u_char *stream) {
	u_char *q = p + *len;

	/* frame type and offset as one-byte varints: every value below
	 * is under 0x40, so the minimal encodings fit; the nonminimal
	 * variant writes the two-byte forms by hand */
	*q++ = (u_char)ftype;
	*q++ = (u_char)off;

	if (flen < 0x40) {
		*q++ = (u_char)flen;

	} else {
		*q++ = (u_char)(0x40 | (flen >> 8));
		*q++ = (u_char)(flen & 0xff);
	}

	memcpy (q, stream + off, flen);
	q += flen;

	*len = q - p;
}

int
main (int argc, char **argv) {
	u_char stream[512], pkt[2][1200], payload[600];
	size_t hello_len, half, n[2], plen;
	const char *variant;

	if (argc != 2) {
		fprintf (stderr, "usage: %s <coalesced|ack|nonminimal|handshake>\n",
			argv[0]);
		return 2;
	}

	variant = argv[1];

	if (strcmp (variant, "handshake") == 0) {
		/* a lone Handshake packet: declined, no identity */
		n[0] = build_handshake_packet (pkt[0]);

		if (fwrite (pkt[0], 1, n[0], stdout) != n[0]) {
			perror ("fwrite");
			return 1;
		}

		return 0;
	}

	hello_len = build_sni_pair (stream, &half, "foo.test");

	if (strcmp (variant, "coalesced") == 0) {
		/*
		 * Two coalesced Initial packets in one 1200-byte datagram,
		 * the ClientHello split across them, as a client may do
		 * when the hello grows: this is the within-datagram
		 * coalescing case, the one the accepted design supports.
		 */
		plen = 0;
		put_frame (payload, &plen, QP_FT_CRYPTO, 0, half, stream);

		if (build_initial_payload (pkt[0], &n[0], 8, 0, 1, payload, plen, 600)
			!= 0)
		{
			return 1;
		}

		plen = 0;
		put_frame (payload, &plen, QP_FT_CRYPTO, half, hello_len - half,
			stream);

		if (build_initial_payload (pkt[1], &n[1], 8, 1, 1, payload, plen, 600)
			!= 0)
		{
			return 1;
		}

		if (fwrite (pkt[0], 1, n[0], stdout) != n[0]
			|| fwrite (pkt[1], 1, n[1], stdout) != n[1])
		{
			perror ("fwrite");
			return 1;
		}

		return 0;
	}

	if (strcmp (variant, "ack") == 0) {
		/* an ACK frame (largest 0, delay 0, no ranges) before CRYPTO */
		plen = 0;
		payload[plen++] = QP_FT_ACK;
		payload[plen++] = 0; /* largest acknowledged */
		payload[plen++] = 0; /* ack delay */
		payload[plen++] = 0; /* 0 additional ranges */
		payload[plen++] = 0; /* first ack range */
		put_frame (payload, &plen, QP_FT_CRYPTO, 0, hello_len, stream);

	} else if (strcmp (variant, "nonminimal") == 0) {
		/*
		 * PADDING, PING, ACK and CRYPTO in their non-minimal
		 * two-byte varint encodings, the CRYPTO offset too:
		 * RFC 9000, sections 12.4, 16.
		 */
		plen = 0;
		payload[plen++] = 0x40;
		payload[plen++] = QP_FT_PADDING;
		payload[plen++] = 0x40;
		payload[plen++] = QP_FT_PING;
		payload[plen++] = 0x40;
		payload[plen++] = QP_FT_ACK;
		payload[plen++] = 0; /* largest acknowledged */
		payload[plen++] = 0; /* ack delay */
		payload[plen++] = 0; /* 0 additional ranges */
		payload[plen++] = 0; /* first ack range */
		payload[plen++] = 0x40;
		payload[plen++] = QP_FT_CRYPTO;
		payload[plen++] = 0x40;
		payload[plen++] = 0; /* offset 0, non-minimal */

		if (hello_len < 0x40) {
			payload[plen++] = (u_char)hello_len;

		} else {
			payload[plen++] = (u_char)(0x40 | (hello_len >> 8));
			payload[plen++] = (u_char)(hello_len & 0xff);
		}

		memcpy (payload + plen, stream, hello_len);
		plen += hello_len;

	} else {
		fprintf (stderr, "unknown variant: %s\n", variant);
		return 2;
	}

	if (build_initial_payload (pkt[0], &n[0], 8, 0, 1, payload, plen, 1200)
		!= 0)
	{
		return 1;
	}

	if (fwrite (pkt[0], 1, n[0], stdout) != n[0]) {
		perror ("fwrite");
		return 1;
	}

	return 0;
}
