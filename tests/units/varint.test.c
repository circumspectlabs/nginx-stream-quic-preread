
/*
 * see varint.test.h
 */

#include "support.h"

static const struct {
	u_char bytes[8];
	size_t n;
	uint64_t want;
} vectors[] = {
	{ { 0x19 }, 1, 25 },
	{ { 0x7b, 0x6d }, 2, 15213 },
	{ { 0x9d, 0x31, 0x20, 0x3f }, 4, 0x1d31203fULL },
	{ { 0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c }, 8,
		151288809941952652ULL },
};

void
test_varint (void) {
	u_char buf[8];
	uint64_t got;
	size_t i;

	printf ("varint: RFC 9000 section 16\n");

	for (i = 0; i < sizeof (vectors) / sizeof (vectors[0]); i++) {
		memcpy (buf, vectors[i].bytes, vectors[i].n);
		check (ngx_stream_quic_preread_read_varint (buf, buf + vectors[i].n,
			&got)
				== buf + vectors[i].n
			&& got == vectors[i].want,
			"golden vector decodes");
	}

	memcpy (buf, vectors[1].bytes, 2);
	check (ngx_stream_quic_preread_read_varint (buf, buf + 1, &got) == NULL,
		"truncated 2-byte integer");

	memcpy (buf, vectors[3].bytes, 8);
	check (ngx_stream_quic_preread_read_varint (buf, buf + 5, &got) == NULL,
		"truncated 8-byte integer");

	check (ngx_stream_quic_preread_read_varint (buf, buf, &got) == NULL,
		"empty input");
}
