
/*
 * The unit test aggregator: it pulls in every *.test.h suite and runs
 * them in order; the implementation of each suite lives in the
 * matching *.test.c file.
 */

#include <stdio.h>

#include "support.h"

#include "varint.test.h"
#include "keys.test.h"
#include "packet.test.h"
#include "hello.test.h"
#include "ech.test.h"

int
main (void) {
	test_varint ();
	test_keys ();
	test_rfc_packet ();
	test_real_fixtures ();
	test_coalesced ();
	test_ack_first ();
	test_short_dcid ();
	test_malformed ();
	test_versions ();
	test_decode_pn ();
	test_repeated_walk ();
	test_out_of_order_pn ();
	test_duplicate_packets ();
	test_overlap_fragments ();
	test_non_initial_first ();
	test_invalid_tag ();
	test_nonminimal_frames ();
	test_anchor_poisoning ();
	test_malformed_frames ();
	test_ack_variants ();
	test_frame_atomicity ();
	test_short_protected ();
	test_out_of_window ();
	test_pn_reference ();
	test_split_chunks ();
	test_out_of_order ();
	test_incomplete_header ();
	test_no_sni ();
	test_multi_alpn ();
	test_sni_before_alpn ();
	test_oversized_hello ();
	test_alpn_edges ();
	test_truncated_fields ();
	test_hello_limit ();
	test_empty_sni ();
	test_ext_bounds ();
	test_alpn_atomic ();
	test_buffer_limits ();
	test_ech ();

	printf ("\nunits: %d checks, %d failed\n", qp_checks, qp_fails);

	return qp_fails ? 1 : 0;
}
