
/*
 * Initial packets end to end: the RFC 9001 A.2 example decrypts to
 * SNI example.com; committed real-client fixtures parse; coalesced
 * packets and ACK frames before CRYPTO are handled; frame types are
 * decoded as variable-length integers, non-minimal encodings
 * accepted; the Initial DCID rules (8..20 bytes) are enforced and
 * identity is committed only after the full structural layout of the
 * packet validates; malformed input never reads out of bounds and
 * never poisons state; foreign, non-Initial and unsupported-version
 * datagrams establish no identity; the walk is idempotent under
 * repeated and accumulated invocations; packet numbers are
 * reconstructed per RFC 9000 A.2, bounded by 2^62, arrive 0, 2, 1
 * without loss, and an unauthenticated packet never moves the
 * reconstruction anchor; duplicates and overlapping fragments are
 * safe, conflicting overlaps rejected; an invalid tag fails safely.
 */
void test_rfc_packet (void);
void test_real_fixtures (void);
void test_coalesced (void);
void test_ack_first (void);
void test_short_dcid (void);
void test_malformed (void);
void test_versions (void);
void test_decode_pn (void);
void test_pn_reference (void);
void test_repeated_walk (void);
void test_out_of_order_pn (void);
void test_duplicate_packets (void);
void test_overlap_fragments (void);
void test_non_initial_first (void);
void test_invalid_tag (void);
void test_nonminimal_frames (void);
void test_anchor_poisoning (void);
void test_malformed_frames (void);
void test_ack_variants (void);
void test_frame_atomicity (void);
void test_short_protected (void);
void test_out_of_window (void);
