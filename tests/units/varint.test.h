
/*
 * RFC 9000, section 16 variable-length integers: the golden vectors
 * decode to the exact values, and truncated or empty input is
 * rejected rather than read out of bounds.
 */
void test_varint (void);
