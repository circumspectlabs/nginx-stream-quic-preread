
/*
 * ClientHello reassembly and parsing: CRYPTO chunks split across
 * frames and arriving out of order, an incomplete handshake header
 * followed by the rest, a hello without SNI, a hello whose SNI is
 * parsed before its ALPN data arrives (the outcome stays open until
 * both are parsed), a multi-protocol ALPN list, the ALPN allocation
 * and representation edges (a 255-byte identifier, a binary
 * identifier containing a comma, a list truncated mid-protocol), a
 * truncated SNI name, a ClientHello too large to reassemble, and
 * the reassembly buffer limits.
 */
void test_split_chunks (void);
void test_out_of_order (void);
void test_incomplete_header (void);
void test_no_sni (void);
void test_multi_alpn (void);
void test_sni_before_alpn (void);
void test_oversized_hello (void);
void test_alpn_edges (void);
void test_truncated_fields (void);
void test_hello_limit (void);
void test_empty_sni (void);
void test_ext_bounds (void);
void test_alpn_atomic (void);
void test_buffer_limits (void);
