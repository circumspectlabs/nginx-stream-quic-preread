
/*
 * RFC 9001, Appendix A.1 initial key derivation: HKDF-Extract over
 * the DCID and the labeled expansions must reproduce the published
 * initial secret, client secret, key, IV and header-protection key
 * for DCID 8394c8f03e515708.
 */
void test_keys (void);
