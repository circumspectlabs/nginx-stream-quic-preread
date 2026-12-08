
/*
 * An Encrypted Client Hello: the outer hello carries the
 * encrypted_client_hello extension and no server_name at all; the
 * Initial still decrypts, parsing survives, and the SNI stays empty.
 */
void test_ech (void);
