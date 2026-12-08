#ifndef NGX_QUIC_PREREAD_HELLO_H
#define NGX_QUIC_PREREAD_HELLO_H

#include <stddef.h>
#include <stdint.h>

/* Input: contiguous TLS handshake bytes from QUIC CRYPTO, no TLS record. */
#define QPR_HELLO_OK      0
#define QPR_HELLO_AGAIN   1
#define QPR_HELLO_BAD    -1

typedef struct {
    const uint8_t *sni;
    size_t sni_len;
    const uint8_t *alpn;      /* TLS ProtocolNameList, without its uint16 length */
    size_t alpn_len;
} qpr_hello_t;

/* Bounded offset reassembly. seen has limit zero-initialized bytes.
 * Returns -1 for conflicting overlaps or invalid range. */
int qpr_collect(uint8_t *crypto, uint8_t *seen, size_t limit,
    size_t *contiguous, uint64_t offset, const uint8_t *data, size_t len);

/* OK once complete SNI and ALPN are available, or a full hello with SNI.
 * Only complete, validated routing extensions are published. */
int qpr_parse_hello(const uint8_t *data, size_t len, size_t limit,
    qpr_hello_t *out);

#endif
