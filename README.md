# nginx-stream-quic-preread

The `quic_preread` module for the nginx stream core: it extracts data
from the QUIC handshake of a UDP connection — the TLS SNI and ALPN
carried in the QUIC v1 Initial packet — and exposes it as stream
variables, while the QUIC connection itself is proxied to the upstream
untouched.

It is the QUIC counterpart of the stock
[ngx_stream_ssl_preread_module](https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html):
`ssl_preread` recognizes a TLS ClientHello at the start of a TCP
connection without terminating TLS; `quic_preread` recognizes a QUIC
Initial packet at the start of a UDP session without terminating
QUIC. As with `ssl_preread`, this enables routing (and logging) of
encrypted connections by data that is otherwise encrypted end to end,
in particular by SNI, before any proxying decision is made.

## How it works

1. The first datagram of a UDP stream session is inspected in the
   preread phase. Every QUIC packet in it is considered — a datagram
   may carry several coalesced packets (RFC 9000, section 12.2), and
   the long packet header (version, DCID, SCID) is parsed in the
   clear. Handshake and 0-RTT packets are skipped by their length
   field; unsupported versions are never interpreted with v1 salts,
   packet types or crypto labels.
2. For QUIC v1 Initial packets, the initial packet protection keys
   are derived from the DCID (RFC 9001, section 5), header protection
   is removed and the payload is decrypted with AES-128-GCM. The
   truncated packet number is reconstructed from the largest packet
   number processed so far (RFC 9000, A.2); packets arriving out of
   order are processed, and processing is idempotent — a packet seen
   again decrypts to the same bytes and its CRYPTO data is verified
   against what is stored — so duplicates are harmless.
3. The TLS ClientHello carried in CRYPTO frames is parsed with the
   same state machine as `ssl_preread`; PADDING, PING, ACK, ACK_ECN
   and CRYPTO frames are walked (frame types decoded as QUIC
   variable-length integers, non-minimal encodings accepted), and
   CRYPTO chunks are placed by their stream offset, so fragmented
   and out-of-order frames reassemble correctly. Frame processing
   is atomic per packet: chunks are staged and validated first, and
   a packet rejected because of a malformed supported frame or a
   conflicting overlap contributes nothing. Overlapping
   retransmissions must be identical and conflicting data is
   rejected. The SNI, ALPN, the QUIC version and both connection
   IDs are stored in the module context.
4. The datagram is then handed to the upstream by the stream proxy
   module, unmodified — the module never writes to the datagram and
   never terminates QUIC.

The preread completes on the first datagram: a ClientHello complete
in it — as curl and the browsers send it — yields the SNI and the
full ALPN list. A ClientHello that does not fit in one datagram
leaves the server name empty and routes by the default branch; the
connection itself stays fully transparent. Waiting for continuation
datagrams cannot be combined with transparent UDP forwarding in the
stock preread architecture: where nginx peeks (Linux with
EPOLLRDHUP, kqueue), the peeking preread clears the buffer on
completion — harmless for TCP, where the bytes stay in the socket,
but for a UDP session the first datagram was consumed by recvmsg()
at session creation and exists only in that buffer, so it would be
discarded and an empty datagram forwarded instead; where nginx
receives into the buffer (select, poll), every datagram arriving
during the wait would be forwarded merged into one. The module
therefore never waits, and every datagram of every connection —
first to last — is forwarded upstream individually, byte-identical,
in order (verified end-to-end by tests/e2e/07).

## Variables

| Variable | Description |
| --- | --- |
| `$quic_preread_server_name` | The server name (SNI) requested by the client. |
| `$quic_preread_alpn_protocols` | The list of ALPN protocols offered by the client, comma-separated. |
| `$quic_preread_version` | `v1` when the datagram carried a QUIC v1 Initial; unset otherwise. |
| `$quic_preread_dcid` | The destination connection ID, as a hex string. |
| `$quic_preread_scid` | The source connection ID, as a hex string. |

The variables are set once the first datagram is parsed; if the module
declines the datagram (not a QUIC long header packet), they are not
found. On the SNI-based selection of a virtual server, the module
behaves like `ssl_preread`: the session switches to the server whose
`server_name` matches the extracted SNI, if there is one.

## Configuration example

```nginx
stream {
    log_format quic '$remote_addr v=$quic_preread_version'
                    ' sni=$quic_preread_server_name'
                    ' alpn=$quic_preread_alpn_protocols'
                    ' dcid=$quic_preread_dcid scid=$quic_preread_scid';

    map $quic_preread_server_name $backend {
        app.example.com   10.0.0.1:443;
        cdn.example.com   10.0.0.2:443;
        default           10.0.0.3:443;
    }

    server {
        listen 443 udp;
        quic_preread on;
        proxy_pass $backend;
        access_log /var/log/nginx/quic-access.log quic;
    }
}
```

The upstreams are QUIC-capable servers (their own HTTP/3 endpoints).
The stream proxy relays datagrams in both directions, so the
handshake, encryption and the whole connection stay between the client
and the upstream.

## Directive

### quic_preread

```
Syntax:  quic_preread on | off;
Default: quic_preread off;
Context: stream, server
```

Enables parsing of the first datagram of UDP sessions in the preread
phase. TCP connections are ignored by the module, so `quic_preread`
and `ssl_preread` can be enabled in the same server if it listens on
both TCP and UDP.

## Building

The module needs libcrypto (OpenSSL 1.1.1 or newer, tested with
OpenSSL 3.0). The sources are split by area, with an internal header
shared by all of them:

```
src/ngx_stream_quic_preread.h           internal interface: the context and the shared functions
src/ngx_stream_quic_preread_module.c    nginx module boilerplate, the preread handler, variables
src/ngx_stream_quic_preread_packet.c    long header parsing, coalesced packets, frame walk
src/ngx_stream_quic_preread_hello.c     the CRYPTO reassembly and the ClientHello state machine
src/ngx_stream_quic_preread_crypto.c    HKDF key derivation, header protection, AEAD
```

Static:

```sh
./configure \
    --with-stream \
    --add-module=/path/to/nginx-stream-quic-preread
make
make install
```

Dynamic:

```sh
./configure \
    --with-stream \
    --add-dynamic-module=/path/to/nginx-stream-quic-preread
make modules
```

```nginx
load_module /path/to/objs/ngx_stream_quic_preread_module.so;
```

## Testing

The test suite runs inside a Linux container: unit tests over the
parsing and crypto core as a plain C binary, and end-to-end tests
with `curl --http3-only` against a real HTTP/3 topology. One command
does everything: build the shared module, boot and unboot nginx with
it, run the units, run the e2e scenarios.

```sh
docker run -d -p 8080:80 -p 8443:443 -p 8443:443/udp \
    --name nginx-quic-testing \
    -v $(pwd):/data \
    ubuntu:noble \
        sleep infinity
docker exec -it -w /data nginx-quic-testing apt update -y -qq
docker exec -it -w /data nginx-quic-testing apt install -qq -y make --no-install-recommends

docker exec -i -w /data nginx-quic-testing make prepare # once
docker exec -i -w /data nginx-quic-testing sh test.sh
```

Everything about testing — the layout, the fixtures, how to add a
case, the HTTP/3 curl build — is documented in
[tests/README.md](tests/README.md).

## Notes and limitations

- Only QUIC v1 is decrypted. Datagrams of other versions, and
  datagrams that do not start with a QUIC v1 Initial packet, are
  declined: they establish no identity, the variables stay unset
  and the datagram is proxied by the default branch. No v1 salt,
  packet type or crypto label is ever applied to another version.
- A QUIC v1 Initial establishes the identity only with a DCID of
  8..20 bytes, the Initial-specific rules of RFC 9000, sections 7.2,
  17.2.2 — shorter DCIDs, as in mid-connection or malformed packets,
  are declined; the SCID may be 0..20 bytes.
- Encrypted Client Hello (ECH): the real server name is sealed inside
  the encrypted inner ClientHello, so the module cannot extract it —
  an ECH connection has an empty `$quic_preread_server_name` and falls
  to the default branch. If a deployment carries the ECH public name
  in the outer SNI, that public name is what the module reports.
- The frame walk covers PADDING, PING, ACK, ACK_ECN and CRYPTO, with
  frame types decoded as variable-length integers and ACK frames
  parsed per RFC 9000 section 19.3 (Largest Acknowledged, ACK Delay,
  Range Count, First ACK Range, then the additional Gap/Range pairs,
  plus the ECN counters for ACK_ECN). ACK handling is structural
  skipping, not range-arithmetic validation: the module never acts
  on the acknowledged ranges. Any other frame type stops the walk of
  that packet — its encoding is not known to the module, and frames
  are never skipped by guesswork. Frame processing is atomic per
  packet: a truncated or malformed supported frame, or a conflicting
  CRYPTO overlap, rejects the whole packet, and it contributes
  nothing. A packet with more than 64 data-carrying CRYPTO frames is
  rejected as well — far above anything a real client produces, a
  documented parser limit.
- Parser tolerance, not protocol validation: frame types in
  non-minimal varint encodings — which RFC 9000, section 12.4
  forbids senders from producing — are accepted, since the varint
  decode is unambiguous; the reserved bits of the long header are
  not checked; and an AEAD-verified Initial with an empty payload,
  which an endpoint would reject, is tolerated and simply
  contributes no frames. The module recognizes structure; it is not
  a QUIC endpoint.
- A `host_name` of length zero in the SNI extension rejects the
  ClientHello (RFC 6066, section 3), leaving the server name empty.
- The ALPN variable is a comma-separated list, the representation
  `ssl_preread` uses, published only after the complete ALPN
  extension has parsed: an incomplete or malformed list publishes
  nothing, not a partial list. A protocol identifier containing a
  comma is ambiguous in this representation — an accepted limitation
  of the variable format, shared with `ssl_preread`; the identifier
  bytes themselves are preserved unchanged.
- The ClientHello is extracted from the first datagram alone. A
  ClientHello split across datagrams cannot be collected without
  breaking datagram transparency in the stock preread architecture —
  see "How it works" — so such connections carry the version and
  connection IDs but no server name, and route by the default branch;
  the connection itself is proxied fully transparently. A
  ClientHello truncated after the SNI, but before the ALPN data, is
  the one partial case: the SNI is exposed and used for routing, and
  the ALPN variable stays empty. The reassembly of what one datagram
  carries (including coalesced packets within it) is complete and
  order-independent; its storage is bounded at 16 kBytes for the
  complete handshake message, header included. Whether the
  ClientHello actually exceeds the window is decided by the TLS
  handshake header — a declared body that would exceed it is rejected
  up front — and CRYPTO chunks pointing outside the window are
  ignored (a chunk crossing the boundary keeps its in-window
  portion); TLS extension lengths are validated against the
  handshake body before any allocation, so no field can drive an
  oversized allocation.
- The module parses untrusted data with full bounds checking and
  treats every inconsistency as a stop condition; the unit suite
  runs the malformed-input cases under AddressSanitizer and
  Undefined Behavior Sanitizer, and the fuzzing target drives all
  three parsing surfaces with an allocation bound asserted. 
  Connection identity is committed only after the full structural
  layout of an Initial packet validates — including that its
  protected region can hold the header-protection sample — so a
  malformed or unusably short packet never exposes misleading
  variables. Identity is cleartext long-header information: a
  structurally valid Initial exposes its connection IDs whatever the
  packet protection verifies, since those bytes are visible on the
  wire to any observer.
- Threat model: QUIC v1 Initial keys are publicly derivable from the
  visible DCID and the standard salt, so a verified AEAD tag proves
  integrity under those keys, not that the packet came from the
  client — an in-path attacker who can inject datagrams into the flow
  can produce verified Initial packets with chosen packet numbers and
  CRYPTO content. The module therefore makes no authentication claim
  at the Initial layer: the extracted SNI and ALPN are unauthenticated
  routing hints an attacker can spoof, exactly as they are for TCP
  `ssl_preread` SNI. What the module does guarantee: the packet-number
  reconstruction anchor advances only for AEAD-verified packets (a
  correctness measure, so that a datagram failing verification cannot
  desynchronize the decryption of subsequent legitimate packets),
  conflicting CRYPTO data is never applied, and the datagrams are
  forwarded
  byte-identically regardless of what parsing concluded.
