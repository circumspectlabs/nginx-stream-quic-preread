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
   preread phase. The QUIC long packet header (version, DCID, SCID)
   is parsed in the clear.
2. For QUIC v1 Initial packets, the initial packet protection keys
   are derived from the DCID (RFC 9001, section 5), header protection
   is removed and the payload is decrypted with AES-128-GCM.
3. The TLS ClientHello carried in CRYPTO frames is parsed with the
   same state machine as `ssl_preread`, and the SNI, ALPN, the QUIC
   version and both connection IDs are stored in the module context.
4. The datagram is then handed to the upstream by the stream proxy
   module, unmodified — the module never writes to the datagram and
   never terminates QUIC.

When the ClientHello does not fit into a single datagram (large
ClientHellos are split across several Initial packets by the client),
the module asks the preread phase for more data. The continuation is
reassembled from the Initial packets of the following datagrams, which
the preread phase machinery peeks from the listening socket. Only
datagrams that look like a continuation of the same connection — the
same QUIC version and the same destination connection ID — are used;
datagrams of other clients that happen to be peeked are ignored and
still reach their own sessions normally.

## Variables

| Variable | Description |
| --- | --- |
| `$quic_preread_server_name` | The server name (SNI) requested by the client. |
| `$quic_preread_alpn_protocols` | The list of ALPN protocols offered by the client, comma-separated. |
| `$quic_preread_version` | The QUIC version: `v1` for QUIC v1, otherwise 8 hex digits, e.g. `1a2a2a2a`. |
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
OpenSSL 3.0).

Static:

```sh
./configure --with-stream --add-module=/path/to/nginx-stream-quic-preread
make && make install
```

Dynamic:

```sh
./configure --with-stream \
    --add-dynamic-module=/path/to/nginx-stream-quic-preread
make modules
```

```nginx
load_module /path/to/objs/ngx_stream_quic_preread_module.so;
```

## Testing

The end-to-end suite runs against a real HTTP/3 topology inside a
Linux container: a stream server with `quic_preread on` proxies by SNI
to three HTTP/3 backends, and an HTTP/3 client (aioquic) checks the
routing, the variables, concurrency and the error paths.

```sh
docker run -d --name nginx-quic-testing \
    -v /path/to/nginx-stream-quic-preread:/data \
    ubuntu:noble sleep infinity

docker exec nginx-quic-testing sh /data/tests/run.sh
```

Inside the container the script builds nginx from `/root/src/nginx`
(configured with `--add-module=/data`), generates certificates and
runs the suite. The wheels for aioquic are expected in
`tests/_wheels/` if the container has no access to PyPI; a client
working from the host can populate it with:

```sh
python3 -m pip download --dest tests/_wheels \
    --platform manylinux2014_aarch64 --python-version 3.12 \
    --only-binary=:all: aioquic
```

`tests/quic_sniff.py` (a UDP sniffer proxy that saves the first
datagram of every client) and `tests/quic_decode.py` (an independent
decoder of a captured Initial datagram, printing the ClientHello
structure) are kept as development aids for debugging the parser.

## Notes and limitations

- Only QUIC v1 is decrypted (the only version nginx itself supports).
  Datagrams with other versions are recognized, their version, DCID
  and SCID are exposed, but no SNI can be extracted; they are routed
  by the default branch.
- The ClientHello is reassembled only while the session is in the
  preread phase, bounded by `preread_timeout` (30 seconds by default).
  On timeout the session is closed, as with any preread timeout, so a
  low value such as `preread_timeout 1s;` is recommended on servers
  with `quic_preread on`.
- When the ClientHello fits into the first datagram, as with most
  browsers, the session proceeds without any delay and the first
  datagram is proxied as usual. When it does not, the first datagram
  is not proxied once the reassembly starts: the preread buffer is
  reset by the preread machinery after the peek, and the client
  retransmits the Initial flight (RFC 9002, section 6.2), by which the
  connection completes with roughly one extra client PTO.
- The module parses untrusted data with full bounds checking and
  treats every inconsistency as a stop condition. The initial packet
  protection is derived from public constants and the on-path visible
  connection ID, so decrypting Initial packets exposes nothing that is
  not already known to an on-path observer.

## License

BSD 2-Clause, see [LICENSE](LICENSE).
