# nginx-stream-quic-preread

Native C stream preread add-on targeting **nginx 1.30+**. No nginx core source patch, third-party QUIC library or QUIC/TLS termination. The nginx source tree is the only required build dependency. The add-on calls the upstream nginx QUIC transport and protection implementations directly; it does not duplicate them. The separately testable helper handles only CRYPTO offset reassembly and TLS ClientHello field extraction.

## Build

Run nginx's `configure` from the exact nginx source tree used by the target executable, including local patches and build options. The add-on needs private QUIC headers, not only installed public headers. The optional `NGINX_SRC_ROOT` environment variable checks that the current configure directory is the intended source tree; no additional include-path configuration is required.

### Dynamic build

```sh
export NGINX_SRC_ROOT=/absolute/path/to/nginx-1.31.10
cd "$NGINX_SRC_ROOT"
./configure --with-compat --with-stream --with-http_v3_module \
    --add-dynamic-module=/absolute/path/to/ngx_stream_quic_preread
make -j"$(nproc)" modules
```

The target nginx **must already have HTTP/3 support compiled in** (`--with-http_v3_module`) and export the native QUIC symbols. No HTTP/3 listener or certificate is necessary. The add-on deliberately leaves nginx symbols undefined in the shared object; they are resolved at `load_module` via nginx's executable and, if applicable, the previously loaded stream module (so the order of load_module is important!). 

> Build hint!
> Do not apply a shared-module link policy that rejects unresolved nginx symbols (`-Wl,-z,defs` or `--no-undefined`). To check the required QUIC symbols in the target executable:
> ```sh
> nm -D --defined-only /path/to/nginx | grep -E ' (ngx_quic_parse_packet|ngx_quic_keys_set_initial_secret|ngx_quic_decrypt|ngx_quic_parse_frame|ngx_quic_keys_cleanup)$'
> ```

All five must be present. If not, rebuild the target with HTTP/3 and exported symbols (on Linux, `-Wl,--export-dynamic` if necessary); the source-root environment variable cannot supply missing runtime symbols. Verify `nginx -t` after loading. Dynamic module compatibility is limited to the exact target build/ABI; this uses private nginx internals.

Don't forget to `load_module` the module.

### Static build

```sh
./configure --with-stream --with-http_v3_module \
    --add-module=/absolute/path/to/ngx_stream_quic_preread
make -j"$(nproc)"
```

No `load_module` directive is needed for the static build.

## Configuration

Example SNI router for QUIC protocol is a kind of ultimate config for this module:

```nginx
stream {
    # Use a resolver that returns the real origin addresses, not this router.
    resolver 1.1.1.1 1.0.0.1 valid=60s;
    resolver_timeout 5s;

    server {
        listen 443 udp reuseport;
        # Optional IPv6 listener:
        # listen [::]:443 udp reuseport;
        quic_preread on;
        quic_preread_buffer_size 16k;
        quic_preread_timeout 5s;

        proxy_buffer_size 64k;
        proxy_requests 0;
        proxy_timeout 10m;
        proxy_next_upstream off;
        proxy_pass $quic_preread_server_name:443;
    }
}
```

The `listen` directive is **udp**, not `quic` or `ssl`. This is `stream`, so it passed the data as is. Do not enable PROXY protocol on this listener or upstream (UDP anyway doesn't support it that simple), finite `proxy_requests`/`proxy_responses`, or stream filters that rewrite the upstream chain, without further integration testing. A TCP ssl_preread listener can coexist on the same numeric port bot only applicable to TCP traffic (internal ssl_preread module limitation).

> You might want to restrict client access and destinations as appropriate: the supplied SNI is client-controlled and arbitrary DNS resolution can expose internal addresses or cause routing loops. The example is not an access-control policy.

### Directives

| Directive | Default | Context |
| --- | --- | --- |
| `quic_preread on\|off` | `off` | `stream`, `server` |
| `quic_preread_buffer_size size` | `16k` | `stream`, `server` |
| `quic_preread_timeout time` | `30s` | `stream`, `server` |

Each directive is inherited from `stream` unless overridden in `server`. The size and time use nginx's native configuration slot parsers (e.g. `32k`, `500ms`, `5s`). The buffer size is the configured upper bound on the total wire bytes retained and, separately, on the CRYPTO reassembly window. Viable minimum is 1200 bytes (QUIC Initial datagram minimum); invalid smaller values fail configuration. The current implementation is limited to per-session maximum of 64 datagrams and 128 packets, but practically no need more. Memory usage during preread is approximately up to three times the configured size plus metadata and allocator overhead, so choose a reasonable limit. The timeout starts when the first datagram leaves the ClientHello incomplete; it is a single deadline, not refreshed by later datagrams. It has no effect after successful preread. The standard `preread_buffer_size` and `preread_timeout` directives are very similar to the ones from ssl_preread from implementation point of view, so you can rely on their documentation in `ssl_preread` module.

## Variables

All become available together when a full, structurally valid ClientHello with usable SNI is collected. Before that, or on unrelated sessions, they are not found.

| Variable | Example |
| --- | --- |
| `$quic_preread_server_name` | `www.example.com` (lowercase DNS hostname) |
| `$quic_preread_version` | `0x00000001` (wire QUIC version, not TLS version) |
| `$quic_preread_alpn_protocols` | `h3,h3-29` (comma-separated offered values; not negotiated) |
| `$quic_preread_dcid` | `8394c8f03e515708` (lowercase hex, first decryptable Initial) |
| `$quic_preread_scid` | `a1b2c3d4e5f60708` (lowercase hex, first decryptable Initial) |

## UDP lifecycle and limits

- On the first datagram, run in `NGX_STREAM_PREREAD_PHASE`. On incomplete ClientHello, temporarily take ownership of the session's read callback and install a private event timer. Returning `NGX_DONE` avoids stream core's TCP-style concatenation/peek path. Each subsequent UDP event is consumed using `c->recv`, not a direct read of the shared listening FD.
- Keep each original datagram separately, in receive order. The first is `c->buffer`; later ones are pool-allocated chain buffers with `flush=1`. Parse with a separate buffer descriptor and separate decryption output. Upon completion, resume stream phases. At the first upstream write, an add-on stream filter splices extra buffers after the stock proxy's first preread buffer, before data queued while DNS was resolving. Native UDP `send_chain` sends each flush boundary separately. No core modification is required for the inspected version.
- Use nginx's `ngx_quic_parse_packet`, `ngx_quic_keys_set_initial_secret`, `ngx_quic_decrypt`, `ngx_quic_parse_frame`, `ngx_quic_keys_cleanup`. Walk coalesced long-header packets. Initial CRYPTO frames are stored by offset, tolerate out-of-order fragments and identical overlap, reject conflicting overlap, and only publish after all frames in the datagram have been walked. No ACK, Retry, VN, TLS handshake or other QUIC response is generated.
- `quic_preread_buffer_size` independently bounds total buffered wire bytes and the CRYPTO window (default 16 KiB). Maximum 64 datagrams and 128 packets before routing. `quic_preread_timeout` bounds the incomplete session (default 30 seconds). A no-SNI, malformed, unsupported-version, conflicting-fragment or oversized hello is rejected; an incomplete one times out. Some malformed encrypted packets are skipped until a valid one arrives or a budget expires.
- QUIC v1 only, because the nginx 1.31.10 native parser and Initial key derivation support v1. The module does not synthesize version negotiation. A native parser limitation (minimum Initial size check) may also reject an Initial placed after another coalesced packet if fewer than 1200 bytes remain; ordinary client Initial-first coalescing is supported by design.
- ECH exposes only outer SNI. Initial protection is not peer authentication. No QUIC connection-ID routing after preread: the stock UDP proxy binds the flow to nginx's UDP session tuple, so migration/NAT rebinding and multiple independent connections multiplexed on one tuple are not supported. A Retry within the same established UDP proxy session can be relayed normally, but this is not integration-tested. A session that has expired cannot route an arbitrary short-header packet without a fresh Initial.

## Upstream references

- https://github.com/nginx/nginx/blob/release-1.31.10/src/event/quic/ngx_event_quic_transport.c
- https://github.com/nginx/nginx/blob/release-1.31.10/src/event/quic/ngx_event_quic_protection.c
- https://github.com/nginx/nginx/blob/release-1.31.10/src/event/ngx_event_udp.c
- https://github.com/nginx/nginx/blob/release-1.31.10/src/stream/ngx_stream_core_module.c
- https://github.com/nginx/nginx/blob/release-1.31.10/src/stream/ngx_stream_proxy_module.c
- https://github.com/nginx/nginx/blob/release-1.31.10/src/os/unix/ngx_udp_sendmsg_chain.c
