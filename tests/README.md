# Testing the quic_preread module

Everything runs inside a Linux container (the module is built against
a specific nginx, and the e2e layer needs an HTTP/3-capable client,
which the distro does not ship). The repository is mounted at
`/data`:

```sh
# from repo root
docker run -d -p 8080:80 -p 8443:443 -p 8443:443/udp \
    --name nginx-quic-testing \
    -v $(pwd):/data \
    ubuntu:noble \
        sleep infinity
docker exec -i -w /data nginx-quic-testing apt update -y -qq
docker exec -i -w /data nginx-quic-testing apt install -qq -y make --no-install-recommends
```

## Quickstart

```sh
# once per container: apt packages, nginx source build,
# an HTTP/3 capable curl (see "make prepare" below)
docker exec -i -w /data nginx-quic-testing make prepare

# the full run: shared module, boot/unboot check, unit tests, e2e
docker exec -i -w /data nginx-quic-testing sh test.sh
```

`test.sh` performs four steps, in order:

1. `make build` — builds the shared module
   (`/root/build/src/nginx-1.31.10/objs/ngx_stream_quic_preread_module.so`)
   and the matching nginx binary, which e2e uses for the backends.
2. `tests/boot.sh` — nginx boots with the module and unboots
   cleanly; the error log must contain no `[warn]`/`[error]`/`[alert]`
   lines.
3. `make test` — the unit tests.
4. `tests/e2e/[0-9]*.sh` — the e2e scenarios, one by one.

Fail-fast: the first failing step aborts the run.

## Layout

```
test.sh                         the entry point
tests/boot.sh                   the boot / unboot check
tests/e2e/nginx.conf            the test topology (stream proxy + 3 HTTP/3 backends)
tests/e2e/env.sh                shared helpers: nginx start/stop, health check, die()
tests/e2e/01-sni-routing.sh     routing by SNI, by absence of SNI
tests/e2e/02-log-variables.sh   the $quic_preread_* variables in the access log
tests/e2e/03-raw-datagrams.sh   garbage and unknown-version datagrams
tests/e2e/04-encrypted-client-hello.sh  an ECH ClientHello: SNI stays empty, nothing breaks
tests/e2e/05-concurrency.sh     200 sessions/s for 30 s, all must be handled
tests/e2e/06-memory.sh          memory counters + a valgrind leak check
tests/e2e/07-datagram-forwarding.sh  datagram boundaries in forwarding, byte-exact
tests/e2e/08-datagram-variants.sh     crafted first datagrams: coalesced-split, ACK-first,
                               nonminimal frames, a lone Handshake packet
tests/e2e/memory-leak.conf      the minimal topology for the valgrind part
tests/e2e/valgrind.supp          a suppression for a known stock-nginx leak
tests/units/tests.c             the unit test aggregator: includes all *.test.h
tests/units/*.test.c            one test suite per module area
tests/units/*.test.h            a short "what is tested and how" per suite
tests/units/support.c/.h        assertions, fixtures, independent packet builders
tests/units/stub/               stub ngx_config.h / ngx_core.h / ngx_stream.h
tests/units/fixtures/           committed QUIC Initial datagrams (see below)
tests/tools/capture.c           a UDP capture tool for regenerating the fixtures
tests/tools/udp_load.c          a UDP load generator (fixed rate, one port per datagram)
tests/tools/udp_send.c          a one-socket in-order datagram sender (for 07)
tests/tools/udp_collect.c       a per-datagram upstream collector (for 07)
tests/tools/mk_ech_initial.c    a QUIC Initial generator carrying an ECH ClientHello
tests/tools/mk_initial.c        crafted Initial datagrams: coalesced-split, ACK-first,
                                nonminimal frames, a lone Handshake packet (for 08)
tests/fuzz/fuzz.c              the fuzzing harness: the packet walk, the frame walk
                               (AEAD bypassed) and the ClientHello parser, with
                               an allocation bound asserted
```

## The unit layer (`make test`)

One binary, no frameworks, no nginx process. `tests.c` includes every
`*.test.h` and runs the suites; each `*.test.c` implements one, and its
`.test.h` says in a few lines what is tested and how. The module's
four source files are compiled into the binary against the stub nginx
headers (`tests/units/stub/` first on the include path: types,
malloc-backed pools, no-op debug logging), so the parsing and crypto
functions are called directly. The build carries ASan and UBSan, so
the malformed-input cases are checked for out-of-bounds access, not
just for a clean result; the run is milliseconds and deterministic.

The suites:

- `varint` — RFC 9000 §16 golden vectors, truncated input.
- `keys` — RFC 9001 Appendix A.1 key derivation, matched exactly.
- `packet` — the RFC 9001 A.2 example Initial (decrypts to SNI
  `example.com`); committed real-client fixtures (curl's fragmented
  out-of-order CRYPTO, aioquic's cross-datagram split); coalesced
  packets, also with a Handshake packet between; the full ACK field
  layout (nonzero First ACK Range, additional ranges, ACK_ECN
  counters, non-minimal encodings, and every truncation point);
  the Initial DCID rules (8..20 bytes; shorter ones decline);
  malformed and truncated headers, frames and lengths, with exact-size
  packets so truncations are genuine (padding bytes are valid varints
  and would otherwise be consumed as the missing fields); frame-walk
  atomicity (a malformed frame rejects the whole packet, its staged
  CRYPTO commits nothing, and a corrected retransmission is still
  accepted); structurally short protected regions (no identity, but
  a coalesced valid Initial after one still works); an invalid
  authentication tag; QUIC v2 and version-negotiation datagrams (no
  identity, crypto never attempted); packet numbers arriving 0, 2, 1
  and a corrupt packet that never becomes the reconstruction anchor;
  duplicate packets; identical overlaps accepted and conflicting
  overlaps rejected; packet-number reconstruction per RFC 9000 A.2
  with 2^62 boundary vectors; repeated and accumulated walk
  invocations (idempotent by packet number).
- `hello` — CRYPTO split into frames, out-of-order frames, an
  incomplete handshake header followed by the rest, a hello without
  SNI, a SNI parsed before its ALPN data arrives (the outcome stays
  open until both are parsed), a multi-protocol ALPN list, the ALPN
  list published only as a complete extension (truncation at every
  protocol boundary, a malformed second protocol, a duplicate
  extension), the ALPN allocation and representation edges, extension
  lengths validated against the handshake body before any allocation
  (with the allocation peak instrumented), a truncated SNI name, an
  empty `host_name` rejected, a hostname beyond the SNI extension
  boundary, the total-message-size limit boundaries, and the
  reassembly buffer limits.
- `ech` — an ECH outer hello: decrypted and parsed, SNI stays empty.

The curl fixture exists for a reason: ngtcp2 (curl's QUIC stack)
fragments the ClientHello into small CRYPTO frames and emits them out
of stream order within a single packet. A reassembly that assumes
in-order frames silently loses the SNI for every curl client; the
module places chunks by their stream offset instead, and the fixture
is the real wire bytes of such a connection.

Packets built at test time come from `support.c`, which implements the
QUIC v1 initial packet protection independently with OpenSSL — the
module is always decrypting something produced by another
implementation of the spec. The builders also cover the cases real
clients do not produce on demand (short DCIDs, ACK frames first,
coalescing, out-of-order and duplicate packet numbers, conflicting
fragments).

The walk-level tests drive the reassembly machinery across several
walk invocations, one per datagram, and `ngx_stream_quic_preread_result()`
pins what the outcome would be at each step.  The handler itself
completes on the first datagram — waiting cannot be combined with
transparent UDP forwarding in the stock preread architecture, see the
module comment — so the multi-datagram cases exercise the parsing and
reassembly, and e2e 07 pins the forwarding guarantees instead.

### Fixtures

Committed binaries, never regenerated at test time:

| file | provenance |
| --- | --- |
| `curl-initial-1.bin` | the first Initial datagram of `curl --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/`, captured with `tests/tools/capture.c` |
| `quic-initial-1.bin`, `quic-initial-2.bin` | the two datagrams of a ClientHello split across datagrams, captured from an HTTP/3 client that splits (SNI `foo.test`, ALPN `h3`, DCID `2c2932eecf25e878`) |
| `ech-initial-1.bin` | built deterministically by `tests/tools/mk_ech_initial.c` — the same command regenerates it byte for byte |
| `rfc9001-a2.hex` | the client Initial of RFC 9001, Appendix A.2, as text: 1200 bytes with SNI `example.com`, reviewable against the RFC line by line |

To recapture, run `tests/tools/capture.c` on the client port with
nothing else bound there — QUIC clients send their Initial flight
blindly, so no backend is needed:

```sh
cc -O2 -o capture tests/tools/capture.c
./capture 443 /tmp/fixture- 2 &
curl --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/
```

Datagram boundaries are preserved; each capture is one file. If the
provenance changes (another client, another SNI), update the golden
values in the matching `*.test.c` to match.

## The e2e layer

Client: the HTTP/3 curl built by `make prepare`
(`/root/build/deps/curl-http3/bin/curl`). Every script starts its own
nginx on the topology of `tests/e2e/nginx.conf`, asserts, and stops
it (`env.sh` helpers, `trap stop_nginx EXIT`).

Things worth knowing when writing a new case:

- **Routing requests**: `curl --http3-only -sk --resolve
  foo.test:443:127.0.0.1 https://foo.test/` — `--resolve` pins the
  IP while the URL still provides the SNI; a plain
  `https://127.0.0.1/` request sends no SNI.
- **Access log**: UDP sessions close after `proxy_timeout` (1s in
  the test config), which flushes the line — `sleep 1.5` before
  grepping.
- **Raw datagrams**: bash's `/dev/udp` redirection, one redirection =
  one socket = one stream session:
  ```sh
  head -c 64 /dev/zero > /dev/udp/127.0.0.1/443
  ```
  Use `/dev/zero` for garbage, not `/dev/urandom`: random bytes can
  occasionally parse as a QUIC long header, which would make the
  assertions flaky.
- **Certificates**: nginx resolves relative paths in the config
  against the directory of `nginx.conf`, so `env.sh` generates them
  into `tests/e2e/certs/`; the runtime state (logs, pid) lives in
  `tests/e2e/_work/`. Both directories are gitignored.

## The ECH, load, memory, forwarding and variants tests (04–08)

- **04** sends an Encrypted Client Hello.  There is no real ECH
  client in the test environment (the HTTP/3 curl is built with
  quictls, which has no ECH), but the client is not the interesting
  part: `tests/tools/mk_ech_initial.c` builds a genuine, decryptable
  QUIC v1 Initial — initial keys from the DCID, AES-128-GCM payload,
  header protection, all per RFC 9001 — whose CRYPTO stream carries
  an ECH outer ClientHello: the `encrypted_client_hello` extension
  (0xfe0d) with an opaque payload, and no server_name, since with ECH
  the real name is sealed inside the encrypted inner hello.  The
  module must decrypt the Initial, walk the extensions, skip the
  unknown one and finish with an empty `$quic_preread_server_name`
  while the version and both connection IDs stay visible — and the
  listener must keep working afterwards.

  The datagram is fully deterministic, so the same tool command
  regenerates the unit fixture `ech-initial-1.bin`, and the `ech`
  unit suite is what proves the module really decrypts it: an empty
  SNI alone cannot distinguish "the ECH hello was parsed" from "the
  decryption silently failed", but a reassembled 181-byte ClientHello
  can.

  In the log, the SNI of such a session shows up found-but-empty —
  `sni=`, not `sni=-` — exactly like ssl_preread logs a ClientHello
  without SNI, and unlike a datagram the module declines (test 03
  logs `-`).  One nuance: real ECH deployments may put the public
  name of the ECH configuration into the outer SNI; such a public
  name would be extracted.  This case has no SNI in the outer hello
  at all.

- **05** pushes 200 datagrams/s for 30 s with
  `tests/tools/udp_load.c`: every datagram is sent from its own
  socket, so each becomes a separate stream session (datagrams from
  one source port would land in the existing session of that port).
  The sockets stay open until the end, so no source port is recycled
  while its session is alive.  All 6000 sessions must appear in the
  access log with their SNI; the load chain ends in a UDP `return`
  sink (port 19999), so the storm does not bury a real HTTP/3
  backend under dead handshakes.
- **06** checks memory in two parts.  The counter part is the
  specified procedure: warm-up, baseline worker RSS, 200/s for 30 s,
  30 s of rest, compare.  The tolerance is deliberately generous
  (8 MB): glibc keeps freed arena pages, and a measurement on the
  control server of the test conf (the same proxy chain with
  `quic_preread` off) retains up to ~5 MB after an identical load —
  so RSS can only bound gross leaks here.  The definitive part is a
  short load under valgrind: every process must report
  `definitely lost: 0 bytes`, which catches a per-connection leak at
  byte resolution (the worker makes ~350k allocations during the
  check).  `valgrind.supp` silences a known one-time 8-byte leak of
  stock nginx (`ngx_set_environment` at worker init).
- **07** pins the datagram-forwarding guarantees: a split-ClientHello
  connection (the two aioquic fixtures, sent from one socket in
  order) is proxied, and the upstream collector must receive exactly
  two datagrams — each byte-identical to what was sent, in the
  original order.  The session log must show the identity (version
  and connection IDs) with an empty SNI: the module completes on the
  first datagram, because waiting for continuation datagrams cannot
  be combined with transparent forwarding in the stock preread
  architecture (the peeking preread clears the buffer at completion,
  which discards the first datagram of a UDP session and forwards an
  empty one instead — observed experimentally when this test was
  first written).
- **08** drives the crafted first datagrams real clients do not
  produce on demand, generated by `tests/tools/mk_initial.c` (which
  reuses the unit builders, the independent OpenSSL packet
  implementation): a ClientHello split across two coalesced Initial
  packets in one datagram (the within-datagram coalescing the
  accepted design supports), an ACK frame before CRYPTO, and
  non-minimal varint frame type encodings — each must yield the SNI
  and route to the foo.test backend; and a lone Handshake packet,
  which must be declined with all variables unset and routed by the
  default branch.  The routing is asserted on the access log via
  `$upstream_addr`, which the stream log format carries.

## Fuzzing (`make fuzz`)

The harness drives all three parsing surfaces — the long-header
packet walk, the decrypted frame walk (AEAD bypassed, so malformed
frame paths are reachable) and the ClientHello parser, including its
resumed-state paths — and asserts that no allocation exceeds one
megabyte: every parser allocation derives from validated lengths, so
an oversized request means a length check was bypassed.  It builds
coverage-guided with clang and libFuzzer when clang is available
(run for 45 seconds over the committed fixtures as the corpus), or as
a deterministic mutation harness with gcc otherwise (300000 iterations
from a fixed PRNG, reproducible by the fixed seed).  ASan and UBSan
are on in both builds.  The production module gains no dependency:
the harness lives in the test tree, and the stub allocators that
record the allocation peak are test-only.

## `make prepare`

Once per container. Installs the apt packages and builds two things
into `/root/build` (container-local disk, faster than the `/data`
mount):

- **nginx 1.31.10** from nginx.org, configured `--with-debug
  --with-stream --with-http_v3_module --with-http_ssl_module
  --add-dynamic-module=/data`. Works with the distro OpenSSL: nginx
  ships a compatibility layer for QUIC over OpenSSL without the QUIC
  API.
- **an HTTP/3 curl** — the distro curl has no HTTP/3 and apt's ngtcp2
  only ships a GnuTLS crypto variant curl cannot use. Built from
  pinned sources: quictls (`openssl-3.3.0-quic1`) + nghttp3 1.19.0 +
  ngtcp2 1.26.0 + curl 8.23.0, all static, so the binary is
  self-contained. Roughly 10 minutes, cached: re-running `prepare`
  on a prepared container is a no-op (each step is guarded by its
  artifact).

The container needs egress for the tarball downloads (nginx.org,
github.com, curl.se).

## Adding a case

- e2e: a new `tests/e2e/NN-name.sh` sourcing `./env.sh`, starting and
  stopping nginx with the shared helpers, numbered to fit the run
  order — `test.sh` picks it up automatically.
- unit: a function in a `tests/units/*.test.c` suite, declared in its
  `*.test.h` and called from `tests.c`, with the fixture (if any)
  added to `tests/units/fixtures/`.
