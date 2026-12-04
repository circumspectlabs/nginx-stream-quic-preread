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
   (`/root/build/src/nginx-1.31.8/objs/ngx_stream_quic_preread_module.so`)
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
tests/e2e/memory-leak.conf      the minimal topology for the valgrind part
tests/e2e/valgrind.supp          a suppression for a known stock-nginx leak
tests/units/units.c             the unit test binary (one C file)
tests/units/stub/               stub ngx_config.h / ngx_core.h / ngx_stream.h
tests/units/fixtures/           committed QUIC Initial datagrams (see below)
tests/tools/capture.c           a UDP capture tool for regenerating the fixtures
tests/tools/udp_load.c          a UDP load generator (fixed rate, one port per datagram)
tests/tools/mk_ech_initial.c    a QUIC Initial generator carrying an ECH ClientHello
```

## The unit layer (`make test`)

One C binary, no frameworks, no nginx process. `units.c` includes the
module source directly, with `tests/units/stub/` first on the include
path: the stub headers shadow the real nginx headers and provide the
small API subset the module uses (types, malloc-backed pools, no-op
debug logging). All static parsing and crypto functions become
directly callable. The run is milliseconds and fully deterministic.

| Case | What it checks |
| --- | --- |
| U1 | `read_varint`: the RFC 9000 §16 vectors, truncated input |
| U2 | `derive_keys`: golden initial keys for the fixture DCID |
| U3 | a single-datagram ClientHello from the HTTP/3 curl, whose CRYPTO frames are **fragmented and out of stream order** |
| U4 | a ClientHello split across two datagrams: `parse()` = `NGX_AGAIN`, `continue()` completes it |
| U5 | datagrams peeked on the shared socket that belong to other clients (foreign DCID, wrong version) are ignored without corrupting the session context |
| U6 | error paths: garbage, an unknown version, a version-negotiation packet |
| U7 | the reassembly buffer: out-of-order chunks, overlaps, the size limit |
| U8 | an ECH ClientHello: the Initial is decrypted, the unknown `encrypted_client_hello` extension is skipped, SNI and ALPN stay empty, no crash |

U3 exists for a reason: ngtcp2 (curl's QUIC stack) fragments the
ClientHello into small CRYPTO frames and emits them out of stream
order within a single packet. A reassembly that assumes in-order
frames silently loses the SNI for every curl client; the module
places chunks by their stream offset instead, and the fixture is the
real wire bytes of such a connection.

### Fixtures

Committed binaries, never regenerated at test time:

| file | provenance |
| --- | --- |
| `curl-initial-1.bin` | the first Initial datagram of `curl --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/`, captured with `tests/tools/capture.c` |
| `quic-initial-1.bin`, `quic-initial-2.bin` | the two datagrams of a ClientHello split across datagrams, captured from an HTTP/3 client that splits (SNI `foo.test`, ALPN `h3`, DCID `2c2932eecf25e878`) |
| `ech-initial-1.bin` | built deterministically by `tests/tools/mk_ech_initial.c` — the same command regenerates it byte for byte |

To recapture, run `tests/tools/capture.c` on the client port with
nothing else bound there — QUIC clients send their Initial flight
blindly, so no backend is needed:

```sh
cc -O2 -o capture tests/tools/capture.c
./capture 443 /tmp/fixture- 2 &
curl --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/
```

Datagram boundaries are preserved; each capture is one file. If the
provenance changes (another client, another SNI), update U2–U4 golden
values to match.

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

## The ECH, load and memory tests (04–06)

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
  regenerates the unit fixture `ech-initial-1.bin`, and unit U8 is
  what proves the module really decrypts it: an empty SNI alone
  cannot distinguish "the ECH hello was parsed" from "the decryption
  silently failed", but a reassembled 181-byte ClientHello can.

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

## `make prepare`

Once per container. Installs the apt packages and builds two things
into `/root/build` (container-local disk, faster than the `/data`
mount):

- **nginx 1.31.8** from nginx.org, configured `--with-debug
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
- unit: a function in `tests/units/units.c` called from `main()`, with
  the fixture (if any) added to `tests/units/fixtures/`.
