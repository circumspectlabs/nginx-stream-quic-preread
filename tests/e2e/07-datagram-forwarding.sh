#!/usr/bin/env bash
# Datagram boundaries in forwarding: a split-ClientHello connection
# (two datagrams from one client socket) is proxied with both
# datagrams reaching the upstream as two separate datagrams,
# byte-identical and in the original order — nothing merged,
# nothing discarded, no empty-datagram artifacts.
#
# The module parses the first datagram; a ClientHello that does not
# fit in it leaves the server name empty and routes by the default
# branch (waiting cannot be combined with transparent forwarding,
# see the module comment), while the version and connection IDs are
# still exposed.  The upstream is a collector that saves each
# received datagram to its own file, so the comparison is exact.

set -eu
cd "$(dirname "$0")"
. ./env.sh

D1=../units/fixtures/quic-initial-1.bin
D2=../units/fixtures/quic-initial-2.bin

cc -O2 -o "$WORK/udp_collect" ../tools/udp_collect.c
cc -O2 -o "$WORK/udp_send" ../tools/udp_send.c

rm -rf "$WORK/fwd"
mkdir -p "$WORK/fwd"

"$WORK/udp_collect" 19998 2 "$WORK/fwd/rcvd." > "$WORK/collector.log" 2>&1 &
COLLECTOR=$!

start_nginx
wait_http
trap 'stop_nginx; kill $COLLECTOR 2>/dev/null || true' EXIT

# one client socket, two datagrams, in order
"$WORK/udp_send" 127.0.0.1 4452 "$D1" "$D2"

wait $COLLECTOR
trap stop_nginx EXIT

# the session closes after proxy_timeout, which flushes the log line
sleep 1.5

# exactly two datagrams, each byte-identical to what was sent, in order
[ "$(ls "$WORK/fwd" | wc -l)" -eq 2 ] || { ls -la "$WORK/fwd"; cat "$WORK/collector.log"; die "the upstream did not receive two datagrams"; }
cmp "$D1" "$WORK/fwd/rcvd.1" || die "the first datagram reached the upstream modified"
cmp "$D2" "$WORK/fwd/rcvd.2" || die "the second datagram reached the upstream modified"
echo "  ok   both datagrams forwarded separately, byte-identical, in order"

# the first datagram was parsed: identity exposed, no SNI (default route)
grep -q 'v=v1 sni= alpn= dcid=2c2932eecf25e878 scid=b2fb76acd8a75cf4' \
    "$WORK/logs/fwd-access.log" \
    || { cat "$WORK/logs/fwd-access.log"; die "the split-hello session log is wrong"; }
echo "  ok   split ClientHello: identity exposed, no SNI, default route"

echo "07-datagram-forwarding passed"
