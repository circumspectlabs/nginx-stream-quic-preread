#!/usr/bin/env bash
# Datagrams that are not usable QUIC: plain garbage and a long header
# with an unknown version.  Both must reach the upstream untouched
# through the default route, leave their trace in the access log, and
# not break the listener for the next client.

set -eu
cd "$(dirname "$0")"
. ./env.sh

start_nginx
wait_http
trap stop_nginx EXIT

# garbage: 64 zero bytes, each redirect is its own UDP session
head -c 64 /dev/zero > /dev/udp/127.0.0.1/443

# a QUIC long header with an unknown version (0x1a2a2a2a), an 8-byte
# DCID and an empty SCID, padded with zeros
{ printf '\300\032\052\052\052\010\001\002\003\004\005\006\007\010\000'
  head -c 100 /dev/zero
} > /dev/udp/127.0.0.1/443

# let the stream sessions close and flush the access log
sleep 1.5

# the listener still routes a real HTTP/3 connection
body=$($CURL --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/)
[ "$body" = "backend-foo" ] || die "foo.test went astray after the probes: '$body'"
echo "  ok   routing works after the raw datagrams"

# the garbage left all variables unset (not found prints as "-")
grep -q 'v=- sni=- alpn=- dcid=- scid=-' "$WORK/logs/quic-access.log" \
    || { echo "--- access log:"; cat "$WORK/logs/quic-access.log"; \
         die "the garbage datagram is missing from the log"; }
echo "  ok   garbage left all variables unset"

# the unknown version was recognized, but yielded no SNI
grep -q 'v=1a2a2a2a sni= alpn= dcid=0102030405060708 scid=' \
    "$WORK/logs/quic-access.log" \
    || { echo "--- access log:"; cat "$WORK/logs/quic-access.log"; \
         die "the unknown-version datagram is missing from the log"; }
echo "  ok   unknown version recognized without SNI"

echo "03-raw-datagrams passed"
