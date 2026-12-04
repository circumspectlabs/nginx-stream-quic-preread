#!/usr/bin/env bash
# The preread variables in the stream access log after a real HTTP/3
# request: version, SNI, ALPN and both connection IDs.

set -eu
cd "$(dirname "$0")"
. ./env.sh

start_nginx
wait_http
trap stop_nginx EXIT

$CURL --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/ >/dev/null \
    || die "the request itself failed"

# the UDP session closes after proxy_timeout, which flushes the log
sleep 1.5

line=$(grep -m1 'sni=foo.test' "$WORK/logs/quic-access.log" || true)
[ -n "$line" ] || { echo "--- access log:"; cat "$WORK/logs/quic-access.log"; \
                    die "no log line for foo.test"; }

echo "$line" | grep -q 'v=v1'      || die "version variable: $line"
echo "$line" | grep -q 'alpn=h3'   || die "ALPN variable: $line"
echo "  ok   $line"

dcid=$(printf '%s\n' "$line" | sed -E 's/.*dcid=([0-9a-f]+) .*/\1/')
scid=$(printf '%s\n' "$line" | sed -E 's/.*scid=([0-9a-f]+).*/\1/')

[ -n "$dcid" ] && [ -n "$scid" ] && [ "$dcid" != "$scid" ] \
    || die "connection IDs in the log: $line"

echo "  ok   dcid and scid are present and distinct"

echo "02-log-variables passed"
