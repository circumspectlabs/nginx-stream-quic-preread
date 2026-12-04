#!/usr/bin/env bash
# Concurrency: 200 QUIC sessions per second for 30 seconds.  Every
# datagram must become a parsed, routed and logged session — nothing
# else is checked.

set -eu
cd "$(dirname "$0")"
. ./env.sh

QPS=200
DURATION=30
TOTAL=$((QPS * DURATION))
PAYLOAD=../units/fixtures/curl-initial-1.bin

cc -O2 -o "$WORK/udp_load" ../tools/udp_load.c

start_nginx
wait_http
trap stop_nginx EXIT

echo "  pushing $TOTAL datagrams ($QPS/s for ${DURATION}s)"
"$WORK/udp_load" 127.0.0.1 4450 $QPS $DURATION "$PAYLOAD"

# let the last sessions close and flush their log lines
sleep 2

handled=$(grep -c 'sni=foo.test' "$WORK/logs/load-access.log")
[ "$handled" -eq $TOTAL ] || die "handled $handled of $TOTAL sessions"

grep -qE '\[(alert|crit)\]' "$WORK/logs/error.log" \
    && { tail -20 "$WORK/logs/error.log"; die "alerts or crits in the error log"; }
echo "  ok   all $TOTAL sessions handled"

# the listener still routes a real client after the storm
body=$($CURL --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/)
[ "$body" = "backend-foo" ] || die "routing broke after the storm: '$body'"
echo "  ok   routing intact after the storm"

echo "05-concurrency passed"
