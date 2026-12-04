#!/usr/bin/env bash
# An Encrypted Client Hello (ECH): the real server name is sealed
# inside the encrypted inner hello; the outer hello carries the
# encrypted_client_hello extension and no server_name at all.  The
# module must decrypt the Initial, skip the unknown extension,
# leave $quic_preread_server_name empty — and keep working.

set -eu
cd "$(dirname "$0")"
. ./env.sh

start_nginx
wait_http
trap stop_nginx EXIT

cc -O2 -o "$WORK/mk_ech_initial" ../tools/mk_ech_initial.c -lcrypto

"$WORK/mk_ech_initial" > /dev/udp/127.0.0.1/443

# the session closes after proxy_timeout, which flushes the log line
sleep 1.5

# SNI and ALPN are found but empty — sni=, not sni=-: a recognized
# QUIC session with no server name, the same way ssl_preread logs a
# ClientHello without SNI, and unlike a declined datagram (03 logs "-")
grep -q 'v=v1 sni= alpn= dcid=6563683074657374 scid=7363696430656368' \
    "$WORK/logs/quic-access.log" \
    || { cat "$WORK/logs/quic-access.log"; die "the ECH session is missing from the log"; }
echo "  ok   ECH session logged: SNI and ALPN found but empty, version and CIDs intact"

if grep -qE '\[(alert|crit|error)\]' "$WORK/logs/error.log"; then
    tail -20 "$WORK/logs/error.log"
    die "alerts, crits or errors in the log"
fi
echo "  ok   no alerts, crits or errors"

# the listener still routes a real client after the ECH datagram
body=$($CURL --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/)
[ "$body" = "backend-foo" ] || die "routing broke after the ECH datagram: '$body'"
echo "  ok   routing intact after the ECH datagram"

echo "04-encrypted-client-hello passed"
