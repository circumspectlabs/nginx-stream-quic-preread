#!/usr/bin/env bash
# Routes HTTP/3 connections by the SNI extracted from the QUIC Initial
# packet: three requests, three backends.

set -eu
cd "$(dirname "$0")"
. ./env.sh

start_nginx
wait_http
trap stop_nginx EXIT

body=$($CURL --http3-only -sk --resolve foo.test:443:127.0.0.1 https://foo.test/)
[ "$body" = "backend-foo" ] || die "foo.test went astray: '$body'"
echo "  ok   SNI foo.test  -> backend-foo"

body=$($CURL --http3-only -sk --resolve bar.test:443:127.0.0.1 https://bar.test/)
[ "$body" = "backend-bar" ] || die "bar.test went astray: '$body'"
echo "  ok   SNI bar.test  -> backend-bar"

body=$($CURL --http3-only -sk https://127.0.0.1/)
[ "$body" = "backend-default" ] || die "a request without SNI went astray: '$body'"
echo "  ok   no SNI        -> backend-default"

echo "01-sni-routing passed"
