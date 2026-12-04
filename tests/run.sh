#!/bin/sh
#
# End-to-end test for the quic_preread module.
#
# Runs inside the test container against the nginx built from
# /root/src/nginx with this module added statically:
#
#   docker exec -it nginx-quic-testing sh /data/tests/run.sh
#
# The test exercises:
#   - SNI-based routing of real HTTP/3 connections through a
#     non-terminating stream proxy;
#   - two concurrent clients routed to different backends;
#   - the default route for a connection without SNI;
#   - the preread variables in the access log;
#   - the error paths: garbage datagram and a QUIC datagram with an
#     unknown version.

set -eu

DATA=/data
TESTS=$DATA/tests
WORK=$TESTS/_work
NGX_SRC=/root/src/nginx
NGX=/root/nginx-test
LOGS=$NGX/logs
VENV=/root/venv
PY=$VENV/bin/python

step() {
    echo
    echo "=== $* ==="
}

fail() {
    echo "FAIL: $*" >&2
    echo "--- error.log (tail):" >&2
    tail -50 $LOGS/error.log >&2 || true
    exit 1
}

step "checking prerequisites"

command -v openssl >/dev/null 2>&1 \
    || { apt-get update -qq && apt-get install -y -qq openssl; }

if [ ! -x $NGX/sbin/nginx ]; then
    (cd $NGX_SRC && make install >/dev/null 2>&1)
fi

step "generating certificates"

mkdir -p $WORK/certs $LOGS

for host in foo.test bar.test default.test; do
    if [ ! -f $WORK/certs/$host.crt ]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
            -keyout $WORK/certs/$host.key \
            -out $WORK/certs/$host.crt \
            -subj "/CN=$host" \
            -addext "subjectAltName=DNS:$host" >/dev/null 2>&1
    fi
done

step "installing test host names"

grep -q "foo.test" /etc/hosts \
    || echo "127.0.0.1 foo.test bar.test default.test" >> /etc/hosts

step "installing aioquic"

if ! $PY -c "import aioquic" >/dev/null 2>&1; then
    python3 -m venv $VENV
    if [ -d $TESTS/_wheels ]; then
        $VENV/bin/pip install --quiet --no-index \
            --find-links $TESTS/_wheels aioquic
    else
        $VENV/bin/pip install --quiet aioquic
    fi
fi

step "starting nginx"

pkill -f "$NGX/sbin/nginx" 2>/dev/null || true
sleep 0.2

rm -f $LOGS/quic-access.log $LOGS/error.log $LOGS/nginx.pid

$NGX/sbin/nginx -p $NGX -t -c $TESTS/nginx-quic-preread.conf
$NGX/sbin/nginx -p $NGX -c $TESTS/nginx-quic-preread.conf

step "HTTP/3 request with SNI foo.test"

out=$($PY $TESTS/http3_client.py foo.test)
echo "body: $out"
[ "$out" = "backend-foo" ] || fail "foo.test was not routed to backend-foo"

step "HTTP/3 request with SNI bar.test"

out=$($PY $TESTS/http3_client.py bar.test)
echo "body: $out"
[ "$out" = "backend-bar" ] || fail "bar.test was not routed to backend-bar"

step "two concurrent HTTP/3 requests"

rm -f $WORK/concurrent.out
(
    $PY $TESTS/http3_client.py foo.test > $WORK/foo.out 2>&1 &
    $PY $TESTS/http3_client.py bar.test > $WORK/bar.out 2>&1 &
    wait
)
for backend in foo bar; do
    out=$(cat $WORK/$backend.out)
    echo "$backend.test body: $out"
    [ "$out" = "backend-$backend" ] || fail "concurrent $backend.test went astray"
done

step "HTTP/3 request without SNI (connect by IP)"

out=$($PY $TESTS/http3_client.py 127.0.0.1)
echo "body: $out"
[ "$out" = "backend-default" ] || fail "the default route did not work"

step "error paths: garbage and unknown version datagrams"

$PY $TESTS/raw_packets.py

# let the stream sessions close, so the access log is written
sleep 2

step "checking the access log"

grep -q "sni=foo.test alpn=h3" $LOGS/quic-access.log \
    || fail "foo.test not seen in the access log"
grep -q "sni=bar.test" $LOGS/quic-access.log \
    || fail "bar.test not seen in the access log"
grep -q "v=1a2a2a2a" $LOGS/quic-access.log \
    || fail "the unknown version datagram was not recognized"
grep -qE "v=- sni=- alpn=- dcid=-" $LOGS/quic-access.log \
    || fail "the garbage datagram did not leave the variables empty"

echo
echo "access log:"
cat $LOGS/quic-access.log

step "making sure nginx still answers after the error paths"

out=$($PY $TESTS/http3_client.py foo.test)
[ "$out" = "backend-foo" ] || fail "nginx stopped routing after the probes"

echo
echo "PASS: all quic_preread tests succeeded"
