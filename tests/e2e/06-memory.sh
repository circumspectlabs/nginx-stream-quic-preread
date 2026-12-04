#!/usr/bin/env bash
# Memory, in two parts.
#
# Counters (as specified): 200 sessions per second for 30 seconds,
# then 30 seconds of rest; the worker's resident memory must be back
# near its baseline.  The tolerance is generous on purpose: glibc
# retains freed arena pages, which was measured to keep up to ~5 MB
# after such a load even with the module off (the control chain of
# the test conf), so the counter comparison only bounds gross leaks.
#
# Leak check (definitive): a short load against a minimal topology
# under valgrind; every process must show "definitely lost: 0 bytes",
# which catches a per-session leak at byte resolution.  A known
# 8-byte one-time leak of stock nginx (ngx_set_environment) is
# suppressed in valgrind.supp.

set -eu
cd "$(dirname "$0")"
. ./env.sh

QPS=200
LOAD_SECONDS=30
REST_SECONDS=30
TOLERANCE_KB=8192
VG_SECONDS=10
PAYLOAD=../units/fixtures/curl-initial-1.bin

worker_rss() {
    local master worker

    master=$(cat "$WORK/logs/nginx.pid")
    worker=$(pgrep -P "$master" | head -1)
    awk '/VmRSS/ {print $2}' "/proc/$worker/status"
}

cc -O2 -o "$WORK/udp_load" ../tools/udp_load.c

echo "== part A: memory counters =="

start_nginx
wait_http
trap stop_nginx EXIT

echo "  warm-up burst"
"$WORK/udp_load" 127.0.0.1 4450 $QPS 5 "$PAYLOAD"
sleep 2
base=$(worker_rss)
echo "  baseline RSS: ${base} kB"

echo "  load: $QPS/s for ${LOAD_SECONDS}s"
"$WORK/udp_load" 127.0.0.1 4450 $QPS $LOAD_SECONDS "$PAYLOAD"

echo "  rest: ${REST_SECONDS}s"
sleep $REST_SECONDS

after=$(worker_rss)
echo "  after RSS:   ${after} kB"

delta=$((after - base))
abs_delta=$((delta < 0 ? -delta : delta))

echo "  delta:       ${delta} kB (tolerance ${TOLERANCE_KB} kB)"
[ $abs_delta -le $TOLERANCE_KB ] || die "worker memory did not return to baseline"

grep -qE '\[(alert|crit)\]' "$WORK/logs/error.log" \
    && { tail -20 "$WORK/logs/error.log"; die "alerts or crits in the error log"; }

stop_nginx
trap - EXIT

echo
echo "== part B: valgrind leak check =="

VWORK=$WORK/vg
rm -rf "$VWORK"
mkdir -p "$VWORK/logs"

valgrind --leak-check=full --show-leak-kinds=definite \
    --errors-for-leak-kinds=definite --error-exitcode=42 \
    --suppressions=/data/tests/e2e/valgrind.supp \
    --log-file="$VWORK/vg.%p.log" \
    "$NGINX" -p "$VWORK" -c /data/tests/e2e/memory-leak.conf &
VGPID=$!

# wait for the sink port (19999 = 0x4E1F in /proc/net/udp)
for i in $(seq 1 150); do
    grep -q ':4E1F' /proc/net/udp && break
    sleep 0.2
done

echo "  load: $QPS/s for ${VG_SECONDS}s under valgrind"
"$WORK/udp_load" 127.0.0.1 4450 $QPS $VG_SECONDS "$PAYLOAD"
sleep 2

"$NGINX" -p "$VWORK" -c /data/tests/e2e/memory-leak.conf -s stop
wait $VGPID || { cat "$VWORK"/vg.*.log >&2; die "valgrind exit code $?"; }

if grep -E 'definitely lost: +[1-9]' "$VWORK"/vg.*.log; then
    die "definitely lost blocks in the valgrind logs"
fi

if grep -E 'ERROR SUMMARY: +[1-9]' "$VWORK"/vg.*.log; then
    die "valgrind errors in the logs"
fi

echo "  ok   definitely lost: 0 bytes in every process"
grep -h -A2 'definitely lost' "$VWORK"/vg.*.log | sort -u

echo "06-memory passed"
