#!/usr/bin/env bash
# Boots nginx with the module and stops it, checking that the log has
# no warnings or errors on the way.  Step 2 of test.sh, also usable
# on its own after any module change.

set -eu
cd "$(dirname "$0")"
. e2e/env.sh

# the config test needs the work tree: the error log lives there and
# the backends reference their certificates
mkdir -p "$WORK/logs"
gen_certs

echo "nginx -t with the module"
"$NGINX" -p "$WORK" -c "$CONF" -t

echo "boot"
start_nginx
trap stop_nginx EXIT
wait_http

echo "unboot"
stop_nginx

if grep -qE '\[(warn|error|alert)\]' "$WORK/logs/error.log"; then
    echo "--- error.log:"
    cat "$WORK/logs/error.log"
    die "warnings or errors in the log"
fi

echo "boot check passed"
