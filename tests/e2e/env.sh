# Shared helpers for the e2e scripts and tests/boot.sh.
# Sourced, not executed.

NGINX=${NGINX:-/root/build/src/nginx-1.31.10/objs/nginx}
MODULE=${MODULE:-/root/build/src/nginx-1.31.10/objs/ngx_stream_quic_preread_module.so}
CURL=${CURL:-/root/build/deps/curl-http3/bin/curl}
CONF=${CONF:-/data/tests/e2e/nginx.conf}
WORK=${WORK:-/data/tests/e2e/_work}
CERTS=$(dirname "$CONF")/certs

die() {
    echo "FAIL: $*" >&2
    exit 1
}

gen_certs() {
    # nginx resolves relative paths in the config against the
    # directory of nginx.conf, so the certificates live next to it
    mkdir -p "$CERTS"

    for host in foo.test bar.test default.test; do
        if [ ! -f "$CERTS/$host.crt" ]; then
            openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
                -keyout "$CERTS/$host.key" \
                -out "$CERTS/$host.crt" \
                -subj "/CN=$host" \
                -addext "subjectAltName=DNS:$host" >/dev/null 2>&1
        fi
    done
}

start_nginx() {
    rm -rf "$WORK/logs"
    mkdir -p "$WORK/logs"
    gen_certs
    "$NGINX" -p "$WORK" -c "$CONF"
}

wait_http() {
    local i

    for i in $(seq 1 50); do
        if "$CURL" -s http://127.0.0.1:80/ 2>/dev/null | grep -q up; then
            return 0
        fi
        sleep 0.1
    done

    die "nginx did not come up"
}

stop_nginx() {
    local i

    "$NGINX" -p "$WORK" -c "$CONF" -s quit 2>/dev/null || true

    for i in $(seq 1 50); do
        [ -f "$WORK/logs/nginx.pid" ] || return 0
        sleep 0.1
    done

    die "nginx did not stop"
}
