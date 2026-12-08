# Build and test bindings for the quic_preread module.

BUILD   ?= /root/build
SRC     := $(BUILD)/src
DEPS    := $(BUILD)/deps
NGX     := $(SRC)/nginx-1.31.10
NGINX   := $(NGX)/objs/nginx
MODULE  := $(NGX)/objs/ngx_stream_quic_preread_module.so
CURL    := $(DEPS)/curl-http3/bin/curl
QUICTLS := $(DEPS)/quictls
NGHTTP3 := $(DEPS)/nghttp3
NGTCP2  := $(DEPS)/ngtcp2

NGINX_VER   := 1.31.10
QUICTLS_TAG := openssl-3.3.0-quic1
NGHTTP3_VER := 1.19.0
NGTCP2_VER  := 1.26.0
CURL_VER    := 8.23.0

APT_PKGS := build-essential curl ca-certificates libssl-dev libpcre2-dev \
            zlib1g-dev pkg-config ca-certificates libpsl-dev valgrind

.PHONY: prepare deps nginx curl quictls nghttp3 ngtcp2 curl-build build test e2e

prepare: deps nginx curl

deps:
	apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $(APT_PKGS)

## nginx with stream + HTTP/3, this module added as a dynamic module
nginx: deps
	mkdir -p $(SRC)
	cd $(SRC) && { [ -d $(NGX) ] || { curl -fsSLO \
	    https://nginx.org/download/nginx-$(NGINX_VER).tar.gz && \
	    tar -xf nginx-$(NGINX_VER).tar.gz; }; }
	test -x $(NGINX) || { cd $(NGX) && ./configure --prefix=$(BUILD)/nginx \
	    --with-debug --with-stream --with-http_v3_module --with-http_ssl_module \
	    --add-dynamic-module=/data && make -j$$(nproc); }

## an HTTP/3 capable curl: the distro curl is built without HTTP/3,
## so quictls + nghttp3 + ngtcp2 + curl are built from pinned sources
curl: quictls nghttp3 ngtcp2 curl-build

quictls: deps
	mkdir -p $(SRC)
	cd $(SRC) && { [ -d openssl-$(QUICTLS_TAG) ] || { curl -fsSLO \
	    https://github.com/quictls/openssl/archive/refs/tags/$(QUICTLS_TAG).tar.gz && \
	    tar -xf $(QUICTLS_TAG).tar.gz; }; }
	test -f $(QUICTLS)/lib/libcrypto.a || { \
	    cd $(SRC)/openssl-$(QUICTLS_TAG) && \
	    ./config --prefix=$(QUICTLS) --libdir=lib no-shared && \
	    make -j$$(nproc) && make install_sw; }

nghttp3: deps
	mkdir -p $(SRC)
	cd $(SRC) && { [ -d nghttp3-$(NGHTTP3_VER) ] || { curl -fsSLO \
	    https://github.com/ngtcp2/nghttp3/releases/download/v$(NGHTTP3_VER)/nghttp3-$(NGHTTP3_VER).tar.gz && \
	    tar -xf nghttp3-$(NGHTTP3_VER).tar.gz; }; }
	test -f $(NGHTTP3)/lib/libnghttp3.a || { \
	    cd $(SRC)/nghttp3-$(NGHTTP3_VER) && \
	    ./configure --prefix=$(NGHTTP3) --enable-lib-only --disable-shared && \
	    make -j$$(nproc) && make install; }

ngtcp2: deps quictls
	mkdir -p $(SRC)
	cd $(SRC) && { [ -d ngtcp2-$(NGTCP2_VER) ] || { curl -fsSLO \
	    https://github.com/ngtcp2/ngtcp2/releases/download/v$(NGTCP2_VER)/ngtcp2-$(NGTCP2_VER).tar.gz && \
	    tar -xf ngtcp2-$(NGTCP2_VER).tar.gz; }; }
	test -f $(NGTCP2)/lib/libngtcp2.a || { \
	    cd $(SRC)/ngtcp2-$(NGTCP2_VER) && \
	    PKG_CONFIG_PATH=$(QUICTLS)/lib/pkgconfig ./configure \
	        --prefix=$(NGTCP2) --enable-lib-only --disable-shared && \
	    make -j$$(nproc) && make install; }

curl-build: deps quictls nghttp3 ngtcp2
	cd $(SRC) && { [ -d curl-$(CURL_VER) ] || { curl -fsSLO \
	    https://curl.se/download/curl-$(CURL_VER).tar.gz && \
	    tar -xf curl-$(CURL_VER).tar.gz; }; }
	test -x $(CURL) || { cd $(SRC)/curl-$(CURL_VER) && \
	    PKG_CONFIG_PATH="$(QUICTLS)/lib/pkgconfig:$(NGHTTP3)/lib/pkgconfig:$(NGTCP2)/lib/pkgconfig" \
	    ./configure --prefix=$(DEPS)/curl-http3 \
	        --with-openssl=$(QUICTLS) --with-ngtcp2=$(NGTCP2) \
	        --with-nghttp3=$(NGHTTP3) --disable-shared && \
	    make -j$$(nproc) && make install; }

## the shared module (and the matching nginx binary); the addon
## sources are touched first, so nginx's dependency tracking always
## sees their current state — it does not reliably track files
## outside its own tree through the /data mount
build: nginx
	touch src/*.c src/*.h
	$(MAKE) -C $(NGX) -j$$(nproc)
	$(MAKE) -C $(NGX) modules
	@echo "module: $(MODULE)"
	@echo "nginx:  $(NGINX)"

## unit tests: tests.c aggregates the *.test.c suites; the module
## sources are compiled against the stub nginx headers, with the
## sanitizers on to catch out-of-bounds access in the malformed-input
## cases; leak detection is off, since the contexts follow nginx pool
## semantics and are freed with the session

test:
	cc -O1 -g -Wall -Wno-unused-function -Wno-unused-variable -Wno-unused-parameter \
	    -fsanitize=address,undefined \
	    -I tests/units/stub -I src \
	    -o tests/units/units \
	    tests/units/tests.c tests/units/support.c tests/units/*.test.c \
	    src/ngx_stream_quic_preread_module.c \
	    src/ngx_stream_quic_preread_packet.c \
	    src/ngx_stream_quic_preread_hello.c \
	    src/ngx_stream_quic_preread_crypto.c \
	    -lcrypto
	ASAN_OPTIONS=detect_leaks=0 tests/units/units

## e2e tests
e2e:
	@for t in tests/e2e/[0-9]*.sh; do echo "----- $$t"; bash $$t || exit 1; done

## fuzzing: coverage-guided with clang+libFuzzer when available, a
## deterministic mutation harness with gcc otherwise; ASan and UBSan
## in both builds.  The production module gains no dependency: the
## harness lives in the test tree only.

fuzz:
	@if command -v clang >/dev/null 2>&1; then \
	    clang -O1 -g -fsanitize=fuzzer,address,undefined \
	        -I tests/units/stub -I src -o tests/fuzz/fuzz \
	        tests/fuzz/fuzz.c \
	        src/ngx_stream_quic_preread_hello.c \
	        src/ngx_stream_quic_preread_crypto.c -lcrypto \
	    && tests/fuzz/fuzz -max_total_time=45 -rss_limit_mb=4096 \
	        tests/units/fixtures; \
	else \
	    echo "clang not found, running the deterministic harness"; \
	    cc -O1 -g -fsanitize=address,undefined -DFUZZ_STANDALONE \
	        -I tests/units/stub -I src -o tests/fuzz/fuzz \
	        tests/fuzz/fuzz.c \
	        src/ngx_stream_quic_preread_hello.c \
	        src/ngx_stream_quic_preread_crypto.c -lcrypto \
	    && tests/fuzz/fuzz; \
	fi
