#!/usr/bin/env bash
# The full test run, in order:
#   1. build the shared module
#   2. check that nginx boots and unboots with it, cleanly
#   3. run the unit tests
#   4. run the e2e tests one by one
#
# Meant to run inside the test container:
#     docker exec -it nginx-quic-testing sh /data/test.sh

set -eu
cd "$(dirname "$0")"

echo "===== 1/4 building the shared module ====="
make build

echo "===== 2/4 nginx boot / unboot check ====="
tests/boot.sh

echo "===== 3/4 unit tests ====="
make test

echo "===== 4/4 e2e tests ====="
for t in tests/e2e/[0-9]*.sh; do
    echo
    echo "----- $t"
    bash "$t"
done

echo
echo "===== all tests passed ====="
