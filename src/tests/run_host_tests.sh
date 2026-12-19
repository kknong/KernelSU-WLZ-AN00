#!/bin/bash
# Host-only unit tests for the WLZ KernelSU adaptation.
# Usage: bash src/tests/run_host_tests.sh
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
SRC_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

run_test() {
    local name=$1
    local src=$2
    shift 2
    echo "=== $name ==="
    gcc -std=gnu11 -O2 -Wall -Wextra "$@" "$src" -o "$TMP/$name"
    "$TMP/$name"
}

run_test test_policy_bitmap \
    "$SRC_DIR/tests/selinux_bitmap/tests/test_policy_bitmap.c" \
    -I "$SRC_DIR/tests/selinux_bitmap/include"
run_test test_selinux_convergence \
    "$SRC_DIR/tests/selinux_bitmap/tests/test_selinux_convergence.c" \
    -I "$SRC_DIR/tests/selinux_bitmap/include"
run_test test_su_cli \
    "$SRC_DIR/tests/test_su_cli.c" \
    -I "$SRC_DIR/userspace/su_client"
run_test test_uapi_layout \
    "$SRC_DIR/tests/test_uapi_layout.c" \
    -I "$SRC_DIR/userspace/su_client"

echo "ALL HOST UNIT TESTS PASSED"
