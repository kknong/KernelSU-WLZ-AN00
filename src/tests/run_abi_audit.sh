#!/bin/bash
# Host unit tests + optional compile-time layout assertions + offline ABI/CFI audit.
# Usage: bash src/tests/run_abi_audit.sh
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
SRC_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
REPO_DIR=$(cd "$SRC_DIR/.." && pwd)

echo "===== host tests + layout assertions ====="
bash "$SRC_DIR/tests/selinux_bitmap/run_stage_a.sh"

echo
echo "===== offline kernel module ABI/CFI audit ====="
python3 "$REPO_DIR/tools/verify_ko.py" "$REPO_DIR/bin/ksu_wlz_bitmap_fdchan.ko"
