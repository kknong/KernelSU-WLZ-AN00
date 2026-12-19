#!/bin/bash
# Host pure-logic unit tests + optional kernel layout compile assertions.
# Usage: bash src/tests/selinux_bitmap/run_stage_a.sh
# Optional kernel layout assertions (requires a prepared 5.10 kernel build tree):
#   KSRC_OUT=/path/to/kernel/out CLANG_PREBUILTS_PATH=/path/to/clang/ \
#   [FLASK_INC=/path/to/flaskinc] bash src/tests/selinux_bitmap/run_stage_a.sh
set -e

SRC=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

say() { echo "$*"; }

say "===== stage A: host pure-logic unit tests ====="
for t in test_policy_bitmap test_selinux_convergence; do
  say "--- build $t ---"
  gcc -std=gnu11 -O0 -Wall -Wextra -I"$SRC/include" \
      "$SRC/tests/$t.c" -o "$WORK/$t"
  say "--- run $t ---"
  "$WORK/$t"
done

if [ -n "${KSRC_OUT:-}" ] && [ -n "${CLANG_PREBUILTS_PATH:-}" ]; then
  say ""
  say "===== stage A: kernel layout compile-time assertions ====="
  M="$WORK/kbuild"
  mkdir -p "$M"
  cp "$SRC/layout_check.c" "$SRC/Makefile" "$SRC/include/"*.h "$M/"
  make -C "$KSRC_OUT" M="$M" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
    LLVM=1 LLVM_IAS=1 CLANG_PREBUILTS_PATH="$CLANG_PREBUILTS_PATH" \
    FLASK_INC="${FLASK_INC:-}" \
    HOSTCC=clang HOSTLD=ld.lld HOSTAR=llvm-ar HOSTNM=llvm-nm \
    modules -j4
  if [ -f "$M/layout_check.o" ]; then
    say "[PASS] kernel layout assertions passed (layout_check.o built, not loaded)"
  else
    say "[FAIL] layout assertions failed (no layout_check.o)"
    exit 1
  fi
else
  say ""
  say "[SKIP] kernel layout assertions (set KSRC_OUT and CLANG_PREBUILTS_PATH to run)"
fi

say ""
say "===== stage A passed ====="
