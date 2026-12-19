#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Modified from IonStack-HW (Copyright 2026 qwe28256, Apache-2.0) for WLZ-AN00 KernelSU.
# Build load_ko (kernel module loader) for the bitmap ko.
# Usage: ANDROID_NDK=/path/to/ndk/toolchains/llvm/prebuilt/<host> bash build.sh
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
NDK="${ANDROID_NDK:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  echo "error: set ANDROID_NDK to the NDK llvm prebuilt directory" >&2
  exit 1
fi
CLANG=""
for api in 30 35 29 28; do
  for cand in "$NDK/bin/aarch64-linux-android${api}-clang" \
              "$NDK/bin/aarch64-linux-android${api}-clang.cmd"; do
    if [ -x "$cand" ]; then
      CLANG="$cand"
      break 2
    fi
  done
done
if [ -z "$CLANG" ]; then
  echo "error: aarch64-linux-android*-clang not found under $NDK/bin" >&2
  exit 1
fi
OUT="$HERE/load_ko_bitmap"

"$CLANG" -O2 -static -std=gnu11 -Wall \
  -o "$OUT" "$HERE/load_ko_lio.c" 2>&1 | head -40

if [ -f "$OUT" ]; then
  echo "BUILT $OUT ($(stat -c %s "$OUT") bytes)"
else
  echo "BUILD FAILED"
  exit 1
fi
