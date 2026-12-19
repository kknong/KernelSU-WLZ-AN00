#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Modified from IonStack-HW (Copyright 2026 qwe28256, Apache-2.0) for WLZ-AN00 KernelSU.
# Rebuild the embedded payload blobs from source:
#   build/embed/hu_arm64        <- src/targets/WLZ-AN00/hu.c
#   build/embed/cve_exp64_arm64 <- src/targets/WLZ-AN00/exp64/{main,stack}.c
# Usage: ANDROID_NDK=/path/to/ndk/toolchains/llvm/prebuilt/<host> bash build_embed.sh
# Note: hu_arm64 rebuild is byte-identical with the committed blob; the static
# exp64 binary may differ slightly depending on NDK/toolchain build flags.
set -e

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

NDK="${ANDROID_NDK:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  echo "error: set ANDROID_NDK to the NDK llvm prebuilt directory (e.g. .../toolchains/llvm/prebuilt/linux-x86_64)" >&2
  exit 1
fi

CLANG=""
for api in 35 34 33 30 29 28; do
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

OUT="${OUT:-$HERE/build/embed}"
mkdir -p "$OUT"

echo "[*] clang: $CLANG"
"$CLANG" -fPIE -pie -O2 -g0 -Wall -Wextra \
  -Isrc -Isrc/targets/WLZ-AN00 \
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function -Wno-format-nonliteral \
  -Werror=return-type \
  src/targets/WLZ-AN00/hu.c -o "$OUT/hu_arm64"

"$CLANG" -static -O2 -g0 -Wall \
  -Isrc -Isrc/targets/WLZ-AN00 -Isrc/targets/WLZ-AN00/exp64 -pthread \
  src/targets/WLZ-AN00/exp64/main.c src/targets/WLZ-AN00/exp64/stack.c \
  -o "$OUT/cve_exp64_arm64"

ls -l "$OUT/hu_arm64" "$OUT/cve_exp64_arm64"
sha256sum "$OUT/hu_arm64" "$OUT/cve_exp64_arm64"
