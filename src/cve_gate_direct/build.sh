#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Modified from IonStack-HW (Copyright 2026 qwe28256, Apache-2.0) for WLZ-AN00 KernelSU.
# Build the direct-load privilege payload (cve_gate.so).
# Usage: ANDROID_NDK=/path/to/ndk/toolchains/llvm/prebuilt/<host> bash build.sh [baseline|direct]
set -e

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

MODE="${1:-direct}"
NDK="${ANDROID_NDK:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
  echo "error: set ANDROID_NDK to the NDK llvm prebuilt directory (e.g. .../toolchains/llvm/prebuilt/linux-x86_64)" >&2
  exit 1
fi
TC="$NDK/bin"
CLANG="$TC/clang"
[ -x "$CLANG" ] || CLANG="$TC/clang.exe"
SYSROOT="$NDK/sysroot"
RES="$(ls -d "$NDK"/lib/clang/* 2>/dev/null | tail -1)"
if [ ! -x "$CLANG" ] || [ -z "$RES" ]; then
  echo "error: clang or resource-dir not found under $NDK" >&2
  exit 1
fi

OUT="build/out"
mkdir -p "$OUT"

CFLAGS_COMMON=(
  --target=aarch64-linux-android35
  --sysroot="$SYSROOT"
  -resource-dir "$RES"
  --rtlib=compiler-rt -unwindlib=none
  -O2 -g0 -fPIC
  -Isrc -Isrc/targets/WLZ-AN00
  -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function
  -Wno-format-nonliteral -Werror=return-type
)

SRCS=(
  src/targets/WLZ-AN00/main.c
  src/targets/WLZ-AN00/util.c
  src/targets/WLZ-AN00/slide.c
  src/targets/WLZ-AN00/fops.c
  src/targets/WLZ-AN00/relay.c
  src/targets/WLZ-AN00/hvc_rw.c
  src/targets/WLZ-AN00/selinux_spoof.c
  src/vmemmap.c
  src/targets/WLZ-AN00/api.c
  src/targets/WLZ-AN00/exp64_blob.S
  src/targets/WLZ-AN00/hu_blob.S
  src/targets/WLZ-AN00/root.c
  src/targets/WLZ-AN00/preload.c
)

DEFS=()
if [ "$MODE" = "baseline" ]; then
  NAME="cve_gate_baseline.so"
  echo "[*] BASELINE build (no source change)"
else
  NAME="cve_gate_direct.so"
  DEFS+=(-DSVC_DIRECT_GATE=1)
  echo "[*] DIRECT build (sig gate decoupled from fake policy)"
fi

LDFLAGS=(
  -fuse-ld=lld
  -Wl,-rpath-link,"$SYSROOT/usr/lib/aarch64-linux-android/35"
  -L"$SYSROOT/usr/lib/aarch64-linux-android/35"
  -L"$SYSROOT/usr/lib/aarch64-linux-android"
  -shared -pthread -ldl
)

echo "[*] clang: $CLANG"
"$CLANG" "${CFLAGS_COMMON[@]}" "${DEFS[@]}" \
  "${SRCS[@]}" "${LDFLAGS[@]}" -o "$OUT/$NAME"

echo "[+] built: $OUT/$NAME"
md5sum "$OUT/$NAME"
