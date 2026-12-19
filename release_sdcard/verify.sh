#!/system/bin/sh
# Check the installed one-click environment. Run as uid 2000 after setup's
# soft reboot. Does not modify anything.
set -u
SU=/data/adb/su
fail=0

say() { echo "$@"; }
bad() { echo "FAIL: $*"; fail=1; }

say "=== KernelSU one-click verification ==="
if [ ! -x "$SU" ]; then
    echo "FAIL: /data/adb/su is not usable; temporary root is not loaded."
    exit 1
fi

_id=$("$SU" -c id 2>/dev/null)
case "$_id" in
    *uid=0*) say "root: $_id" ;;
    *) bad "temporary root check failed: $_id" ;;
esac

# UAPI pairing guard (audit D3/R10): manager versionCode and kernel uapi_version
# must both be the UAPI7 pair shipped in this package.
_mgrv=$(dumpsys package me.weishu.kernelsu 2>/dev/null | grep -m1 -o 'versionCode=[0-9]*' | cut -d= -f2)
if [ "$_mgrv" = "32767" ]; then
    say "uapi pairing: manager versionCode=32767 (UAPI7)"
else
    bad "manager versionCode=${_mgrv:-unknown} (expected 32767 / v3.3.2 UAPI7)"
fi
_sc=$("$SU" -c "/data/adb/ksu/bin/ksud --self-check" 2>/dev/null)
case "$_sc" in
    *uapi_version=7*) say "uapi pairing: kernel uapi_version=7" ;;
    *) bad "kernel uapi_version is not 7: ${_sc:-no output}" ;;
esac

_mods=$("$SU" -c "/data/adb/ksu/bin/ksud module list" 2>/dev/null)
for id in zygisksu zygisk_lsposed magic_mount_rs; do
    printf '%s\n' "$_mods" | grep -q "\"id\": \"$id\"" && say "module: $id present" || bad "module missing: $id"
done

_sig=$("$SU" -c "cat /sys/module/module/parameters/sig_enforce" 2>/dev/null)
case "$_sig" in
    Y|1) say "sig_enforce: $_sig" ;;
    *) bad "sig_enforce is $_sig (expected Y)" ;;
esac

_ksud=""
i=0
while [ "$i" -lt 15 ]; do
    _ksud=$("$SU" -c "readlink /data/adb/ksud" 2>/dev/null)
    [ "$_ksud" = "/data/adb/ksu/bin/ksud" ] && break
    sleep 1
    i=$((i + 1))
done
[ "$_ksud" = "/data/adb/ksu/bin/ksud" ] && say "ksud symlink: ok" || bad "/data/adb/ksud is not the expected symlink (got '$_ksud')"

_zn=$("$SU" -c "/data/adb/modules/zygisksu/bin/zygiskd status" 2>/dev/null)
printf '%s\n' "$_zn" | grep -q '^inject_state:1' && say "ZygiskNext: inject_state=1" || bad "ZygiskNext not injecting"
printf '%s\n' "$_zn" | grep -q '^modules64:1,zygisk_lsposed' && say "ZygiskNext: LSPosed loaded (64-bit)" || bad "ZygiskNext did not load LSPosed (64)"
printf '%s\n' "$_zn" | grep -q '^modules32:1,zygisk_lsposed' && say "ZygiskNext: LSPosed loaded (32-bit)" || bad "ZygiskNext did not load LSPosed (32)"

_lsp=$("$SU" -c "/data/adb/ksu/bin/lspctl status" 2>/dev/null)
printf '%s\n' "$_lsp" | grep -q 'System server: connected' && say "LSPosed: System server connected" || bad "LSPosed system server not connected"
_lspmod=$("$SU" -c "grep -m1 '^version=' /data/adb/modules/zygisk_lsposed/module.prop 2>/dev/null" 2>/dev/null | tr -d '\r')
case "$_lspmod" in
    *"2.2.3"*) say "LSPosed module: $_lspmod" ;;
    *) bad "LSPosed module version unexpected: ${_lspmod:-missing}" ;;
esac

pm list packages 2>/dev/null | grep -q '^package:org.lsposed.manager$' && say "manager: LSPosed manager present" || bad "LSPosed manager missing"
_lspmgrv=$(dumpsys package org.lsposed.manager 2>/dev/null | grep -m1 -o 'versionCode=[0-9]*' | cut -d= -f2)
if [ "$_lspmgrv" = "7982" ]; then
    say "LSPosed manager: versionCode=7982 (v2.2.3)"
else
    bad "LSPosed manager versionCode=${_lspmgrv:-unknown} (expected 7982 / v2.2.3)"
fi
pm list packages 2>/dev/null | grep -q '^package:me.weishu.kernelsu$' && say "manager: KernelSU manager present" || bad "KernelSU manager missing"

if [ "$fail" -eq 0 ]; then
    say "VERIFY_OK"
else
    say "VERIFY_FAILED"
fi
exit "$fail"
