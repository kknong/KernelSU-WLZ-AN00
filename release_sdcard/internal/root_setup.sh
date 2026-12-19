#!/system/bin/sh
# KernelSU one-click installer: root-side stage.
# Called as root by setup.sh after the temporary root module is loaded.
# Installs the KernelSU userspace, modules, managers, and security hooks.
set -u
umask 077

PKG=/sdcard/KernelSU
BIN=$PKG/bin
MOD=$PKG/module
MGR=$PKG/managers
LOG=$PKG/install.log
ADB=/data/adb
KSU=$ADB/ksu
KBIN=$KSU/bin
MGR_PKG=me.weishu.kernelsu
LSP_PKG=org.lsposed.manager
LBL_SYSTEM=u:object_r:system_file:s0
LBL_KSU=u:object_r:ksu_file:s0

say() {
    echo "$@"
    echo "$@" >> "$LOG" 2>/dev/null
}
die() {
    say "ROOT_SETUP_FAIL: $*"
    exit 1
}
need_file() {
    [ -f "$1" ] || die "missing file: $1"
}

[ "$(id -u)" = "0" ] || die "must run as root"

need_file "$BIN/su_fdchan"
need_file "$BIN/ksud"
need_file "$BIN/ksud.real"
need_file "$BIN/guard_runtime.sh"
need_file "$BIN/enable_wd.sh"
need_file "$BIN/busybox"
need_file "$BIN/bootctl"
need_file "$MOD/magic_mount_rs-4.2.1-999-universal.zip"
need_file "$MOD/ZygiskNext-1.5.3.zip"
need_file "$MOD/LSPosed-2.2.3.zip"
need_file "$MGR/LSPosed-manager.apk"
need_file "$PKG/internal/boot_fix_worker.sh"
need_file "$PKG/internal/boot_fix_service.sh"

say "=== KernelSU root setup $(date) ==="
say "boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"

# --- directories -----------------------------------------------------------
if [ -L "$KSU" ]; then
    rm -f "$KSU" 2>/dev/null
fi
mkdir -p "$ADB" "$KSU" "$KBIN" "$ADB/service.d" 2>/dev/null || die "mkdir under /data/adb failed"
chmod 0711 "$ADB" 2>/dev/null
chmod 0700 "$KSU" 2>/dev/null
chmod 0755 "$KBIN" 2>/dev/null

# --- helpers ---------------------------------------------------------------
put_file() {
    _s=$1
    _d=$2
    _m=$3
    _l=$4
    [ -f "$_s" ] || die "missing source $_s"
    if [ -L "$_d" ]; then
        rm -f "$_d" 2>/dev/null
    fi
    rm -f "$_d" 2>/dev/null
    cat "$_s" > "$_d" 2>/dev/null || die "copy failed: $_s -> $_d"
    chown 0:0 "$_d" 2>/dev/null || die "chown failed: $_d"
    chmod "$_m" "$_d" 2>/dev/null || die "chmod failed: $_d"
    if [ -n "$_l" ]; then
        chcon "$_l" "$_d" 2>/dev/null || say "WARN: chcon failed: $_d"
    fi
}

run_guard() {
    _stage=$1
    say "--- guard[$_stage] ---"
    _out=$(sh "$KBIN/guard_runtime.sh" 2>&1)
    _rc=$?
    if [ -n "$_out" ]; then
        printf '%s\n' "$_out"
        printf '%s\n' "$_out" >> "$LOG" 2>/dev/null
    fi
    if [ "$_rc" -ne 0 ] && [ "$_rc" -ne 2 ]; then
        die "guard[$_stage] failed rc=$_rc"
    fi
    say "guard[$_stage] ok"
}

install_module() {
    _zip=$1
    _id=$2
    say "--- module install: $_id ---"
    _out=$("$KBIN/ksud" module install "$_zip" 2>&1)
    _rc=$?
    if [ -n "$_out" ]; then
        printf '%s\n' "$_out"
        printf '%s\n' "$_out" >> "$LOG" 2>/dev/null
    fi
    [ "$_rc" -eq 0 ] || die "module install failed: $_id rc=$_rc"
    rm -f "$ADB/modules_update/$_id/disable" "$ADB/modules/$_id/disable" 2>/dev/null
}

# --- KernelSU userspace ----------------------------------------------------
say "installing KernelSU userspace"
if [ -f "$ADB/ksud" ] && [ ! -L "$ADB/ksud" ]; then
    mv -f "$ADB/ksud" "$KBIN/ksud.mgr_bak" 2>/dev/null
fi
rm -f "$ADB/ksud" 2>/dev/null

put_file "$BIN/su_fdchan" "$ADB/su" 0755 "$LBL_SYSTEM"
put_file "$BIN/su_fdchan" "$KBIN/su_fdchan" 0755 "$LBL_SYSTEM"
put_file "$BIN/ksud" "$KBIN/ksud" 0755 "$LBL_KSU"
put_file "$BIN/ksud.real" "$KBIN/ksud.real" 0755 "$LBL_KSU"
put_file "$BIN/busybox" "$KBIN/busybox" 0755 "$LBL_SYSTEM"
put_file "$BIN/bootctl" "$KBIN/bootctl" 0755 "$LBL_SYSTEM"
put_file "$BIN/guard_runtime.sh" "$KBIN/guard_runtime.sh" 0755 "$LBL_SYSTEM"
put_file "$BIN/enable_wd.sh" "$KBIN/enable_wd.sh" 0755 "$LBL_SYSTEM"
put_file "$BIN/enable_wd.sh" "$ADB/enable_wd.sh" 0755 "$LBL_SYSTEM"
# A stale copy in tmp would win guard's source search and overwrite the
# freshly-installed watchdog. Remove it so the package version is used.
rm -f /data/local/tmp/enable_wd.sh 2>/dev/null

ln -s "$KBIN/ksud" "$ADB/ksud" 2>/dev/null || die "cannot create /data/adb/ksud symlink"
ln -sfn "$ADB/ksud" "$KBIN/resetprop" 2>/dev/null

# Manager cache: the root profile carries full ambient caps (HBN parity), so
# libsu's root server can read the app-private 0600 main.jar. guard enforces
# the secure 0700/0700/0600 modes (--legacy-manager-cache restores the old
# 0711/0644 workaround if a manager build needs it); applied by run_guard pre.

# Boot-time hook: installd resets manager dirs every boot, and the KSU manager
# can overwrite /data/adb/ksud with a real file. Re-apply the known fixes and
# run guard after boot_completed.
put_file "$PKG/internal/boot_fix_worker.sh" "$KBIN/boot_fix_worker.sh" 0755 "$LBL_SYSTEM"
put_file "$PKG/internal/boot_fix_service.sh" "$ADB/service.d/99_kernelsu_boot_fix.sh" 0755 "$LBL_SYSTEM"

run_guard pre

# A pending metamodule update makes ksud refuse all regular module installs.
# The normal clean-install flow installs MMrs last, so this is only a recovery
# hint for a previously interrupted install.
if [ -f "$ADB/modules/magic_mount_rs/update" ]; then
    die "Magic Mount-rs has a pending update; reboot the phone, then rerun setup.sh"
fi

# --- conflict removal / LSPosed state --------------------------------------
say "removing conflicting Vector module (manager app is kept)"
rm -rf "$ADB/modules/zygisk_vector" "$ADB/modules_update/zygisk_vector" 2>/dev/null
rm -rf "$ADB/lspd" 2>/dev/null
for _p in $(pidof lspd 2>/dev/null); do
    kill -9 "$_p" 2>/dev/null
done

# --- modules ---------------------------------------------------------------
# Magic Mount-rs is a metamodule with a custom installer.  KSU blocks the
# install of any normal module while a metamodule update is pending, so:
#   * install ZN/LSPosed first,
#   * install MMrs last only when no active metamodule exists.
_need_mmrs=0
[ -d "$ADB/modules/magic_mount_rs" ] || _need_mmrs=1

install_module "$MOD/ZygiskNext-1.5.3.zip" zygisksu
install_module "$MOD/LSPosed-2.2.3.zip" zygisk_lsposed

if [ "$_need_mmrs" -eq 1 ]; then
    install_module "$MOD/magic_mount_rs-4.2.1-999-universal.zip" magic_mount_rs
else
    say "Magic Mount-rs already active; keeping the existing module"
fi

# Magic Mount-rs is the metamodule selected by the known-good environment.
if [ -d "$ADB/modules/magic_mount_rs" ] || [ -d "$ADB/modules_update/magic_mount_rs" ]; then
    ln -sfn /data/adb/modules/magic_mount_rs "$ADB/metamodule" 2>/dev/null
fi

# Keep the LSPosed manager in lockstep with the module (v2.2.3 / 7982).  The
# 2.2.3 manager is signed with a different key than 2.2.2, so an older build
# must be uninstalled before installing the new APK.
LSP_MGR_VER=7982
_cur_lspv=$(dumpsys package org.lsposed.manager 2>/dev/null | grep -m1 -o 'versionCode=[0-9]*' | cut -d= -f2)
if [ "$_cur_lspv" != "$LSP_MGR_VER" ]; then
    if pm list packages 2>/dev/null | grep -q '^package:org.lsposed.manager$'; then
        say "LSPosed manager versionCode=$_cur_lspv != $LSP_MGR_VER; replacing"
        pm uninstall org.lsposed.manager >/dev/null 2>&1 || \
            die "cannot uninstall old LSPosed manager (signature mismatch)"
    fi
    say "installing LSPosed manager v2.2.3 ($LSP_MGR_VER)"
    _out=$(pm install -r -g "$MGR/LSPosed-manager.apk" 2>&1)
    _rc=$?
    printf '%s\n' "$_out" | tee -a "$LOG" >/dev/null
    [ "$_rc" -eq 0 ] || die "LSPosed manager install failed rc=$_rc"
fi

# LSPosed's first clean start: remove stale lock/monitor state immediately
# before the soft reboot. The module service recreates its runtime data.
rm -rf "$ADB/lspd" 2>/dev/null
for _p in $(pidof lspd 2>/dev/null); do
    kill -9 "$_p" 2>/dev/null
done

run_guard post

# --- verification ----------------------------------------------------------
[ -L "$ADB/ksud" ] || die "/data/adb/ksud is not a symlink after guard"
[ "$(readlink "$ADB/ksud" 2>/dev/null)" = "$KBIN/ksud" ] || die "/data/adb/ksud symlink target unexpected"
grep -q '^kernelsu ' /proc/modules 2>/dev/null || die "kernelsu not loaded"
[ -f "$KBIN/guard_runtime.sh" ] || die "guard_runtime.sh missing"
if [ -s /sys/module/module/parameters/sig_enforce ]; then
    _sig=$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)
    [ "$_sig" = "Y" ] || [ "$_sig" = "1" ] || die "sig_enforce not restored: $_sig"
fi

_zn=0
[ -d "$ADB/modules/zygisksu" ] && _zn=1
[ -d "$ADB/modules_update/zygisksu" ] && _zn=1
[ "$_zn" -eq 1 ] || die "ZygiskNext module not present"
_ls=0
[ -d "$ADB/modules/zygisk_lsposed" ] && _ls=1
[ -d "$ADB/modules_update/zygisk_lsposed" ] && _ls=1
[ "$_ls" -eq 1 ] || die "LSPosed module not present"
pm list packages 2>/dev/null | grep -q '^package:org.lsposed.manager$' || die "LSPosed manager not installed"

say "modules staged for next boot:"
ls -1 "$ADB/modules_update" 2>/dev/null | sed 's/^/  /' | tee -a "$LOG" >/dev/null
say "sig_enforce=$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)"
say "ROOT_SETUP_OK"
exit 0
