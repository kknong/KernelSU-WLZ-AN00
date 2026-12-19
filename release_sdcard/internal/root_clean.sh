#!/system/bin/sh
# KernelSU cleanup: root-side stage. Removes all installed modules and root
# runtime files, restores manager cache permissions, preserves /sdcard/KernelSU
# and the manager apps, and reboots to a clean (no-root) system.
set -u
umask 077

PKG=/sdcard/KernelSU
LOG=$PKG/clean.log
MGR_PKG=me.weishu.kernelsu

say() {
    echo "$@"
    echo "$@" >> "$LOG" 2>/dev/null
}
die() {
    say "ROOT_CLEAN_FAIL: $*"
    exit 1
}

[ "$(id -u)" = "0" ] || die "must run as root"

say "=== KernelSU cleanup $(date) ==="

# Close the signature gate again (the reboot will also restore kernel defaults).
echo 1 > /sys/module/module/parameters/sig_enforce 2>/dev/null

# Restore the manager cache to normal app-private permissions.
for base in /data/user_de/0/$MGR_PKG /data/user/0/$MGR_PKG; do
    [ -d "$base" ] && chmod 0700 "$base" 2>/dev/null
    [ -d "$base/cache" ] && chmod 0700 "$base/cache" 2>/dev/null
    [ -f "$base/cache/main.jar" ] && chmod 0600 "$base/cache/main.jar" 2>/dev/null
done

# Remove the huge amount of root/test residue under /data/local/tmp, but keep
# the Shizuku runtime needed by ShizukuRunner on the next boot.
say "cleaning /data/local/tmp (preserving Shizuku runtime)"
cd /data/local/tmp 2>/dev/null || true
for name in * .[!.]*; do
    [ -e "$name" ] || [ -L "$name" ] || continue
    case "$name" in
        shizuku|shizuku_starter|dalvik-cache|shizuku*|.shizuku*)
            continue
            ;;
    esac
    rm -rf "$name" 2>/dev/null
done

# Remove every root runtime under /data/adb: modules, KSU userspace, ZN/LSPosed
# data, Magisk remnants, service scripts, manager root metadata.
say "removing /data/adb root runtime and all modules"
for item in /data/adb/* /data/adb/.[!.]*; do
    [ -e "$item" ] || [ -L "$item" ] || continue
    rm -rf "$item" 2>/dev/null
done

# Keep /data/adb itself but as a harmless closed directory (the manager does
# not need it when root is not loaded; setup recreates its contents later).
chmod 0711 /data/adb 2>/dev/null

# Ensure the recovery package is still intact and the manager APKs remain; do
# not delete /sdcard/KernelSU or uninstall any manager.
for f in setup.sh clean.sh bin/kernelsu.ko bin/cve_gate.so bin/load_ko module/ZygiskNext-1.5.3.zip module/LSPosed-2.2.3.zip; do
    if [ ! -f "$PKG/$f" ]; then
        say "WARN: package file missing before reboot: $f"
    fi
done

say "cleanup complete; rebooting to clean system"
sync
reboot
exit $?
