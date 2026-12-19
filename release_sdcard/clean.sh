#!/system/bin/sh
# KernelSU cleanup entry (run as uid 2000, e.g. ShizukuRunner).
# Requires the temporary root to still be loaded in this boot. Removes all
# modules and root runtime files, preserves /sdcard/KernelSU and the manager
# apps, then reboots into a clean (no-root) system.
set -u
PKG=/sdcard/KernelSU
LOG=$PKG/clean.log

say() {
    echo "$@"
    echo "$@" >> "$LOG" 2>/dev/null
}

if [ ! -f "$PKG/SHA256SUMS" ]; then
    say "CLEAN_FAIL: SHA256SUMS missing; refusing to run an unverified package."
    exit 2
fi
if ! (cd "$PKG" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
    say "CLEAN_FAIL: package integrity check failed. Re-push /sdcard/KernelSU."
    exit 2
fi

USERID=$(id -u 2>/dev/null)
if [ "$USERID" = "0" ]; then
    sh "$PKG/internal/root_clean.sh"
    exit $?
fi

SU=""
for candidate in /data/adb/su /data/adb/ksu/bin/su_fdchan; do
    if [ -x "$candidate" ]; then
        if "$candidate" -c id 2>/dev/null | grep -q 'uid=0'; then
            SU=$candidate
            break
        fi
    fi
done

if [ -z "$SU" ]; then
    say "CLEAN_FAIL: temporary root is not active in this boot."
    say "  This script must remove /data/adb while root is loaded. If you have"
    say "  already done a normal reboot, run setup.sh once more to regain"
    say "  temporary root, then run clean.sh again. /sdcard/KernelSU is intact."
    exit 2
fi

say "=== KernelSU cleanup requested ($(date)) ==="
say "temporary root found: $SU"
"$SU" -c "sh $PKG/internal/root_clean.sh"
_rc=$?
if [ "$_rc" -ne 0 ]; then
    say "CLEAN_FAIL: root cleanup returned rc=$_rc (device may still be rooted)."
fi
exit $_rc
