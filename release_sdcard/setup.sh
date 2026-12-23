#!/system/bin/sh
# KernelSU one-click setup (run as uid 2000, e.g. ShizukuRunner).
# Loads the temporary kernel root module, installs the KernelSU userspace,
# Magic Mount-rs, ZygiskNext and LSPosed, runs the security guard, and requests
# a soft reboot so the Zygisk modules start.  /sdcard/KernelSU remains.
set -u
umask 077

PKG=/sdcard/KernelSU
BIN=$PKG/bin
MOD=$PKG/module
MGR=$PKG/managers
TMP=/data/local/tmp
LOG=$PKG/install.log
HU=/dev/.hagisk_dev/hu
MGR_PKG=me.weishu.kernelsu
LSP_PKG=org.lsposed.manager
SU_TMP=$TMP/su_trusted

say() {
    echo "$@"
    echo "$@" >> "$LOG" 2>/dev/null
}
die() {
    say "SETUP_FAIL: $*"
    exit 1
}
need_file() {
    [ -s "$1" ] || die "missing or empty file: $1"
}
run_as_root() {
    _cmd=$1
    _out=$("$SU_TMP" -c "$_cmd" 2>&1)
    _rc=$?
    if [ -n "$_out" ]; then
        printf '%s\n' "$_out"
        printf '%s\n' "$_out" >> "$LOG" 2>/dev/null
    fi
    return $_rc
}
cleanup_tmp() {
    # Keep wlz_orig_policy: guard uses the recorded stock policy address for
    # --policy-rebind / rollback after setup finishes.
    # Do NOT delete .cve_miscfops_poison here: it is the same-boot guard left
    # by a failed CFI stage (opening /dev/ashmem with f_op == NULL then dies
    # in filp_close -> CFI failure -> blackbox reboot).  The start-of-run guard
    # below honours it; a stale marker from an older boot is cleared there.
    rm -f "$TMP/cve_gate.so" "$TMP/load_ko" "$TMP/fdchan_kernelsu.ko" \
          "$TMP/su_trusted" "$TMP/ksu_install_exploit.log" \
          "$TMP/ksu_install_load.log" \
          "$TMP/loader_steps" 2>/dev/null
}
trap cleanup_tmp EXIT INT TERM
# ShizukuRunner (and Shizuku's newProcess) gives us a pipe to the app as
# stdout; if that app goes away or is frozen/closed, writes would raise
# SIGPIPE and kill setup halfway (leaving a half-installed root).  Ignore
# PIPE/HUP so the installation can finish and request its soft reboot.
trap '' PIPE HUP

: > "$LOG" 2>/dev/null || true
say "=============================================="
say " KernelSU one-click setup (ZN + LSPosed)"
say " $(date)  uid=$(id -u)"
say "=============================================="

# Same-boot poison guard (ShizukuRunner / retry safety): a failed exploit
# that could not restore ashmem_misc.fops records this boot's boot_id.  Any
# further /dev/ashmem open in this boot dies in filp_close (CFI failure ->
# blackbox reboot), so refuse to retry in the same boot instead of deleting
# the marker and destabilizing the system.
_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
_POISON="$TMP/.cve_miscfops_poison"
if [ -s "$_POISON" ]; then
    if [ -n "$_BOOT_ID" ] && [ "$(cat "$_POISON" 2>/dev/null)" = "$_BOOT_ID" ]; then
        say "SETUP_FAIL: ashmem_misc.fops is poisoned in this boot (previous exploit left it broken)"
        say "Reboot the phone, then run setup.sh again. Do NOT retry in this boot."
        sync
        (reboot 2>/dev/null || svc power reboot 2>/dev/null) || true
        sleep 5
        exit 1
    fi
    rm -f "$_POISON" 2>/dev/null
fi

# Managers are preserved by clean.sh.  The KernelSU manager is needed for the
# manager UID passed to the root module.  If it is missing, install it once;
# per the known-good timing it must be installed before a later exploit run.
if ! pm list packages 2>/dev/null | grep -q '^package:me.weishu.kernelsu$'; then
    say "KernelSU manager missing; installing from package"
    need_file "$MGR/KernelSU-manager.apk"
    _iout=$(pm install -r -g "$MGR/KernelSU-manager.apk" 2>&1)
    _irc=$?
    printf '%s\n' "$_iout" | tee -a "$LOG" >/dev/null
    if [ "$_irc" -ne 0 ] || ! pm list packages 2>/dev/null | grep -q '^package:me.weishu.kernelsu$'; then
        die "KernelSU manager install failed; install it manually and rerun"
    fi
    say "KernelSU manager newly installed. Reboot once, then rerun setup.sh."
    exit 2
fi

# UAPI pairing guard (audit D3/R10): this package ships the UAPI7 kernel module
# and expects the UAPI7 manager (v3.3.2 / versionCode 32767).  Mixing a UAPI6
# manager with the UAPI7 module causes the manager's red banner / locked
# management UI, so refuse to run with a mismatched installed manager.
MGR_VER=$(dumpsys package "$MGR_PKG" 2>/dev/null | grep -m1 -o 'versionCode=[0-9]*' | cut -d= -f2)
if [ -n "$MGR_VER" ] && [ "$MGR_VER" != "32767" ]; then
    die "manager versionCode=$MGR_VER is not the UAPI7 build (expect 32767 / v3.3.2). Install $MGR/KernelSU-manager.apk, reboot, then rerun."
fi
say "manager UAPI pairing: versionCode=${MGR_VER:-unknown} (expect 32767 / UAPI7)"

for f in \
    bin/cve_gate.so bin/load_ko bin/kernelsu.ko bin/su_fdchan bin/wlz_orig_policy \
    bin/ksud bin/ksud.real bin/guard_runtime.sh bin/enable_wd.sh \
    bin/busybox bin/bootctl internal/root_setup.sh \
    internal/boot_fix_worker.sh internal/boot_fix_service.sh \
    module/magic_mount_rs-4.2.1-999-universal.zip \
    module/ZygiskNext-1.5.3.zip module/LSPosed-2.2.3.zip \
    managers/LSPosed-manager.apk; do
    need_file "$PKG/$f"
done

# Integrity check: abort before running any payload if the package was corrupted
# or altered. SHA256SUMS itself is on the same shared storage, so this is an
# integrity check, not a signature; it should still be verified from a trusted
# host if the storage is untrusted.
if [ ! -f "$PKG/SHA256SUMS" ]; then
    die "SHA256SUMS missing; refusing to run an unverified package"
fi
_sumout=$(cd "$PKG" && sha256sum -c SHA256SUMS 2>&1)
_sumrc=$?
if [ "$_sumrc" -ne 0 ]; then
    printf '%s\n' "$_sumout" | tail -20 | tee -a "$LOG"
    die "package integrity check failed"
fi
say "package integrity: OK"

say "--- [1] staging exploit payload (0700 in /data/local/tmp) ---"
rm -f "$TMP/cve_gate.so" "$TMP/load_ko" "$TMP/fdchan_kernelsu.ko" \
      "$TMP/su_trusted" "$TMP/wlz_orig_policy" "$TMP/ksu_install_exploit.log" 2>/dev/null
cp -f "$BIN/cve_gate.so" "$TMP/cve_gate.so" || die "copy cve_gate.so failed"
cp -f "$BIN/load_ko" "$TMP/load_ko" || die "copy load_ko failed"
cp -f "$BIN/kernelsu.ko" "$TMP/fdchan_kernelsu.ko" || die "copy kernel module failed"
cp -f "$BIN/su_fdchan" "$TMP/su_trusted" || die "copy su failed"
cp -f "$BIN/wlz_orig_policy" "$TMP/wlz_orig_policy" || die "copy policy value failed"
chmod 0700 "$TMP/cve_gate.so" "$TMP/load_ko" "$TMP/fdchan_kernelsu.ko" "$TMP/su_trusted"
chmod 0600 "$TMP/wlz_orig_policy"

say "--- [2] temporary root ---"
LOADED=0
grep -q '^kernelsu ' /proc/modules 2>/dev/null && LOADED=1
ROOT_OK=0
if [ -x "$SU_TMP" ]; then
    if "$SU_TMP" -c id 2>/dev/null | grep -q 'uid=0'; then
        ROOT_OK=1
    fi
fi

if [ "$LOADED" -eq 1 ] && [ "$ROOT_OK" -eq 0 ]; then
    if [ -x /data/adb/su ] && /data/adb/su -c id 2>/dev/null | grep -q 'uid=0'; then
        ROOT_OK=1
    fi
fi

if [ "$LOADED" -eq 0 ]; then
    say "running cve_gate exploit (attempts=3)"
    OUT=$(ROOTSVC=1 SVC_SID=73 SVC_FINAL_INIT=1 SVC_CTX_NAME=off SVC_PERM=1 \
          EXPLOIT_ATTEMPTS=3 LD_PRELOAD="$TMP/cve_gate.so" /system/bin/true 2>&1)
    printf '%s\n' "$OUT" > "$TMP/ksu_install_exploit.log"
    printf '%s\n' "$OUT" | grep -iE 'exploit completed|slide=' | tail -5 | tee -a "$LOG"

    i=0
    while [ "$i" -lt 30 ]; do
        [ -s "$TMP/.cve_miscfops_poison" ] && break
        [ -x "$HU" ] && break
        sleep 1
        i=$((i + 1))
    done
    if [ -s "$TMP/.cve_miscfops_poison" ]; then
        printf '%s\n' "$OUT" | tail -25 | tee -a "$LOG" 2>/dev/null
        say "FATAL: exploit failed and left ashmem_misc.fops poisoned."
        say "Auto-rebooting now to recover a clean kernel; rerun setup.sh after reboot."
        sync
        (reboot 2>/dev/null || svc power reboot 2>/dev/null) || true
        sleep 5
        die "auto-reboot failed; power-cycle the phone manually"
    fi
    if [ ! -x "$HU" ]; then
        printf '%s\n' "$OUT" | tail -25 | tee -a "$LOG" 2>/dev/null
        say "exploit failed (no hu relay); auto-rebooting to a clean kernel, rerun setup.sh after boot."
        sync
        (reboot 2>/dev/null || svc power reboot 2>/dev/null) || true
        sleep 5
        die "exploit failed and auto-reboot did not run; power-cycle the phone manually"
    fi

    # HBN parity gate: the payload must have cleared checkroot_ref (SETIDS
    # counters) with readback verification right after the HKIP uid 0
    # transition, before exec/insmod.  Refuse to load the module otherwise.
    if ! printf '%s\n' "$OUT" | grep -q 'checkroot_ref cleared'; then
        printf '%s\n' "$OUT" | grep -iE 'checkroot_ref|rootsvc: worker|rootsvc: ready' | tail -8 | tee -a "$LOG"
        say "FATAL: exploit did not confirm checkroot_ref cleared (SETIDS); auto-rebooting clean."
        sync
        (reboot 2>/dev/null || svc power reboot 2>/dev/null) || true
        sleep 5
        die "checkroot_ref clear not confirmed; rerun setup.sh after reboot"
    fi
    printf '%s\n' "$OUT" | grep -o 'checkroot_ref cleared[^\r]*' | tail -1 | tee -a "$LOG"

    SLIDE=$(printf '%s\n' "$OUT" | grep -o 'slide=[0-9a-f]*' | tail -1 | cut -d= -f2)
    if [ -z "$SLIDE" ]; then
        say "slide missing in exploit log; trying kallsyms fallback"
        KADDR=$("$HU" 'echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null; grep -E " try_module_get$" /proc/kallsyms | head -1 | cut -d" " -f1; echo 2 > /proc/sys/kernel/kptr_restrict 2>/dev/null' 2>/dev/null | tail -1)
        if [ -n "$KADDR" ]; then
            SLIDE=$(printf '%x' $((0x$KADDR - 0xffffffc010233df0)))
        fi
    fi
    [ -n "$SLIDE" ] || die "could not determine kernel slide. Reboot and rerun."
    say "slide=0x$SLIDE"

    ORIG=$(cat "$TMP/wlz_orig_policy" 2>/dev/null | tr -d '\r\n ')
    MGR_UID=$(dumpsys package "$MGR_PKG" 2>/dev/null | grep -o 'userId=[0-9]*' | head -1 | cut -d= -f2)
    if [ -z "$MGR_UID" ]; then
        MGR_UID=0
        say "WARN: manager uid not found; using 0"
    fi
    say "manager_uid=$MGR_UID orig_policy=$ORIG"

    PARAMS="allow_shell=1 lio_fake_policy=1 lio_manager_uid=$MGR_UID ksu_bitmap_enabled=1 su_domain=auto su_path=/data/adb/su su_redirect_path=/data/adb/su sr_stat_redirect=1"
    if [ -n "$ORIG" ]; then
        PARAMS="$PARAMS ksps_rebind_addr=$ORIG"
    fi

    say "loading kernel module via hu"
    _lout=$("$HU" "$TMP/load_ko $TMP/fdchan_kernelsu.ko 0x$SLIDE $PARAMS" 2>&1)
    _lrc=$?
    printf '%s\n' "$_lout" | grep -E 'UND=|module loaded OK|load failed|errno' | sed 's/^/  /' | tee -a "$LOG"
    printf '%s\n' "$_lout" > "$TMP/ksu_install_load.log"
    [ "$_lrc" -eq 0 ] || die "load_ko failed rc=$_lrc"
    sleep 2
    grep -q '^kernelsu ' /proc/modules 2>/dev/null || die "kernelsu not present after load"
fi

if [ "$LOADED" -eq 1 ] && [ "$ROOT_OK" -eq 1 ]; then
    say "kernelsu already loaded; reusing temporary root"
fi

# Verify a usable root shell before touching /data/adb.
i=0
while [ "$i" -lt 20 ]; do
    if "$SU_TMP" -c id 2>/dev/null | grep -q 'uid=0'; then
        ROOT_OK=1
        break
    fi
    sleep 1
    i=$((i + 1))
done
[ "$ROOT_OK" -eq 1 ] || die "temporary root test failed (su uid != 0). Reboot and rerun."

say "--- [3] installing userspace/modules (root) ---"
# Work around WLZ zygote allowlist crash: if init leaks a non-allowlisted
# /dev/.dd_done fd across zygote exec, zygote64 aborts in
# FileDescriptorTable::Create (ZygoteFailure) and bootfail reboots the phone.
# Point /dev/.dd_done at allowlisted /dev/null so any inherited fd is harmless.
"$SU_TMP" -c "rm -f /dev/.dd_done 2>/dev/null; ln -s /dev/null /dev/.dd_done 2>/dev/null" 2>/dev/null
run_as_root "sh $PKG/internal/root_setup.sh"
_rc=$?
[ "$_rc" -eq 0 ] || die "root_setup failed rc=$_rc"

# UAPI pairing guard (kernel side): the wrapper's --self-check prints the
# module's GET_INFO uapi_version; it must be 7 for this package.
_sc=$("$SU_TMP" -c "/data/adb/ksu/bin/ksud --self-check" 2>&1)
printf '%s\n' "$_sc" | tee -a "$LOG" >/dev/null
case "$_sc" in
    *uapi_version=7*) say "uapi pairing: kernel module uapi_version=7" ;;
    *) die "kernel module UAPI mismatch (expected uapi_version=7): $_sc" ;;
esac

say "--- [4] success; cleaning staging and requesting soft reboot ---"
cleanup_tmp
sync
if [ -x /data/adb/su ]; then
    /data/adb/su -c "rm -f /dev/.dd_done 2>/dev/null; ln -s /dev/null /dev/.dd_done 2>/dev/null" 2>/dev/null
    /data/adb/su -c "/data/adb/ksu/bin/ksud soft-reboot" 2>&1 | tee -a "$LOG"
else
    die "installed /data/adb/su missing"
fi

say "SETUP_DONE: soft reboot requested; ZygiskNext and LSPosed will start after boot."
say "This is a temporary-root session; use clean.sh while root is still loaded to remove it."
exit 0
