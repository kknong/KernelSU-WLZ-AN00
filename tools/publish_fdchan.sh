#!/system/bin/sh
# 重启后加载 fdchan ko：复用现有提权链，显式带 su 链路参数。
# 前置：已推送 cve_gate.so、load_ko、fdchan_kernelsu.ko；
#       建议同时推送 su_trusted（bin/su_fdchan 的副本）与 guard_runtime.sh。
LOG=/data/local/tmp/publish_fdchan.log
: > "$LOG"
say() { echo "$@" | tee -a "$LOG"; }
T=/data/local/tmp
HU=/dev/.hagisk_dev/hu
MGR=me.weishu.kernelsu
MGR_ACT=me.weishu.kernelsu/.ui.MainActivity

# Remove every staging file this script pushed/used (HBN parity: no root
# artifacts left in the world-accessible /data/local/tmp). The persistent
# copies live in /data/adb (su/ksu/bin, guard, watchdog).
cleanup_tmp() {
    rm -f "$T/cve_gate.so" "$T/load_ko" "$T/fdchan_kernelsu.ko" \
          "$T/su_trusted" "$T/guard_runtime.sh" "$T/enable_wd.sh" \
          "$T/wlz_orig_policy" "$T/publish_fdchan.sh" \
          "$T/ksud_wrapper" "$T/ksud.real" \
          "$T/last_publish_fdchan.log" "$T/last_fdchan_load.log" \
          "$T/publish_fdchan.log" "$T/escalate_wlz.sh" \
          "$T/last_escalate.log" 2>/dev/null
}
trap cleanup_tmp EXIT INT TERM

say "=== boot=$(cat /proc/sys/kernel/random/boot_id) ==="
say "=== [1] 提权 ==="
OUT=$(ROOTSVC=1 SVC_SID=73 SVC_FINAL_INIT=1 SVC_CTX_NAME=off SVC_PERM=1 \
      EXPLOIT_ATTEMPTS=3 LD_PRELOAD=$T/cve_gate.so /system/bin/true 2>&1)
echo "$OUT" > $T/last_publish_fdchan.log
echo "$OUT" | grep -iE "exploit completed|slide=" | tail -5 | tee -a "$LOG"

i=0
while [ $i -lt 30 ]; do [ -x "$HU" ] && break; sleep 1; i=$((i+1)); done
[ -x "$HU" ] || { say "提权失败（reboot 后重试）"; exit 2; }

# HBN parity gate: payload must have cleared checkroot_ref (SETIDS) with
# readback before exec/insmod; refuse to load the module otherwise.
if ! printf '%s\n' "$OUT" | grep -q 'checkroot_ref cleared'; then
  printf '%s\n' "$OUT" | grep -iE 'checkroot_ref|rootsvc: worker|rootsvc: ready' | tail -8 | tee -a "$LOG"
  say "FATAL: checkroot_ref clear not confirmed (SETIDS); aborting load"
  exit 2
fi
printf '%s\n' "$OUT" | grep -o 'checkroot_ref cleared[^\r]*' | tail -1 | tee -a "$LOG"

SLIDE=$(grep -o 'slide=[0-9a-f]*' $T/last_publish_fdchan.log | tail -1 | cut -d= -f2)

if [ -z "$SLIDE" ]; then
  say "  [!] 提权日志无 slide，改从 kallsyms 计算"
  KADDR=$("$HU" 'echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null; grep -E " try_module_get$" /proc/kallsyms | head -1 | cut -d" " -f1; echo 2 > /proc/sys/kernel/kptr_restrict 2>/dev/null' 2>/dev/null | tail -1)
  [ -n "$KADDR" ] && SLIDE=$(printf '%x' $((0x$KADDR - 0xffffffc010233df0)))
fi
[ -z "$SLIDE" ] && { say "slide 缺失"; exit 2; }
say "  slide=0x$SLIDE"

ORIG=$(cat "$T/wlz_orig_policy" 2>/dev/null | tr -d '\r\n ')
MGR_UID=$(dumpsys package me.weishu.kernelsu 2>/dev/null | grep -o 'userId=[0-9]*' | head -1 | cut -d= -f2)
[ -z "$MGR_UID" ] && MGR_UID=10237
say "  管理器 uid=$MGR_UID"
say "  原厂 policy=$ORIG"

# su_domain=auto (HBN step2) + HBN su_redirect (step3); su_redirect_path and
# sr_stat_redirect have defaults but are passed explicitly by the standard flow.
PARAMS="allow_shell=1 lio_fake_policy=1 lio_manager_uid=$MGR_UID ksu_bitmap_enabled=1 su_domain=auto su_path=/data/adb/su su_redirect_path=/data/adb/su sr_stat_redirect=1"
[ -n "$ORIG" ] && PARAMS="$PARAMS ksps_rebind_addr=$ORIG"

# Bootstrap the KernelSU userspace helper binaries when the device does not
# have them yet (normally deployed by tools/deploy_fdchan.sh; the sdcard
# one-click package installs them in root_setup.sh). Still using hu here:
# guard pre below replaces the relay with /data/adb/su and closes hu.
if [ ! -f /data/adb/ksu/bin/ksud ] && [ -x "$HU" ] &&
   [ -f "$T/ksud_wrapper" ] && [ -f "$T/ksud.real" ]; then
    say "=== [2b] 首次部署 ksud wrapper/real ==="
    "$HU" "mkdir -p /data/adb/ksu/bin; chmod 0711 /data/adb; chmod 0700 /data/adb/ksu; chmod 0755 /data/adb/ksu/bin; cp -f $T/ksud_wrapper /data/adb/ksu/bin/ksud; cp -f $T/ksud.real /data/adb/ksu/bin/ksud.real; chown 0:0 /data/adb/ksu/bin/ksud /data/adb/ksu/bin/ksud.real; chmod 0755 /data/adb/ksu/bin/ksud /data/adb/ksu/bin/ksud.real; chcon u:object_r:ksu_file:s0 /data/adb/ksu/bin/ksud /data/adb/ksu/bin/ksud.real 2>/dev/null; ln -sfn /data/adb/ksu/bin/ksud /data/adb/ksud; ls -l /data/adb/ksu/bin/ksud" 2>&1 | tee -a "$LOG"
fi


say "=== [2] 加载 fdchan ko ==="
OUT=$("$HU" "$T/load_ko $T/fdchan_kernelsu.ko 0x$SLIDE $PARAMS" 2>&1)
echo "$OUT" | grep -E "UND=|module loaded OK|load failed|errno" | sed 's/^/  /' | tee -a "$LOG"
echo "$OUT" > $T/last_fdchan_load.log

sleep 2

run_guard() {
    _stage=$1
    _guard=$T/guard_runtime.sh
    if [ ! -f "$_guard" ]; then
        _guard=/data/adb/ksu/bin/guard_runtime.sh
    fi
    for _r in "$T/su_trusted" /data/adb/su; do
        [ -x "$_r" ] || chmod 0755 "$_r" 2>/dev/null
        [ -x "$_r" ] || continue
        [ -r "$_guard" ] && chmod 0755 "$_guard" 2>/dev/null
        _out=$("$_r" -c "$_guard" 2>&1)
        _rc=$?
        if [ -n "$_out" ]; then
            printf '%s\n' "$_out" | tee -a "$LOG"
        fi
        if printf '%s\n' "$_out" | grep -q '^GUARD'; then
            say "  guard[$_stage] via $_r rc=$_rc"
            return $_rc
        fi
        say "  guard[$_stage] runner $_r did not reach guard (rc=$_rc), trying next"
    done
    say "[!] guard[$_stage]: 无可用 su/guard"
    return 1
}

# Run a KernelSU module lifecycle stage as root in PID 1's mount namespace.
# ksud mounts systemless modules in its caller's mount namespace, and a
# late-load loader may not share init's namespace; nsenter makes the mount
# visible system-wide. Fall back to a direct run if nsenter is unavailable.
run_module_stage() {
    _stage=$1
    _su=""
    for _r in /data/adb/su "$T/su_trusted"; do
        [ -x "$_r" ] || chmod 0755 "$_r" 2>/dev/null
        if [ -x "$_r" ]; then
            _su=$_r
            break
        fi
    done
    if [ -z "$_su" ]; then
        say "  [!] module[$_stage] skipped: no usable su"
        return 1
    fi
    if [ -x /system/bin/nsenter ]; then
        _cmd="/system/bin/nsenter -t 1 -m /data/adb/ksud $_stage"
        _ns=nsenter
    else
        _cmd="/data/adb/ksud $_stage"
        _ns=direct
    fi
    _out=$("$_su" -c "$_cmd" 2>&1)
    _rc=$?
    if [ -n "$_out" ]; then
        printf '%s\n' "$_out" | tee -a "$LOG"
    fi
    say "  module[$_stage] via $_su rc=$_rc ns=$_ns"
    return $_rc
}

say "=== [guard:1] 加载后的 /data/adb guard ==="
run_guard pre
G1=$?

say "=== [modules] late-load module stages (post-fs-data, services) ==="
run_module_stage post-fs-data
MPF=$?
run_module_stage services
MSVC=$?
say "  module stages: post-fs-data=$MPF services=$MSVC"

say "=== [3] 加载后状态 ==="
if [ -x /data/adb/su ]; then
  /data/adb/su -c '
echo "-- /dev/ksu_hbn --"; ls -l /dev/ksu_hbn 2>&1
echo "-- params --"; for p in su_domain su_path su_redirect_path sr_stat_redirect ksu_bitmap_enabled lio_manager_uid policy_store ksps_perm_types ksps_sidtab_ok ksps_avc_ok ksps_refresh_cnt ksps_avc_restore_cnt; do echo -n "$p="; cat /sys/module/kernelsu/parameters/$p 2>/dev/null; echo; done
echo "-- modules --"; grep -i kernelsu /proc/modules
' 2>&1 | tee -a "$LOG"
else
  say "[!] /data/adb/su 不可执行，无法读取加载后状态"
fi

say "=== [4] tracepoint 用户态看门狗状态（guard 已在 [guard:1] 纳入标准流程） ==="
if [ -x /data/adb/enable_wd.sh ] && [ -x /data/adb/su ]; then
  /data/adb/su -c 'setsid sh /data/adb/enable_wd.sh </dev/null >/dev/null 2>&1 & sleep 1; p=""; for d in /proc/[0-9]*; do c=$(tr "\0" " " < $d/cmdline 2>/dev/null); case "$c" in *enable_wd.sh*) p="$p ${d##*/}";; esac; done; echo "enable_wd pid:$p"; echo -n enable=; cat /sys/kernel/tracing/events/raw_syscalls/sys_enter/enable' 2>&1 | tee -a "$LOG"
else
  say "  [!] /data/adb/enable_wd.sh 不存在或 su 不可用，跳过看门狗"
fi

# HBN parity: let the manager initialize (it writes /data/adb/ksud as a real
# file), then run the guard again to restore the symlink and labels.
say "=== [manager] 重启管理器并等待初始化 ==="
am force-stop "$MGR" >/dev/null 2>&1
am start -n "$MGR_ACT" >/dev/null 2>&1
i=0
while [ "$i" -lt 10 ]; do
    pidof "$MGR" >/dev/null 2>&1 && break
    sleep 1
    i=$((i + 1))
done
if pidof "$MGR" >/dev/null 2>&1; then
    say "  manager pid=$(pidof "$MGR" 2>/dev/null)"
    sleep 5
else
    say "[!] manager 未启动（或 am 权限不足），继续执行 post-manager guard"
fi

say "=== [guard:2] 管理器初始化后的 guard ==="
run_guard post-manager
G2=$?

say "=== module stages: post-fs-data=$MPF services=$MSVC ==="
if [ "$G1" -ne 0 ] || [ "$G2" -ne 0 ]; then
  say "=== FDCHAN_PUBLISH_GUARD_FAIL (guard1=$G1 guard2=$G2) ==="
  exit 1
fi

say "=== FDCHAN_PUBLISH_DONE ==="
