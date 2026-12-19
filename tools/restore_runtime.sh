#!/system/bin/sh
# 在已有 root（/dev/.hagisk_dev/hu 可用）的前提下，加载 fdchan ko 恢复运行态。
# 前置：
#   - 已跑过提权链，/data/local/tmp 下有 load_ko / fdchan_kernelsu.ko；
#   - 建议同时推送 su_trusted（bin/su_fdchan 的副本）与 guard_runtime.sh，
#     这样即使 /data/adb/su 被替换，也能先通过 su_trusted+prctl 取得 root 后运行 guard。
LOG=/data/local/tmp/restore_runtime.log
: > "$LOG"
say() { echo "$@" | tee -a "$LOG"; }
T=/data/local/tmp
HU=/dev/.hagisk_dev/hu
MGR=me.weishu.kernelsu
MGR_ACT=me.weishu.kernelsu/.ui.MainActivity

# HBN parity: remove every staging file used by this flow from the
# world-accessible /data/local/tmp (persistent copies live in /data/adb).
cleanup_tmp() {
    rm -f "$T/cve_gate.so" "$T/load_ko" "$T/fdchan_kernelsu.ko"           "$T/su_trusted" "$T/guard_runtime.sh" "$T/enable_wd.sh"           "$T/wlz_orig_policy" "$T/restore_runtime.sh"           "$T/last_restore_load.log" "$T/restore_runtime.log"           "$T/escalate_wlz.sh" "$T/last_escalate.log"           "$T/fix_superuser_list.sh" 2>/dev/null
}
trap cleanup_tmp EXIT INT TERM

say "=== boot=$(cat /proc/sys/kernel/random/boot_id) ==="
[ -x "$HU" ] || { say "[!] 无 root，请先跑提权"; exit 2; }

SLIDE=$(grep -o 'slide=[0-9a-f]*' $T/last_escalate.log 2>/dev/null | tail -1 | cut -d= -f2)
[ -z "$SLIDE" ] && { say "[!] 提权日志无 slide"; exit 2; }
say "  slide=0x$SLIDE"

ORIG=$(cat "$T/wlz_orig_policy" 2>/dev/null | tr -d '\r\n ')
MGR_UID=$(dumpsys package me.weishu.kernelsu 2>/dev/null | grep -o 'userId=[0-9]*' | head -1 | cut -d= -f2)
[ -z "$MGR_UID" ] && MGR_UID=10237
say "  管理器 uid=$MGR_UID  原厂 policy=$ORIG"

# su_domain=auto (HBN step2) + HBN su_redirect (step3); su_redirect_path and
# sr_stat_redirect have defaults but are passed explicitly by the standard flow.
PARAMS="allow_shell=1 lio_fake_policy=1 lio_manager_uid=$MGR_UID ksu_bitmap_enabled=1 su_domain=auto su_path=/data/adb/su su_redirect_path=/data/adb/su sr_stat_redirect=1"
[ -n "$ORIG" ] && PARAMS="$PARAMS ksps_rebind_addr=$ORIG"

say "=== 加载 fdchan ko ==="
OUT=$("$HU" "$T/load_ko $T/fdchan_kernelsu.ko 0x$SLIDE $PARAMS" 2>&1)
echo "$OUT" | grep -E "UND=|module loaded OK|load failed|errno" | sed 's/^/  /' | tee -a "$LOG"
echo "$OUT" > $T/last_restore_load.log

sleep 2

# Run the filesystem guard as root. Prefer a fresh host-pushed su_trusted so
# a broken /data/adb/su can still be repaired via the prctl grant path.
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

# main.jar cache 权限由 guard_runtime.sh 的 manager-cache guard 项统一管理
# （默认 0711/0644，可用 guard --rollback-manager-cache 恢复 0700/0600）。
say "=== [5] manager cache 权限由 guard 管理（无需单独 chmod） ==="

# HBN parity: the manager overwrites /data/adb/ksud as a real file on startup.
# Let it initialize, then run the guard again so the symlink and file labels are
# restored before normal use.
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

say "=== [4] tracepoint 用户态看门狗状态（guard 已纳入标准流程） ==="
if [ -x /data/adb/enable_wd.sh ] && [ -x /data/adb/su ]; then
    /data/adb/su -c 'setsid sh /data/adb/enable_wd.sh </dev/null >/dev/null 2>&1 & sleep 1; p=""; for d in /proc/[0-9]*; do c=$(tr "\0" " " < $d/cmdline 2>/dev/null); case "$c" in *enable_wd.sh*) p="$p ${d##*/}";; esac; done; echo "enable_wd pid:$p"; echo -n enable=; cat /sys/kernel/tracing/events/raw_syscalls/sys_enter/enable' 2>&1 | tee -a "$LOG"
else
    say "  [!] /data/adb/enable_wd.sh 不存在或 su 不可用，跳过看门狗"
fi

say "=== 加载后状态 ==="
if [ -x /data/adb/su ]; then
    /data/adb/su -c '
echo "-- /dev/ksu_hbn --"; ls -l /dev/ksu_hbn 2>&1
echo "-- params --"; for p in su_domain su_path su_redirect_path sr_stat_redirect ksu_bitmap_enabled lio_manager_uid policy_store ksps_perm_types ksps_sidtab_ok ksps_avc_ok ksps_refresh_cnt ksps_avc_restore_cnt; do echo -n "$p="; cat /sys/module/kernelsu/parameters/$p 2>/dev/null; echo; done
echo "-- modules --"; grep -i kernelsu /proc/modules
' 2>&1 | tee -a "$LOG"
else
    say "[!] /data/adb/su 不可执行，无法读取加载后状态"
fi
say "=== getenforce=$(getenforce) ==="

say "=== module stages: post-fs-data=$MPF services=$MSVC ==="
if [ "$G1" -ne 0 ] || [ "$G2" -ne 0 ]; then
    say "=== RESTORE_DONE_GUARD_FAIL (guard1=$G1 guard2=$G2) ==="
    exit 1
fi
say "=== RESTORE_DONE ==="
