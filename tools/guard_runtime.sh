#!/system/bin/sh
# su/ksud exposure guard for /data/adb.
# HBN-parity (and stricter) superuser helper. Run as root after the module is
# loaded and, ideally, again after the manager has finished starting.
#
# Repairs:
#   - /data/adb 0711 root:root system_file
#   - /data/adb/su regular root-owned 0755 system_file, restored from trusted
#     copy if the sha256 does not match the expected build
#   - /data/adb/ksu/bin/su_fdchan trusted copy synced from a verified source
#   - /data/adb/ksud symlink -> /data/adb/ksu/bin/ksud (manager real-file
#     overwrites are preserved as ksud.mgr_bak)
#   - ksud wrapper/ksud.real root-owned 0755 ksu_file (target labels are what
#     SELinux uses for exec; a symlink's own label is not used here)
#   - /data/adb/ksu, modules, modules_update, post-fs-data.d, service.d 0700
#   - /dev/ksu_hbn 0600 root:root device
#   - restore the module-signature gate after the loader's transient clear:
#     /sys/module/module/parameters/sig_enforce is put back to Y (1) so future
#     module loads obey MODULE_SIG_FORCE again.
#   - managed SELinux policy health (HBN parity):
#       * policy_store=active/restored (module-managed): query su --policy-status,
#         auto-rebind via su --policy-rebind when inactive or mis-anchored to the
#         recorded stock policy (orig), auto-restore avc_ok via su --policy-avcback
#         with fallback to the resident RW channel (`hu_rw --rw 'priv avcback'`);
#       * legacy payload fake-policydb mode: avcback via the RW channel;
#       * warns on all-permissive fallback (perm_mode=all) and sidtab drift.
#   - --rollback: hot rollback to the stock Enforcing policy via
#     su --policy-restore (module-managed) or `hu_rw --rw 'priv unperm'`
#     (payload-only); exits 0 on confirmed Enforcing, 4 otherwise.
#   - manager cache item: default enforces the secure 0700/0700/0600 app-private
#     modes (the root profile carries full ambient caps, so libsu's root server
#     can read main.jar; verified A/B 2026-12-19); --legacy-manager-cache applies
#     the old 0711/0644 workaround for manager builds without ambient caps;
#     --rollback-manager-cache restores the secure modes (and exits 0);
#     --no-manager-cache skips the item.
#   - escalation backdoor hardening: keep the resident kernel RW channel
#     (@wlz_rw_v1, root-only peer check) alive, install a root-only client to
#     /data/adb/ksu/bin/hu_rw, close the legacy wlz_hu_v3 command/pty channel
#     through `--rw huoff`, delete /dev/.hagisk_dev files and close the
#     directory to 0700 root:root (--no-backdoor skips).
#   - HBN guard parity modes (2026-12-18 step14):
#       * default (--mode auto): repair as needed, avcback + %sys sampling;
#       * --check / --mode check: strict zero-write read-only health check
#         (exit 0 OK / 2 warn / 3 fail / 5 module not loaded);
#       * --repair / --mode repair: force re-anchor via su --policy-rebind
#         (orig if alive, else 0x0), unconditional avcback + repair;
#       * --rollback / --mode rollback: hot rollback to stock Enforcing;
#       * --sys-limit PCT (default 120): %sys warning threshold;
#       * --skip-perms-fix: skip /data/adb & exposure permission repairs;
#       * if su is unavailable but the module is loaded, repair /data/adb via
#         the module su private entry (prctl grant; no holder `priv su`) and
#         force rebind.
#     Warnings (avc_ok=0 after avcback, high %sys) exit 2; hard failures exit 3.
#
# The trusted su candidates are checked against EXPECTED_SU; this is the
# anchor against a manager or app replacing /data/adb/su with another su.
# Update EXPECTED_SU when the su_fdchan build changes.

set -u

ADB=/data/adb
SU=$ADB/su
KSU=$ADB/ksu
KBIN=$KSU/bin
KSUD=$ADB/ksud
KSUD_TGT=$KBIN/ksud
KSUD_REAL=$KBIN/ksud.real
KSUD_BAK=$KBIN/ksud.mgr_bak
SU_TRUSTED=$KBIN/su_fdchan
GUARD=$KBIN/guard_runtime.sh
HBN_NODE=/dev/ksu_hbn
MGR_PKG=me.weishu.kernelsu
HU_DIR=/dev/.hagisk_dev
HU_SOCK=wlz_hu_v3
HU_RW=$KBIN/hu_rw
RW_SOCK=wlz_rw_v1
ORIG_FILE=/data/local/tmp/wlz_orig_policy
ORIG_BAK=$KBIN/wlz_orig_policy

# SHA256 of bin/su_fdchan (3.3.2-fdchan:KernelSU, prctl-first grant + HBN-style
# --info/--list/--allow/--deny/--audit, policy ctl ops, -Z/-cn/--context).
EXPECTED_SU=933cd22ae66a309348ab7ac509ea892170d45541e852a26e0dfae9ded421d4ee

# WLZ working labels. /data/adb is deliberately system_file here (HBN's
# system_data_file is not used on this device; system_file is what the shell
# and the existing sucompat/stat-redirect path expect).
LBL_SYSTEM=u:object_r:system_file:s0
LBL_KSU=u:object_r:ksu_file:s0
LBL_DEVICE=u:object_r:device:s0

QUIET=0
NO_EXEC=0
NO_POLICY=0
POL_ONLY=0
NO_WD=0
NO_MGR_CACHE=0
LEGACY_MGR_CACHE=0
ROLLBACK_MGR_CACHE=0
NO_BACKDOOR=0
ROLLBACK=0
MODE=auto
FORCE_REPAIR=0
CHECK_ONLY=0
SYS_LIMIT=120
SKIP_PERMS=0
while [ $# -gt 0 ]; do
    case "$1" in
        --quiet) QUIET=1 ;;
        --no-exec) NO_EXEC=1 ;;
        --no-policy) NO_POLICY=1 ;;
        --policy-only) POL_ONLY=1 ;;
        --no-wd) NO_WD=1 ;;
        --no-manager-cache) NO_MGR_CACHE=1 ;;
        --legacy-manager-cache) LEGACY_MGR_CACHE=1 ;;
        --rollback-manager-cache) ROLLBACK_MGR_CACHE=1 ;;
        --no-backdoor) NO_BACKDOOR=1 ;;
        --rollback) ROLLBACK=1; MODE=rollback ;;
        --check) MODE=check ;;
        --repair) MODE=repair ;;
        --mode)
            shift
            [ $# -gt 0 ] || { echo "GUARD_FAIL: --mode requires an argument"; exit 2; }
            MODE=$1
            ;;
        --mode=*) MODE=${1#--mode=} ;;
        --sys-limit)
            shift
            [ $# -gt 0 ] || { echo "GUARD_FAIL: --sys-limit requires an argument"; exit 2; }
            SYS_LIMIT=$1
            ;;
        --sys-limit=*) SYS_LIMIT=${1#--sys-limit=} ;;
        --skip-perms-fix) SKIP_PERMS=1 ;;
        *)
            echo "GUARD_FAIL: unknown argument: $1"
            exit 2
            ;;
    esac
    shift
done

case "$MODE" in
    auto) ;;
    check) CHECK_ONLY=1 ;;
    repair) FORCE_REPAIR=1 ;;
    rollback) ROLLBACK=1 ;;
    *)
        echo "GUARD_FAIL: invalid mode: $MODE (expected auto|check|repair|rollback)"
        exit 2
        ;;
esac
case "$SYS_LIMIT" in
    ''|*[!0-9]*)
        echo "GUARD_FAIL: invalid --sys-limit: $SYS_LIMIT"
        exit 2
        ;;
esac

fail=0
warn_count=0
fixes=0
USED_PRIV_SU=0
AVC_RESTORED=0

say() {
    [ "$QUIET" -eq 1 ] || echo "GUARD: $*"
}
fix() {
    fixes=$((fixes + 1))
    echo "GUARD_FIX: $*"
}
warn() {
    fail=1
    echo "GUARD_FAIL: $*"
}
gwarn() {
    warn_count=$((warn_count + 1))
    echo "GUARD_WARN: $*"
}

hash_of() {
    sha256sum "$1" 2>/dev/null | cut -d' ' -f1
}

# --- resident kernel RW channel client (@wlz_rw_v1) ------------------------
# HBN @hbn-rw parity: guard uses `hu_rw --rw '<cmd>'` for avcback / rollback /
# permfix fallback.  The root-only client copy is installed by harden_backdoor;
# before that the exploit-deployed /dev/.hagisk_dev/hu is used.
rw_cmd() {
    _bin=""
    if [ -x "$HU_RW" ]; then
        _bin=$HU_RW
    elif [ -x "$HU_DIR/hu" ]; then
        _bin=$HU_DIR/hu
    fi
    [ -n "$_bin" ] || return 3
    "$_bin" --rw "$1" 2>/dev/null
}

rw_alive() {
    _ri=$(rw_cmd info 2>/dev/null)
    case "$_ri" in
        *rw_fd=*) return 0 ;;
    esac
    return 1
}

# HBN guard parity: if su is unavailable but the module is loaded, repair
# /data/adb via a private module-su entry (prctl kernel grant; no holder
# `priv su`, which would repeat the HKIP uid transition and bump SETIDS).
run_module_su_entry() {
    _cmd=$1
    for _src in /data/local/tmp/su_trusted /data/local/tmp/su_fdchan "$SU_TRUSTED" "$SU"; do
        [ -f "$_src" ] || continue
        [ "$(hash_of "$_src")" = "$EXPECTED_SU" ] || continue
        _entry=""
        case "$_src" in
            /data/local/tmp/*) _entry=$_src ;;
            *)
                _entry=/data/local/tmp/.ksu_su_entry
                rm -f "$_entry" 2>/dev/null
                if cat "$_src" > "$_entry" 2>/dev/null; then
                    chmod 0755 "$_entry" 2>/dev/null
                    chcon "$LBL_SYSTEM" "$_entry" 2>/dev/null
                else
                    rm -f "$_entry" 2>/dev/null
                    continue
                fi
                ;;
        esac
        _o=$("$_entry" -c "$_cmd; echo __MODULE_SU_OK" 2>&1)
        [ "$_entry" = "/data/local/tmp/.ksu_su_entry" ] && rm -f "$_entry" 2>/dev/null
        case "$_o" in
            *__MODULE_SU_OK*)
                printf '%s\n' "$_o" | grep -v '^__MODULE_SU_OK$'
                return 0
                ;;
        esac
    done
    return 1
}

# HBN guard parity: repair /data/adb via the module su private entry instead
# of holder `priv su`, then force a policy re-anchor (same as HBN Invoke-ModuleSu).
try_rw_permfix() {
    say "su/perms inaccessible; HBN module su private entry permfix (no holder priv su)"
    _o=$(run_module_su_entry "chmod 0711 /data/adb; chmod 0700 /data/adb/ksu 2>/dev/null; chmod 0700 /data/adb/modules 2>/dev/null; chmod 0700 /data/adb/lspd 2>/dev/null; chmod 0700 /data/adb/zygisksu 2>/dev/null; chmod 0700 /data/adb/post-fs-data.d 2>/dev/null; chmod 0700 /data/adb/service.d 2>/dev/null; chmod 0600 /dev/ksu_hbn 2>/dev/null")
    _rc=$?
    if [ "$_rc" -ne 0 ]; then
        say "module su private entry permfix failed (holder priv su disabled)"
        return 1
    fi
    say "module su permfix: ${_o:-OK}"
    USED_PRIV_SU=1
    return 0
}

# HBN performance tier: parse the %sys field from `top -n 1 -b -m 1`.
# Sets TOP_LINE (raw line) and SYS_PCT (-1 when unavailable).
sample_sys_pct() {
    TOP_LINE=$(top -n 1 -b -m 1 2>/dev/null | grep -m1 '%cpu' | tr -d '\r')
    [ -n "$TOP_LINE" ] || TOP_LINE=$(top -n 1 -b 2>/dev/null | grep -m1 '%cpu' | tr -d '\r')
    SYS_PCT=-1
    case "$TOP_LINE" in
        *%sys*)
            _sp=$(printf '%s\n' "$TOP_LINE" | sed -n 's/.*[^0-9]\([0-9][0-9]*\)%sys.*/\1/p')
            case "$_sp" in
                ''|*[!0-9]*) ;;
                *) SYS_PCT=$_sp ;;
            esac
            ;;
    esac
}

orig_policy_addr() {
    _ov=""
    if [ -r "$ORIG_FILE" ]; then
        _ov=$(tr -d ' \r\n' < "$ORIG_FILE" 2>/dev/null)
    fi
    if [ -z "$_ov" ] && [ -r "$ORIG_BAK" ]; then
        _ov=$(tr -d ' \r\n' < "$ORIG_BAK" 2>/dev/null)
    fi
    case "$_ov" in
        0x*|0X*) printf '%s\n' "$_ov" ;;
        *) printf '' ;;
    esac
}

# Probe the recorded stock policy object through the RW channel: the first
# word must be a kernel sidtab pointer (top 16 bits 0xffff).
orig_alive() {
    _oa=$1
    case "$_oa" in 0x*|0X*) ;; *) return 1 ;; esac
    rw_alive || return 1
    _hex=$(rw_cmd "read $_oa 0x10" 2>/dev/null | tr -d '\r\n')
    case "$_hex" in
        *[!0-9a-fA-F]*|"") return 1 ;;
    esac
    [ "${#_hex}" -ge 16 ] || return 1
    _tail=$(printf '%s' "$_hex" | cut -c13-16)
    [ "$_tail" = "ffff" ]
}

# --- managed SELinux policy health (HBN parity) ----------------------------
check_policy_health() {
    [ "$NO_POLICY" -eq 1 ] && return
    _pm=/sys/module/kernelsu/parameters
    [ -d "$_pm" ] || { warn "policy params missing (module not loaded?)"; return; }

    _ps=$(cat "$_pm/policy_store" 2>/dev/null | tr -d '\r\n')
    _avc=$(cat "$_pm/ksps_avc_ok" 2>/dev/null | tr -d '\r\n')
    _sid=$(cat "$_pm/ksps_sidtab_ok" 2>/dev/null | tr -d '\r\n')
    _anom=$(cat "$_pm/ksps_anomaly_cnt" 2>/dev/null | tr -d '\r\n')
    _types=$(cat "$_pm/ksps_perm_types" 2>/dev/null | tr -d '\r\n')
    _alert=$(cat "$_pm/ksps_alert" 2>/dev/null | tr -d '\r\n')

    _st=""
    if [ -x "$SU" ]; then
        _st=$("$SU" --policy-status 2>/dev/null | tr -d '\r')
    fi
    say "policy store=$_ps avc_ok=$_avc sidtab_ok=$_sid anomaly=$_anom types=$_types alert=${_alert:-n/a}"
    [ -n "$_st" ] && say "policy status: $_st"

    _active=""
    _real=""
    case "$_st" in
        *active=1*) _active=1 ;;
        *active=0*) _active=0 ;;
    esac
    case "$_st" in
        *real=0x*) _real=$(printf '%s\n' "$_st" | sed -n 's/.*real=0x\([0-9a-fA-F]*\).*/0x\1/p') ;;
    esac
    case "$_st" in
        *avc_ok=0*) _avc=0 ;;
        *avc_ok=1*) _avc=1 ;;
    esac
    case "$_st" in
        *sidtab_ok=0*) _sid=0 ;;
        *sidtab_ok=1*) _sid=1 ;;
    esac
    case "$_st" in
        *perm_mode=all*) _types="all" ;;
    esac
    _orig=$(orig_policy_addr)

    if [ "$_ps" = "active" ] || [ "$_ps" = "restored" ]; then
        # ---- module-managed policy clone ----
        if [ "$FORCE_REPAIR" -eq 1 ] || [ "$USED_PRIV_SU" -eq 1 ]; then
            if [ -x "$SU" ]; then
                _arg="0x0"
                if [ -n "$_orig" ] && orig_alive "$_orig"; then
                    _arg=$_orig
                fi
                say "policy repair: force re-anchor via su --policy-rebind $_arg"
                _rb=$("$SU" --policy-rebind "$_arg" 2>&1 | tr -d '\r')
                say "policy rebind: $_rb"
                _st=$_rb
                case "$_st" in
                    *active=1*) _active=1 ;;
                    *active=0*) _active=0 ;;
                esac
                _real=$(printf '%s\n' "$_st" | sed -n 's/.*real=0x\([0-9a-fA-F]*\).*/0x\1/p')
                case "$_st" in
                    *sidtab_ok=0*) _sid=0 ;;
                    *sidtab_ok=1*) _sid=1 ;;
                esac
                case "$_st" in
                    *avc_ok=0*) _avc=0 ;;
                    *avc_ok=1*) _avc=1 ;;
                esac
                case "$_st" in
                    *perm_mode=all*) _types="all" ;;
                esac
                case "$_rb" in
                    *active=1*) fix "policy re-anchored via --policy-rebind $_arg" ;;
                    *) warn "policy repair rebind failed: $_rb" ;;
                esac
            else
                warn "policy repair requested but su is not executable"
            fi
        fi
        if [ "$_active" != "1" ]; then
            if [ -x "$SU" ]; then
                _arg="0x0"
                if [ -n "$_orig" ] && orig_alive "$_orig"; then
                    _arg=$_orig
                fi
                say "policy inactive; running su --policy-rebind $_arg"
                _rb=$("$SU" --policy-rebind "$_arg" 2>&1 | tr -d '\r')
                say "policy rebind: $_rb"
                case "$_rb" in *active=1*) _active=1 ;; esac
                _st=$_rb
                case "$_st" in
                    *sidtab_ok=0*) _sid=0 ;;
                    *sidtab_ok=1*) _sid=1 ;;
                esac
                case "$_st" in
                    *avc_ok=0*) _avc=0 ;;
                    *avc_ok=1*) _avc=1 ;;
                esac
                case "$_st" in
                    *perm_mode=all*) _types="all" ;;
                esac
            fi
            if [ "$_active" != "1" ]; then
                warn "module policy store not active (state=$_ps)"
            fi
        elif [ -n "$_orig" ] && [ -n "$_real" ] && [ "$_real" != "$_orig" ]; then
            if orig_alive "$_orig" && [ -x "$SU" ]; then
                say "policy real=$_real != orig=$_orig; re-anchoring via su --policy-rebind $_orig"
                _rb=$("$SU" --policy-rebind "$_orig" 2>&1 | tr -d '\r')
                say "policy rebind: $_rb"
                case "$_rb" in
                    *active=1*) fix "policy re-anchored to stock orig=$_orig" ;;
                    *) warn "policy rebind to orig=$_orig failed: $_rb" ;;
                esac
            fi
        fi

        if [ "$_sid" = "0" ]; then
            warn "policy sidtab_ok=0 (type resolution unhealthy)"
        fi
        case "$_types" in
            all*|*6144*) warn "policy perm_types=$_types (all-permissive fallback!)" ;;
        esac
        case "$_alert" in
            ""|ok) ;;
            *) gwarn "policy alert=$_alert (avc/sidtab/permissive anomaly)" ;;
        esac
        if [ -n "$_anom" ] && [ "$_anom" != "0" ]; then
            say "policy anomaly_cnt=$_anom"
        fi

        _avc_before=$_avc
        _done=0
        if [ -x "$SU" ]; then
            _o=$("$SU" --policy-avcback 2>&1 | tr -d '\r')
            say "policy avcback: $_o"
            case "$_o" in
                *avc_ok=1*) _avc=1; _done=1 ;;
            esac
        fi
        if [ "$_done" -eq 0 ]; then
            # HBN parity: do not fall back to holder `priv avcback`; the
            # module-managed policy path must stay on su --policy-avcback.
            say "su --policy-avcback did not confirm avc_ok=1; holder priv avcback fallback disabled (HBN parity, avoids re-accumulating SETIDS)"
        fi
        if [ "$_avc" = "1" ]; then
            AVC_RESTORED=1
            if [ "$_avc_before" = "0" ]; then
                fix "policy AVC restored (avc_ok=1)"
            fi
        else
            gwarn "policy avc_ok=0 after avcback"
        fi
    else
        # ---- legacy / payload-only fake policydb mode ----
        if rw_alive; then
            say "legacy policy mode (payload fake policydb); rw channel alive"
            if [ "$_avc" = "0" ] || [ -z "$_avc" ]; then
                _o=$(rw_cmd 'priv avcback' 2>/dev/null | tr -d '\r')
                say "rw priv avcback: $_o"
            fi
        elif [ "$_ps" = "off" ] || [ -z "$_ps" ]; then
            warn "policy store off and rw channel offline (no policy management)"
        fi
    fi
}

# --- hot rollback to the stock Enforcing policy ----------------------------
do_rollback() {
    _pm=/sys/module/kernelsu/parameters
    _ps=""
    [ -d "$_pm" ] && _ps=$(cat "$_pm/policy_store" 2>/dev/null | tr -d '\r\n')
    say "rollback: policy_store=$_ps"

    if [ -x "$SU" ]; then
        _st=$("$SU" --policy-status 2>/dev/null | tr -d '\r')
        _orig=$(orig_policy_addr)
        _real=$(printf '%s\n' "$_st" | sed -n 's/.*real=0x\([0-9a-fA-F]*\).*/0x\1/p')
        if [ -n "$_orig" ] && [ -n "$_real" ] && [ "$_real" != "$_orig" ] &&
           orig_alive "$_orig"; then
            say "rollback: re-anchoring to orig=$_orig first"
            _rb=$("$SU" --policy-rebind "$_orig" 2>&1 | tr -d '\r')
            say "rollback rebind: $_rb"
        fi
        _out=$("$SU" --policy-restore 2>&1 | tr -d '\r')
        echo "GUARD_ROLLBACK_INFO: su --policy-restore: $_out"
        _ps2=""
        [ -d "$_pm" ] && _ps2=$(cat "$_pm/policy_store" 2>/dev/null | tr -d '\r\n')
        _enf=$(getenforce 2>/dev/null)
        _ok=0
        if [ "$_ps2" = "restored" ] && [ "$_enf" = "Enforcing" ]; then
            _ok=1
        fi
        case "$_out" in
            *"active=0 clone=0x0"*)
                [ "$_enf" = "Enforcing" ] && _ok=1
                ;;
        esac
        if [ "$_ok" -eq 1 ]; then
            echo "GUARD_ROLLBACK_OK: module switched back to stock Enforcing policy (policy_store=$_ps2 getenforce=$_enf)"
            exit 0
        fi
        echo "GUARD_ROLLBACK_INFO: module restore not confirmed (policy_store=$_ps2 getenforce=$_enf)"
    fi

    if rw_alive; then
        _out=$(rw_cmd 'priv unperm' 2>/dev/null | tr -d '\r')
        echo "GUARD_ROLLBACK_INFO: rw priv unperm: $_out"
        _enf=$(getenforce 2>/dev/null)
        if [ "$_enf" = "Enforcing" ]; then
            echo "GUARD_ROLLBACK_OK: payload restored stock policy+AVC (getenforce=$_enf)"
            exit 0
        fi
        echo "GUARD_ROLLBACK_INFO: getenforce=$_enf"
    else
        echo "GUARD_ROLLBACK_INFO: rw channel offline"
    fi

    echo "GUARD_ROLLBACK_FAIL: hot rollback failed; reboot to restore stock SELinux policy"
    exit 3
}

# --- manager cache permissions (rollback-able guard item) ------------------
# libsu's root server runs as uid 0 and reads
# /data/user*/0/<pkg>/cache/main.jar.  The module's root profile now carries
# full cap_inheritable/cap_ambient/cap_effective (HBN parity), so the root
# server can read the jar with the app-private 0700/0600 modes; the old
# 0711/0644 workaround is no longer needed (2026-12-19 A/B: RootServerMain
# loads main.jar and serves getUserIds/getPackages with 0600).
# Default: enforce secure 0700/0700/0600.
# --legacy-manager-cache: apply the old 0711/0644 workaround.
check_manager_cache() {
    [ "$NO_MGR_CACHE" -eq 1 ] && return
    if [ "$LEGACY_MGR_CACHE" -eq 1 ]; then
        _wm=711
        _wj=644
    else
        _wm=700
        _wj=600
    fi
    for _base in /data/user_de/0/$MGR_PKG /data/user/0/$MGR_PKG; do
        [ -d "$_base" ] || continue
        _cur=$(stat -c '%a' "$_base" 2>/dev/null)
        if [ "$_cur" != "$_wm" ]; then
            if chmod 0"$_wm" "$_base" 2>/dev/null; then
                fix "manager cache: $_base $_cur -> $_wm"
            else
                warn "manager cache: chmod $_base failed"
            fi
        fi
        if [ -d "$_base/cache" ]; then
            _cur=$(stat -c '%a' "$_base/cache" 2>/dev/null)
            if [ "$_cur" != "$_wm" ]; then
                if chmod 0"$_wm" "$_base/cache" 2>/dev/null; then
                    fix "manager cache: $_base/cache $_cur -> $_wm"
                else
                    warn "manager cache: chmod $_base/cache failed"
                fi
            fi
            if [ -f "$_base/cache/main.jar" ]; then
                _cur=$(stat -c '%a' "$_base/cache/main.jar" 2>/dev/null)
                if [ "$_cur" != "$_wj" ]; then
                    if chmod 0"$_wj" "$_base/cache/main.jar" 2>/dev/null; then
                        fix "manager cache: $_base/cache/main.jar $_cur -> $_wj"
                    else
                        warn "manager cache: chmod $_base/cache/main.jar failed"
                    fi
                fi
            fi
        fi
    done
}

rollback_manager_cache() {
    for _base in /data/user_de/0/$MGR_PKG /data/user/0/$MGR_PKG; do
        [ -d "$_base" ] || continue
        if [ -d "$_base/cache" ]; then
            chmod 0700 "$_base/cache" 2>/dev/null
            [ -f "$_base/cache/main.jar" ] && chmod 0600 "$_base/cache/main.jar" 2>/dev/null
        fi
        chmod 0700 "$_base" 2>/dev/null
        echo "GUARD_INFO: manager cache $_base -> $(stat -c '%a' "$_base" 2>/dev/null)/cache=$(stat -c '%a' "$_base/cache" 2>/dev/null) jar=$(stat -c '%a' "$_base/cache/main.jar" 2>/dev/null)"
    done
    echo "GUARD_MANAGER_CACHE_ROLLBACK_OK"
    exit 0
}

# --- escalation backdoor tightening (hu relay -> resident RW channel) ------
# The exploit leaves /dev/.hagisk_dev (0777) with a world-executable hu relay
# and an unauthenticated abstract socket wlz_hu_v3.  Once the module is loaded
# and /data/adb/su works the legacy command channel is no longer needed:
#   * preserve a root-only client copy at /data/adb/ksu/bin/hu_rw (0700);
#   * ask the resident relay to close wlz_hu_v3 (`--rw huoff`) while keeping
#     the root-only kernel RW socket wlz_rw_v1 alive (HBN @hbn-rw parity);
#   * delete hu/su.cmd/su.out/hu.* and close the directory to 0700 root:root.
stop_hu_socket() {
    _found=0
    _stop_guard=0
    while [ "$_stop_guard" -lt 2 ] && [ "$_found" -eq 0 ]; do
        _stop_guard=$((_stop_guard + 1))
        _inode=""
        if [ -r /proc/net/unix ]; then
            _savedifs=$IFS
            while read -r _line; do
                case "$_line" in
                    *"$HU_SOCK"*)
                        set -- $_line
                        _inode=$7
                        break
                        ;;
                esac
            done < /proc/net/unix
            IFS=$_savedifs
        fi
        [ -n "$_inode" ] || break
        _pids=""
        for _p in /proc/[0-9]*; do
            [ -d "$_p/fd" ] || continue
            if ls -l "$_p/fd" 2>/dev/null | grep -q "socket:\[$_inode\]"; then
                _pids="$_pids ${_p##*/}"
            fi
        done
        if [ -n "$_pids" ]; then
            for _pid in $_pids; do
                if kill -9 "$_pid" 2>/dev/null; then
                    fix "backdoor: killed $HU_SOCK listener pid=$_pid"
                fi
            done
            sleep 1
        else
            break
        fi
        _found=0
    done
}

# --- Huawei STP root status refresh -------------------------------------
# HBN parity: the exploit payload zeroes checkroot_ref (SETIDS) via the kernel
# write primitive and verifies it by readback right after the HKIP uid 0
# transition, before exec/insmod; the module carries no checkroot code.  Here
# we refresh the STP status table so any stale RISK entry is replaced with
# SAFE and clear the persisted root-status property.  Zero-write in --check mode.
neutralize_root_status() {
    if [ "$MODE" -eq 1 ]; then
        _rs=$(getprop persist.sys.root.status 2>/dev/null)
        if [ -n "$_rs" ] && [ "$_rs" != "0" ]; then
            warn "persist.sys.root.status=$_rs (expected 0; will clear in auto mode)"
        fi
        return 0
    fi
    if [ -w /proc/kernel_stp ]; then
        if echo 0xffffffff > /proc/kernel_stp 2>/dev/null; then
            sleep 1
            fix "STP root status refreshed (checkroot_ref cleared by payload)"
        else
            warn "could not trigger /proc/kernel_stp refresh"
        fi
    else
        warn "/proc/kernel_stp not writable (module not loaded?)"
    fi
    if [ "$(getprop persist.sys.root.status 2>/dev/null)" != "0" ]; then
        if command -v setprop >/dev/null 2>&1; then
            setprop persist.sys.root.status 0 2>/dev/null && \
                fix "persist.sys.root.status -> 0" || \
                warn "setprop persist.sys.root.status 0 failed"
        else
            warn "setprop unavailable; persist.sys.root.status not cleared"
        fi
    fi
}


harden_backdoor() {
    [ "$NO_BACKDOOR" -eq 1 ] && return
    # Keep a root-only copy of the RW client before removing the shell-visible
    # one; /data/adb/ksu/bin is 0755 root:root and the file is 0700.
    if [ -f "$HU_DIR/hu" ] && [ ! -L "$HU_DIR/hu" ]; then
        if [ ! -f "$HU_RW" ] || [ -L "$HU_RW" ] ||
           [ "$(hash_of "$HU_RW")" != "$(hash_of "$HU_DIR/hu")" ]; then
            if install_file "$HU_DIR/hu" "$HU_RW" "$LBL_SYSTEM" 0700; then
                fix "rw client installed to $HU_RW"
            fi
        fi
    fi
    if [ -f "$HU_RW" ] && [ ! -L "$HU_RW" ]; then
        ensure_file "$HU_RW" 700 "$LBL_SYSTEM"
    fi

    if [ -d "$HU_DIR" ]; then
        _rw_up=0
        if rw_alive; then
            _rw_up=1
            rw_cmd 'huoff' >/dev/null 2>&1
            _i=0
            while [ "$_i" -lt 10 ] && grep -q "$HU_SOCK" /proc/net/unix 2>/dev/null; do
                sleep 0.2
                _i=$((_i + 1))
            done
        fi
        if grep -q "$HU_SOCK" /proc/net/unix 2>/dev/null; then
            # huoff unsupported (old payload) or relay wedged: fall back to
            # killing the listener; this also drops the RW channel.
            stop_hu_socket
            if grep -q "$HU_SOCK" /proc/net/unix 2>/dev/null; then
                warn "backdoor: $HU_SOCK socket still present"
            fi
        fi
        for _f in hu su.cmd su.out su.pending ROOT_SUCCESS fork_id.txt gid0.dbg \
                  hu.in hu.out hu.win hu.ctl hu.exit; do
            [ -e "$HU_DIR/$_f" ] || [ -L "$HU_DIR/$_f" ] || continue
            if rm -f "$HU_DIR/$_f" 2>/dev/null; then
                fix "backdoor: removed $HU_DIR/$_f"
            else
                warn "backdoor: rm $HU_DIR/$_f failed"
            fi
        done
        _cur=$(stat -c '%u:%g:%a' "$HU_DIR" 2>/dev/null)
        if [ "$_cur" != "0:0:700" ]; then
            chown 0:0 "$HU_DIR" 2>/dev/null
            if chmod 0700 "$HU_DIR" 2>/dev/null; then
                fix "backdoor: $HU_DIR $_cur -> 0:0:700"
            else
                warn "backdoor: chmod 0700 $HU_DIR failed"
            fi
        fi
        if [ "$_rw_up" -eq 1 ]; then
            if rw_alive; then
                say "rw channel: @$RW_SOCK alive (client $HU_RW)"
            else
                warn "rw channel: @$RW_SOCK went offline during harden"
            fi
        fi
    fi
}

ensure_dir() {
    _p=$1
    _wm=$2
    _wl=$3
    if [ ! -d "$_p" ] || [ -L "$_p" ]; then
        warn "$_p is not a real directory"
        return
    fi
    _cur=$(stat -c '%u:%g' "$_p" 2>/dev/null)
    if [ "$_cur" != "0:0" ]; then
        if chown 0:0 "$_p" 2>/dev/null; then
            fix "$_p owner $_cur -> 0:0"
        else
            warn "$_p chown failed"
        fi
    fi
    _cur=$(stat -c '%a' "$_p" 2>/dev/null)
    if [ "$_cur" != "$_wm" ]; then
        if chmod "$_wm" "$_p" 2>/dev/null; then
            fix "$_p mode $_cur -> $_wm"
        else
            warn "$_p chmod failed"
        fi
    fi
    if [ -n "$_wl" ]; then
        _cur=$(stat -c '%C' "$_p" 2>/dev/null)
        if [ "$_cur" != "$_wl" ]; then
            if chcon "$_wl" "$_p" 2>/dev/null; then
                fix "$_p label $_cur -> $_wl"
            else
                warn "$_p chcon failed"
            fi
        fi
    fi
}

ensure_file() {
    _p=$1
    _wm=$2
    _wl=$3
    if [ ! -f "$_p" ] || [ -L "$_p" ]; then
        warn "$_p is not a regular file"
        return
    fi
    _cur=$(stat -c '%u:%g' "$_p" 2>/dev/null)
    if [ "$_cur" != "0:0" ]; then
        if chown 0:0 "$_p" 2>/dev/null; then
            fix "$_p owner $_cur -> 0:0"
        else
            warn "$_p chown failed"
        fi
    fi
    _cur=$(stat -c '%a' "$_p" 2>/dev/null)
    if [ "$_cur" != "$_wm" ]; then
        if chmod "$_wm" "$_p" 2>/dev/null; then
            fix "$_p mode $_cur -> $_wm"
        else
            warn "$_p chmod failed"
        fi
    fi
    if [ -n "$_wl" ]; then
        _cur=$(stat -c '%C' "$_p" 2>/dev/null)
        if [ "$_cur" != "$_wl" ]; then
            if chcon "$_wl" "$_p" 2>/dev/null; then
                fix "$_p label $_cur -> $_wl"
            else
                warn "$_p chcon failed"
            fi
        fi
    fi
}

install_file() {
    _src=$1
    _dst=$2
    _wl=$3
    _wm=${4:-0755}
    if [ ! -f "$_src" ]; then
        warn "trusted source $_src is missing"
        return 1
    fi
    _tmp="${_dst}.guard.$$"
    if ! cat "$_src" > "$_tmp" 2>/dev/null; then
        rm -f "$_tmp"
        warn "copy $_src -> $_tmp failed"
        return 1
    fi
    if ! chown 0:0 "$_tmp" 2>/dev/null; then
        rm -f "$_tmp"
        warn "chown $_tmp failed"
        return 1
    fi
    if ! chmod "$_wm" "$_tmp" 2>/dev/null; then
        rm -f "$_tmp"
        warn "chmod $_tmp failed"
        return 1
    fi
    if ! chcon "$_wl" "$_tmp" 2>/dev/null; then
        rm -f "$_tmp"
        warn "chcon $_tmp failed"
        return 1
    fi
    if ! mv -f "$_tmp" "$_dst" 2>/dev/null; then
        rm -f "$_tmp"
        warn "install to $_dst failed"
        return 1
    fi
    return 0
}

ensure_ksud_symlink() {
    if [ ! -f "$KSUD_TGT" ] || [ -L "$KSUD_TGT" ]; then
        warn "ksud target $KSUD_TGT is missing or not a regular file"
        return
    fi
    if [ -L "$KSUD" ]; then
        _cur=$(readlink "$KSUD" 2>/dev/null)
        if [ "$_cur" != "$KSUD_TGT" ]; then
            if ln -sfn "$KSUD_TGT" "$KSUD" 2>/dev/null; then
                fix "$KSUD retargeted $_cur -> $KSUD_TGT"
            else
                warn "could not retarget $KSUD"
                return
            fi
        fi
    else
        if [ -e "$KSUD" ]; then
            if [ -f "$KSUD" ]; then
                if mv -f "$KSUD" "$KSUD_BAK" 2>/dev/null; then
                    fix "$KSUD was a regular file (manager overwrite); moved to $KSUD_BAK"
                else
                    warn "could not move manager-written $KSUD to $KSUD_BAK"
                    return
                fi
            else
                warn "$KSUD exists but is neither a symlink nor a regular file"
                return
            fi
        fi
        if ln -sfn "$KSUD_TGT" "$KSUD" 2>/dev/null; then
            fix "$KSUD -> $KSUD_TGT"
        else
            warn "could not create $KSUD symlink"
            return
        fi
    fi
    # The executed file's label is the target's (ksu_file), not the symlink's;
    # target labels are enforced above. stat(1) follows symlinks for %C even
    # without -L, so a symlink-label check here would be a false positive.
}

# --- user-space tracepoint watchdog ---
# Installs enable_wd.sh (if a host-pushed copy exists) and keeps exactly one
# setsid instance running. It writes tracefs raw_syscalls/sys_enter/enable=1
# every 10s, replacing the retired kernel-side re-register watchdog.  Any
# already-running instance is restarted so a refreshed enable_wd.sh is never
# masked by a process still executing the old script.
find_wd_pid() {
    _wd_found=""
    # Prefer the watchdog's own pid file: scanning every /proc/<pid>/cmdline
    # can block on a process that exits mid-read (seen on the WLZ kernel).
    if [ -r "$KBIN/enable_wd.pid" ]; then
        _p=$(tr -d ' \r\n' < "$KBIN/enable_wd.pid" 2>/dev/null)
        case "$_p" in
            ''|*[!0-9]*) ;;
            *)
                if [ -r "/proc/$_p/cmdline" ]; then
                    _pc=$(tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null)
                    case "$_pc" in
                        *enable_wd.sh*) _wd_found=$_p; return ;;
                    esac
                fi
                ;;
        esac
    fi
    _p=$(ps -A -o PID,ARGS 2>/dev/null | while read -r _pid _args; do
        case "$_args" in
            *guard_runtime*|*enable_wd.pid*) continue ;;
            *enable_wd.sh*) echo "$_pid"; break ;;
        esac
    done)
    case "$_p" in
        ''|*[!0-9]*) _wd_found="" ;;
        *) _wd_found=$_p ;;
    esac
}

ensure_enable_watchdog() {
    [ "$NO_WD" -eq 1 ] && return
    _wd_src=""
    for _c in /data/local/tmp/enable_wd.sh "$KBIN/enable_wd.sh" "$ADB/enable_wd.sh"; do
        if [ -f "$_c" ] && [ ! -L "$_c" ]; then
            _wd_src=$_c
            break
        fi
    done
    if [ -z "$_wd_src" ]; then
        warn "enable_wd.sh not found (push it to /data/local/tmp)"
        return
    fi
    for _dst in "$KBIN/enable_wd.sh" "$ADB/enable_wd.sh"; do
        if [ ! -f "$_dst" ] || [ -L "$_dst" ] ||
           [ "$(hash_of "$_dst")" != "$(hash_of "$_wd_src")" ]; then
            if install_file "$_wd_src" "$_dst" "$LBL_SYSTEM"; then
                fix "enable_wd installed to $_dst"
            fi
        else
            ensure_file "$_dst" 755 "$LBL_SYSTEM"
        fi
    done

    find_wd_pid
    if [ -n "$_wd_found" ]; then
        say "restarting enable_wd watchdog (pid=$_wd_found)"
        kill -9 "$_wd_found" 2>/dev/null
        rm -f "$KBIN/enable_wd.pid" 2>/dev/null
        sleep 1
    fi

    _wd_run="$ADB/enable_wd.sh"
    [ -f "$_wd_run" ] || _wd_run="$KBIN/enable_wd.sh"
    [ -f "$_wd_run" ] || _wd_run="$_wd_src"
    setsid sh "$_wd_run" </dev/null >/dev/null 2>&1 &
    sleep 1
    find_wd_pid
    if [ -n "$_wd_found" ]; then
        fix "enable_wd watchdog started (pid=$_wd_found)"
    else
        warn "enable_wd watchdog failed to start"
    fi
}

# --- strict read-only check mode (HBN -Mode Check: zero writes) ------------
run_check_mode() {
    _pm=/sys/module/kernelsu/parameters
    echo "GUARD_CHECK: mode=check (read-only, zero writes)"
    if [ ! -d "$_pm" ]; then
        echo "GUARD_CHECK_FAIL: module not loaded (missing $_pm)"
        exit 5
    fi
    _ps=$(cat "$_pm/policy_store" 2>/dev/null | tr -d '\r\n')
    _avc=$(cat "$_pm/ksps_avc_ok" 2>/dev/null | tr -d '\r\n')
    _sid=$(cat "$_pm/ksps_sidtab_ok" 2>/dev/null | tr -d '\r\n')
    _anom=$(cat "$_pm/ksps_anomaly_cnt" 2>/dev/null | tr -d '\r\n')
    _types=$(cat "$_pm/ksps_perm_types" 2>/dev/null | tr -d '\r\n')
    _alert=$(cat "$_pm/ksps_alert" 2>/dev/null | tr -d '\r\n')
    _st=""
    if [ -x "$SU" ]; then
        _st=$("$SU" --policy-status 2>/dev/null | tr -d '\r')
    fi
    say "policy store=$_ps avc_ok=$_avc sidtab_ok=$_sid anomaly=$_anom types=$_types alert=${_alert:-n/a}"
    [ -n "$_st" ] && say "policy status: $_st"
    _active=""
    _real=""
    case "$_st" in
        *active=1*) _active=1 ;;
        *active=0*) _active=0 ;;
    esac
    case "$_st" in
        *real=0x*) _real=$(printf '%s\n' "$_st" | sed -n 's/.*real=0x\([0-9a-fA-F]*\).*/0x\1/p') ;;
    esac
    case "$_st" in
        *avc_ok=0*) _avc=0 ;;
        *avc_ok=1*) _avc=1 ;;
    esac
    case "$_st" in
        *sidtab_ok=0*) _sid=0 ;;
        *sidtab_ok=1*) _sid=1 ;;
    esac
    case "$_st" in
        *perm_mode=all*) _types="all" ;;
    esac
    _orig=$(orig_policy_addr)
    if [ "$_ps" = "active" ] || [ "$_ps" = "restored" ]; then
        if [ "$_active" != "1" ]; then
            gwarn "policy store inactive (state=$_ps active=${_active:-unknown})"
        fi
        if [ -n "$_orig" ] && [ -n "$_real" ] && [ "$_real" != "$_orig" ]; then
            if orig_alive "$_orig"; then
                gwarn "policy real=$_real != orig=$_orig (run --repair to re-anchor)"
            fi
        fi
        if [ "$_sid" = "0" ]; then
            gwarn "policy sidtab_ok=0 (type resolution unhealthy)"
        fi
        if [ "$_avc" = "0" ]; then
            gwarn "policy avc_ok=0 (run --repair / --policy-avcback)"
        fi
        case "$_types" in
            all*|*6144*) gwarn "policy perm_types=$_types (all-permissive fallback)" ;;
        esac
        case "$_alert" in
            ""|ok) ;;
            *) gwarn "policy alert=$_alert (avc/sidtab/permissive anomaly)" ;;
        esac
        if [ -n "$_anom" ] && [ "$_anom" != "0" ]; then
            say "policy anomaly_cnt=$_anom"
        fi
    else
        if rw_alive; then
            say "legacy payload policy mode; rw channel alive"
        else
            gwarn "policy store=${_ps:-empty} and rw channel offline"
        fi
    fi
    sample_sys_pct
    [ -n "$TOP_LINE" ] && say "$TOP_LINE"
    if [ "$SYS_PCT" -lt 0 ]; then
        say "sys%: unavailable (performance tier not judged)"
    elif [ "$SYS_PCT" -le "$SYS_LIMIT" ]; then
        say "sys%=$SYS_PCT% normal (limit=$SYS_LIMIT%)"
    else
        gwarn "sys%=$SYS_PCT% high (> $SYS_LIMIT%)"
    fi
    if [ -x "$SU" ]; then
        _suv=$("$SU" -v 2>&1)
        case "$_suv" in
            *KernelSU*) say "su -v: $_suv" ;;
            *) gwarn "su -v did not report KernelSU: $_suv" ;;
        esac
    else
        gwarn "$SU is not executable"
    fi
    if [ -L "$KSUD" ] && [ "$(readlink "$KSUD" 2>/dev/null)" = "$KSUD_TGT" ]; then
        say "ksud symlink ok -> $KSUD_TGT"
    else
        gwarn "$KSUD is not the expected symlink"
    fi
    if [ -e "$ADB/ksud.mgr_bak" ] || [ -L "$ADB/ksud.mgr_bak" ]; then
        gwarn "$ADB/ksud.mgr_bak leftover in /data/adb"
    fi
    for _d in modules modules_update post-fs-data.d service.d; do
        [ -d "$ADB/$_d" ] || continue
        _m=$(stat -c '%a' "$ADB/$_d" 2>/dev/null)
        [ "$_m" = "700" ] || gwarn "$ADB/$_d mode=$_m (expected 700)"
    done
    if [ -c "$HBN_NODE" ]; then
        _m=$(stat -c '%a' "$HBN_NODE" 2>/dev/null)
        [ "$_m" = "600" ] || gwarn "$HBN_NODE mode=$_m (expected 600)"
    else
        gwarn "$HBN_NODE missing"
    fi
    if grep -q "$HU_SOCK" /proc/net/unix 2>/dev/null; then
        gwarn "legacy @$HU_SOCK socket still present"
    else
        say "legacy @$HU_SOCK closed"
    fi
    if grep -q "$RW_SOCK" /proc/net/unix 2>/dev/null; then
        say "resident @$RW_SOCK alive"
    else
        gwarn "resident @$RW_SOCK offline"
    fi
    if [ -f "$HU_RW" ] && [ ! -L "$HU_RW" ]; then
        _m=$(stat -c '%a' "$HU_RW" 2>/dev/null)
        [ "$_m" = "700" ] || gwarn "$HU_RW mode=$_m (expected 700)"
    else
        say "$HU_RW not installed yet"
    fi
    if [ "$fail" -ne 0 ]; then
        echo "GUARD_CHECK_FAIL: hard failure(s)"
        exit 3
    fi
    if [ "$warn_count" -ne 0 ]; then
        echo "GUARD_CHECK_WARN: $warn_count warning(s)"
        exit 2
    fi
    echo "GUARD_CHECK_OK: zero-write health check passed"
    exit 0
}

if [ "$(id -u)" != "0" ]; then
    echo "GUARD_FAIL: must run as root"
    exit 2
fi

if [ "$CHECK_ONLY" -eq 1 ]; then
    run_check_mode
fi

# The unsigned-loader path clears the kernel module-signature gate in order to
# load this module once.  Put the gate back immediately; subsequent module
# loads must obey MODULE_SIG_FORCE again.  This is intentionally done before
# the rollback branch so a failed activation cannot leave the gate open.
SIG_ENFORCE=/sys/module/module/parameters/sig_enforce
if [ -e "$SIG_ENFORCE" ]; then
    _sig=$(cat "$SIG_ENFORCE" 2>/dev/null)
    case "$_sig" in
        Y|1) ;;
        *)
            if echo 1 > "$SIG_ENFORCE" 2>/dev/null; then
                fix "sig_enforce restored $_sig -> Y"
            else
                warn "could not restore sig_enforce (currently $_sig)"
            fi
            ;;
    esac
else
    warn "sig_enforce parameter missing (module not loaded?)"
fi

# Roll back the manager-cache permission workaround (0711/0644 -> 0700/0600).
if [ "$ROLLBACK_MGR_CACHE" -eq 1 ]; then
    rollback_manager_cache
fi

# One-click hot rollback to the stock Enforcing policy.
if [ "$ROLLBACK" -eq 1 ]; then
    do_rollback
fi

# Keep a persistent, root-only copy of the guard when launched from a
# host-pushed /data/local/tmp copy. Its own integrity is the caller's job;
# once running as root, persisting this exact script is safe and makes the
# next activation independent of /data/local/tmp.
if [ "$0" != "$GUARD" ] && [ -f "$0" ] && [ ! -L "$0" ]; then
    if [ "$(hash_of "$0")" != "$(hash_of "$GUARD")" ]; then
        if install_file "$0" "$GUARD" "$LBL_SYSTEM"; then
            fix "guard script installed to $GUARD"
        fi
    fi
fi

say "checking /data/adb layout (expect su sha256=$EXPECTED_SU)"

if [ "$SKIP_PERMS" -eq 0 ]; then

# --- mandatory directory metadata ---
ensure_dir "$ADB" 711 "$LBL_SYSTEM"
ensure_dir "$KSU" 700 ""
ensure_dir "$KBIN" 755 ""

# Keep the other exposed module directories closed as well.
for _d in modules modules_update post-fs-data.d service.d; do
    if [ -d "$ADB/$_d" ]; then
        ensure_dir "$ADB/$_d" 700 ""
    fi
done

# --- trusted su and /data/adb/su ---
_src=""
for _cand in /data/local/tmp/su_trusted /data/local/tmp/su_fdchan "$SU_TRUSTED" "$SU"; do
    if [ -f "$_cand" ]; then
        _h=$(hash_of "$_cand")
        if [ "$_h" = "$EXPECTED_SU" ]; then
            _src=$_cand
            break
        fi
    fi
done

if [ -z "$_src" ]; then
    warn "no su candidate matches expected sha256"
else
    if [ -L "$SU_TRUSTED" ] || [ ! -f "$SU_TRUSTED" ] ||
       [ "$(hash_of "$SU_TRUSTED")" != "$EXPECTED_SU" ]; then
        if install_file "$_src" "$SU_TRUSTED" "$LBL_SYSTEM"; then
            fix "$SU_TRUSTED installed from $_src"
        fi
    fi
    if [ -f "$SU_TRUSTED" ] && [ ! -L "$SU_TRUSTED" ] &&
       [ "$(hash_of "$SU_TRUSTED")" = "$EXPECTED_SU" ]; then
        if [ -L "$SU" ] || [ ! -f "$SU" ] ||
           [ "$(hash_of "$SU")" != "$EXPECTED_SU" ]; then
            if install_file "$SU_TRUSTED" "$SU" "$LBL_SYSTEM"; then
                fix "$SU restored from $SU_TRUSTED"
            fi
        fi
    else
        warn "$SU_TRUSTED is not a usable trusted su"
    fi
fi

if [ -f "$SU_TRUSTED" ] && [ ! -L "$SU_TRUSTED" ]; then
    ensure_file "$SU_TRUSTED" 755 "$LBL_SYSTEM"
else
    warn "$SU_TRUSTED is missing or not a regular file"
fi

if [ -f "$SU" ] && [ ! -L "$SU" ]; then
    ensure_file "$SU" 755 "$LBL_SYSTEM"
else
    warn "$SU is missing or not a regular file"
fi

if [ "$NO_EXEC" -eq 0 ]; then
    _su_ok=0
    if [ -x "$SU" ] && [ -f "$SU" ] && [ ! -L "$SU" ]; then
        _v=$("$SU" -v 2>&1)
        case "$_v" in
            *KernelSU*) _su_ok=1 ;;
        esac
    else
        _v="cannot execute $SU"
    fi
    if [ "$_su_ok" -ne 1 ] && [ "$SKIP_PERMS" -eq 0 ]; then
        if try_rw_permfix; then
            if [ -x "$SU" ] && [ -f "$SU" ] && [ ! -L "$SU" ]; then
                _v=$("$SU" -v 2>&1)
                case "$_v" in
                    *KernelSU*) _su_ok=1 ;;
                esac
            fi
        fi
    fi
    if [ "$_su_ok" -ne 1 ]; then
        warn "su -v did not report KernelSU: $_v"
    fi
fi

# --- ksud wrapper / real binary / symlink ---
if [ -f "$KSUD_TGT" ] && [ ! -L "$KSUD_TGT" ]; then
    ensure_file "$KSUD_TGT" 755 "$LBL_KSU"
else
    warn "$KSUD_TGT is missing or not a regular file"
fi
if [ -f "$KSUD_REAL" ] && [ ! -L "$KSUD_REAL" ]; then
    ensure_file "$KSUD_REAL" 755 "$LBL_KSU"
else
    warn "$KSUD_REAL is missing or not a regular file"
fi
ensure_ksud_symlink

# --- device node ---
if [ -c "$HBN_NODE" ]; then
    _cur=$(stat -c '%u:%g' "$HBN_NODE" 2>/dev/null)
    if [ "$_cur" != "0:0" ]; then
        if chown 0:0 "$HBN_NODE" 2>/dev/null; then
            fix "$HBN_NODE owner $_cur -> 0:0"
        else
            warn "$HBN_NODE chown failed"
        fi
    fi
    _cur=$(stat -c '%a' "$HBN_NODE" 2>/dev/null)
    if [ "$_cur" != "600" ]; then
        if chmod 0600 "$HBN_NODE" 2>/dev/null; then
            fix "$HBN_NODE mode $_cur -> 600"
        else
            warn "$HBN_NODE chmod failed"
        fi
    fi
    _cur=$(stat -c '%C' "$HBN_NODE" 2>/dev/null)
    if [ "$_cur" != "$LBL_DEVICE" ]; then
        if chcon "$LBL_DEVICE" "$HBN_NODE" 2>/dev/null; then
            fix "$HBN_NODE label $_cur -> $LBL_DEVICE"
        else
            warn "$HBN_NODE chcon failed"
        fi
    fi
else
    warn "$HBN_NODE is missing (module not loaded?)"
fi

fi # SKIP_PERMS

# --- keep a root-only copy of the stock policy address for rebind/rollback ---
if [ -r "$ORIG_FILE" ]; then
    _o_now=$(tr -d ' \r\n' < "$ORIG_FILE" 2>/dev/null)
    _o_bak=""
    [ -r "$ORIG_BAK" ] && _o_bak=$(tr -d ' \r\n' < "$ORIG_BAK" 2>/dev/null)
    if [ -n "$_o_now" ] && [ "$_o_now" != "$_o_bak" ]; then
        if install_file "$ORIG_FILE" "$ORIG_BAK" "$LBL_SYSTEM" 0600; then
            fix "stock policy address saved to $ORIG_BAK ($_o_now)"
        fi
    fi
fi
if [ -f "$ORIG_BAK" ] && [ ! -L "$ORIG_BAK" ]; then
    ensure_file "$ORIG_BAK" 600 "$LBL_SYSTEM"
fi

# --- managed policy health (before --policy-only exit) ---
if [ "$POL_ONLY" -eq 1 ]; then
    check_policy_health
    if [ "$AVC_RESTORED" -eq 1 ]; then
        sleep 4
    fi
    sample_sys_pct
    [ -n "$TOP_LINE" ] && say "$TOP_LINE"
    if [ "$SYS_PCT" -lt 0 ]; then
        say "sys%: unavailable (performance tier not judged)"
    elif [ "$SYS_PCT" -le "$SYS_LIMIT" ]; then
        say "sys%=$SYS_PCT% normal (limit=$SYS_LIMIT%)"
    else
        gwarn "sys%=$SYS_PCT% high (> $SYS_LIMIT%)"
    fi
    if [ "$fail" -ne 0 ]; then
        exit 3
    fi
    if [ "$warn_count" -ne 0 ]; then
        exit 2
    fi
    exit 0
fi

# --- manager cache perms (rollback-able guard item) ---
check_manager_cache

# --- user-space tracepoint watchdog (standard load flow) ---
ensure_enable_watchdog

# --- close the legacy exploit helper channel, keep @wlz_rw_v1 alive ---
harden_backdoor

# --- Huawei STP / security-center root-status neutralization ---
neutralize_root_status

# --- managed SELinux policy health (last: needs working su / RW channel) ---
check_policy_health

if [ "$AVC_RESTORED" -eq 1 ]; then
    sleep 4
fi
sample_sys_pct
[ -n "$TOP_LINE" ] && say "$TOP_LINE"
if [ "$SYS_PCT" -lt 0 ]; then
    say "sys%: unavailable (performance tier not judged)"
elif [ "$SYS_PCT" -le "$SYS_LIMIT" ]; then
    say "sys%=$SYS_PCT% normal (limit=$SYS_LIMIT%)"
else
    gwarn "sys%=$SYS_PCT% high (> $SYS_LIMIT%)"
fi

if [ "$fail" -ne 0 ]; then
    echo "GUARD_FAIL: $fixes fix(es) applied, unresolved issues remain"
    exit 3
fi
if [ "$warn_count" -ne 0 ]; then
    echo "GUARD_WARN: $fixes fix(es) applied, $warn_count warning(s)"
    exit 2
fi

say "all checks passed ($fixes fix(es) applied)"
exit 0
