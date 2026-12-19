#!/system/bin/sh
# Post-soft-reboot helper, started by service.d. Waits for Android boot to
# finish, then re-applies the manager cache permissions (installd resets the
# parent dirs on boot) and runs the root guard (ksud symlink, watchdog,
# signature gate).
i=0
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$i" -lt 180 ]; do
    sleep 1
    i=$((i + 1))
done
sleep 3

# Manager cache modes are enforced by guard_runtime.sh (secure 0700/0600;
# --legacy-manager-cache applies the old 0711/0644 workaround).

if [ -x /data/adb/ksu/bin/guard_runtime.sh ]; then
    mkdir -p /data/adb/ksu/log 2>/dev/null
    chmod 0700 /data/adb/ksu/log 2>/dev/null
    sh /data/adb/ksu/bin/guard_runtime.sh >> /data/adb/ksu/log/boot_fix.log 2>&1
fi
