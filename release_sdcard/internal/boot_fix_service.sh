#!/system/bin/sh
# service.d launcher: detach the post-boot worker so it survives the service
# stage process exiting.
setsid sh /data/adb/ksu/bin/boot_fix_worker.sh </dev/null >/dev/null 2>&1 &
exit 0
