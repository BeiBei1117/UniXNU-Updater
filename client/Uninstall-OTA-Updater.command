#!/bin/bash
# Remove the current user's updater, preserving logs.
set -euo pipefail
LABEL="com.unixnu.ota"
if [[ "${UNIXNU_OTA_SKIP_LAUNCHCTL:-0}" != 1 ]]; then
  service="gui/$(id -u)/$LABEL"
  result=0
  launchctl bootout "$service" >/dev/null 2>&1 || result=$?
  if [[ "$result" != 0 && "$result" != 113 ]]; then
    status=0
    launchctl print "$service" >/dev/null 2>&1 || status=$?
    if [[ "$status" != 113 ]]; then
      echo "[错误] 无法停止后台任务 $LABEL，保留安装文件。" >&2
      exit "$result"
    fi
  fi
fi
failed=0
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist" || failed=1
rm -rf "$HOME/Library/Application Support/UniXNU-OTA" || failed=1
for n in "检查系统更新.command" "检查并安装系统更新.command" "回退上一版本.command" "导出诊断日志.command"; do
  rm -f "$HOME/Desktop/$n" || failed=1
done
if [[ "$failed" != 0 ]]; then
  echo "[错误] 部分安装文件删除失败。" >&2
  exit 1
fi
echo "[OK] 已卸载 UniXNU OTA 更新器（日志 ~/Library/Logs/unixnu-ota.log 保留）。"
