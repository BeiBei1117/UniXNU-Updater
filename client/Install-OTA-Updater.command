#!/bin/bash
# Install-OTA-Updater.command - install the UniXNU OTA updater for the current macOS user.
# Installs into ~/Library/Application Support/UniXNU-OTA/, loads LaunchAgent com.unixnu.ota,
# and puts three shortcuts on ~/Desktop.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/Library/Application Support/UniXNU-OTA"
LA_DIR="$HOME/Library/LaunchAgents"
LA="$LA_DIR/com.unixnu.ota.plist"
DESK="$HOME/Desktop"
LABEL="com.unixnu.ota"

pause_if_needed() {
  local prompt="${1:-按回车键退出...}"
  if [[ "${UNIXNU_OTA_NO_PAUSE:-0}" != "1" ]]; then
    read -r -p "$prompt" _ || true
  fi
}

echo "===== UniXNU OTA 更新器安装 ====="

PY=""
for c in /usr/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  if [[ -x "$c" ]] && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then PY="$c"; break; fi
done
if [[ -z "$PY" ]]; then
  echo "[错误] 找不到可用的 python3（需要 3.9+）。请先安装 Xcode 命令行工具：xcode-select --install" >&2
  pause_if_needed "按回车键退出..."
  exit 1
fi
echo "[OK] Python: $PY ($("$PY" --version 2>&1))"

for f in unixnu-ota.py config.json ota_ed25519.pub com.unixnu.ota.plist; do
  if [[ ! -f "$SRC/$f" ]]; then
    echo "[错误] 安装包缺少 $f（config.json 可由 config.json.example 复制并填写；ota_ed25519.pub 为发布者公钥）" >&2
    pause_if_needed "按回车键退出..."
    exit 1
  fi
done

mkdir -p "$DEST" "$LA_DIR" "$HOME/Library/Logs" "$DESK"
cp -f "$SRC/unixnu-ota.py" "$DEST/unixnu-ota.py"
chmod 755 "$DEST/unixnu-ota.py"
cp -f "$SRC/ota_ed25519.pub" "$DEST/ota_ed25519.pub"
if [[ -f "$DEST/config.json" ]]; then
  echo "[i] 已存在 $DEST/config.json，保留现有配置（新模板放在 config.json.new）"
  cp -f "$SRC/config.json" "$DEST/config.json.new"
else
  cp -f "$SRC/config.json" "$DEST/config.json"
fi
chmod 600 "$DEST/config.json"

sed -e "s|__PYTHON__|$PY|g" -e "s|__INSTALL_DIR__|$DEST|g" -e "s|__HOME__|$HOME|g" \
  "$SRC/com.unixnu.ota.plist" > "$LA"
plutil -lint "$LA" >/dev/null

if [[ "${UNIXNU_OTA_SKIP_LAUNCHCTL:-0}" != "1" ]]; then
  launchctl bootout "gui/$(id -u)/$LABEL" >/dev/null 2>&1 || {
    rc=$?
    if [[ "$rc" != 113 ]]; then
      status=0
      launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1 || status=$?
      [[ "$status" == 113 ]] || { echo "[错误] 无法停止原后台任务" >&2; exit "$rc"; }
    fi
  }
  launchctl bootstrap "gui/$(id -u)" "$LA"
  echo "[OK] 已加载后台检查和提醒任务（不自动安装） ${LABEL}（登录时 + 每 6 小时）"
else
  echo "[i] 跳过 launchctl 加载（UNIXNU_OTA_SKIP_LAUNCHCTL=1）"
fi

make_shortcut() {
  local name="$1" args="$2"
  local f="$DESK/$name"
  {
    echo '#!/bin/bash'
    echo '# UniXNU OTA shortcut'
    echo "PY=\"$PY\""
    echo "CLI=\"$DEST/unixnu-ota.py\""
    echo "CFG=\"$DEST/config.json\""
    echo "\"\$PY\" \"\$CLI\" --config \"\$CFG\" $args"
    echo 'rc=$?'
    echo 'echo'
    echo 'read -r -p "按回车键关闭窗口..." _ || true'
    echo 'exit $rc'
  } > "$f"
  chmod 755 "$f"
}

make_shortcut "检查并安装系统更新.command" "update --yes"
make_shortcut "回退上一版本.command" "rollback"
make_shortcut "导出诊断日志.command" "diagnose"

echo "[OK] 已安装到: $DEST"
echo "[OK] 桌面快捷方式: 检查并安装系统更新.command / 回退上一版本.command / 导出诊断日志.command"
echo "[i] 日志: ~/Library/Logs/unixnu-ota.log"
pause_if_needed "安装完成，按回车键关闭窗口..."
