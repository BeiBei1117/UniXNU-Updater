#!/bin/bash
# Build "UniXNU Updater.app" (native arm64, Swift + AppKit, no Python needed on the tablet).
# Usage: ./build-app.sh            -> gui/build/UniXNU Updater.app (ad-hoc signed)
#        ./build-app.sh --zip      -> additionally ~/Downloads/UniXNU-Updater-App-<date>.zip
set -euo pipefail
cd "$(dirname "$0")"
APP_NAME="UniXNU Updater"
OUT="build/${APP_NAME}.app"
TARGET="arm64-apple-macos13.0"

command -v swiftc >/dev/null || { echo "[ERROR] 找不到 swiftc，请先安装 Xcode 或命令行工具: xcode-select --install"; exit 1; }
[ -f Resources/AppIcon.icns ] || python3 make-icon.py Resources/AppIcon.icns

rm -rf build
mkdir -p "${OUT}/Contents/MacOS" "${OUT}/Contents/Resources"

echo "[i] 编译 (${TARGET}) ..."
swiftc -swift-version 5 -target "${TARGET}" -O -parse-as-library \
  Sources/Core.swift Sources/Engine.swift Sources/Update.swift Sources/Diag.swift Sources/CLI.swift Sources/GUI.swift \
  -framework AppKit -framework CryptoKit \
  -o "${OUT}/Contents/MacOS/${APP_NAME}"

cp Resources/Info.plist "${OUT}/Contents/Info.plist"
# Omit the optional keyed-archive metadata. Copy all icon representations verbatim.
/usr/bin/python3 - Resources/AppIcon.icns "$OUT/Contents/Resources/AppIcon.icns" <<'PYICON'
from pathlib import Path
import sys

data = Path(sys.argv[1]).read_bytes()
if data[:4] != b"icns" or int.from_bytes(data[4:8], "big") != len(data):
    raise SystemExit("Invalid ICNS header")
chunks = bytearray()
pos = 8
while pos < len(data):
    size = int.from_bytes(data[pos + 4:pos + 8], "big")
    if size < 8 or pos + size > len(data):
        raise SystemExit("Invalid ICNS chunk")
    if data[pos:pos + 4] != b"info":
        chunks.extend(data[pos:pos + size])
    pos += size
Path(sys.argv[2]).write_bytes(b"icns" + (8 + len(chunks)).to_bytes(4, "big") + chunks)
PYICON
config="Resources/config.json"
if [[ ! -f "$config" ]]; then
  config="../client/config.json.example"
fi
cp "$config" "${OUT}/Contents/Resources/config.json"
cp Resources/ota_ed25519.pub "${OUT}/Contents/Resources/ota_ed25519.pub"
printf 'APPL????' > "${OUT}/Contents/PkgInfo"

# safety: never ship the signing private key
if find "${OUT}" \( -name 'ota_ed25519' -o -iname '*.pem' -o -iname '*.key' \) | grep -q .; then echo "[ERROR] 发现私钥文件，已中止"; exit 1; fi
if grep -rq "PRIVATE KEY" "${OUT}"; then echo "[ERROR] 发现私钥内容，已中止"; exit 1; fi

echo "[i] 临时签名 (ad-hoc) ..."
codesign --force --deep --sign - "${OUT}"
codesign --verify --deep --strict --verbose=2 "${OUT}"
if LC_ALL=C grep -arE 'PRIVATE KEY|\.pem|\.key|OTA_TEST|SYNTHETIC|TEST_HOOK|UC3_TEST|__test|--esp-dir|--test-hooks|OTA_ESP_ROOT|OTA_SHARED_DIR|UNIXNU_OTA_(DISKUTIL_MOCK|IOREG_MOCK|LOCK_FILE)' Sources "$OUT" >/dev/null; then
  echo "[ERROR] 发布文件或源码中发现受限标记"
  exit 1
fi
file "${OUT}/Contents/MacOS/${APP_NAME}"
echo "[OK] 已生成: $(pwd)/${OUT}"

if [ "${1:-}" = "--zip" ]; then
  ZIP="${HOME}/Downloads/UniXNU-Updater-App-$(date +%Y%m%d).zip"
  rm -f "${ZIP}"
  # Keep the ZIP file list identical to the signed app, without AppleDouble metadata.
  ditto -c -k --norsrc --keepParent "build/${APP_NAME}.app" "${ZIP}"
  echo "[OK] 分发包: ${ZIP}"
  ls -l "${ZIP}"; shasum -a 256 "${ZIP}"
fi
