#!/usr/bin/env bash
# Package build/keybox into a macOS app bundle (build/Keybox.app).
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "package_macos.sh requires macOS" >&2
  exit 1
fi

BIN="build/keybox"
APP="build/Keybox.app"
if [[ ! -x "$BIN" ]]; then
  echo "missing $BIN; run scripts/build.sh first" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/keybox-package.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/keybox"

# Extract the embedded 1024px icon from the C++ header and build a full .icns set.
python3 - "$TMP_DIR/icon-1024.png" <<'PY'
import base64
import re
import sys
from pathlib import Path

header = Path("src/app/app_icon_data.h").read_text()
b64 = "".join(re.findall(r'"([^"]*)"', header))
Path(sys.argv[1]).write_bytes(base64.b64decode(b64))
PY
ICONSET="$TMP_DIR/Keybox.iconset"
mkdir -p "$ICONSET"
for size in 16 32 128 256 512; do
  sips -z "$size" "$size" "$TMP_DIR/icon-1024.png" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
  sips -z "$((size * 2))" "$((size * 2))" "$TMP_DIR/icon-1024.png" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/Keybox.icns"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>Keybox</string>
  <key>CFBundleExecutable</key>
  <string>keybox</string>
  <key>CFBundleIconFile</key>
  <string>Keybox.icns</string>
  <key>CFBundleIdentifier</key>
  <string>com.keybox.app</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Keybox</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.developer-tools</string>
  <key>LSMinimumSystemVersion</key>
  <string>11.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSPrincipalClass</key>
  <string>NSApplication</string>
</dict>
</plist>
PLIST

plutil -lint "$APP/Contents/Info.plist" >/dev/null
SIGN_DIR="${KEYBOX_SIGN_DIR:-$HOME/Library/Application Support/Keybox/signing}"
SIGN_TOOL="$SIGN_DIR/rcodesign"
if [[ -x "$SIGN_TOOL" && -f "$SIGN_DIR/cert.pem" && -f "$SIGN_DIR/key.pem" ]]; then
  "$SIGN_TOOL" sign --timestamp-url none --pem-source "$SIGN_DIR/cert.pem" --pem-source "$SIGN_DIR/key.pem" "$APP" >/dev/null
else
  codesign --force --deep --sign - --timestamp=none "$APP" >/dev/null
fi
codesign --verify --deep --strict "$APP"
echo "Packaged: $(cd "$APP" && pwd)"
