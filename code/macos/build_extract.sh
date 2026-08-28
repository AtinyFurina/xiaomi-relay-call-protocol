# ===== REDACTED FOR PUBLIC RELEASE: path uses HOME/tools placeholder
#!/bin/bash
set -e
cd "$HOME/tools"
clang++ -std=c++17 -arch arm64 e0_extract.mm -o /tmp/e0x_new \
  -F'/Applications/小米互联服务.app/Contents/Frameworks' \
  -framework micontinuity_sdk -framework Foundation \
  -Xlinker -rpath -Xlinker '/Applications/小米互联服务.app/Contents/Frameworks'
rm -rf /tmp/e0_extract.app
mkdir -p /tmp/e0_extract.app/Contents/MacOS
cp /tmp/e0x_new /tmp/e0_extract.app/Contents/MacOS/e0_extract
PLIST_PATH=/tmp/e0_extract.app/Contents/Info.plist
printf '%s\n' \
'<?xml version="1.0" encoding="UTF-8"?>' \
'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
'<plist version="1.0"><dict>' \
'<key>CFBundleExecutable</key><string>e0_extract</string>' \
'<key>CFBundleIdentifier</key><string>com.xiaomi.hyperConnect</string>' \
'<key>CFBundleName</key><string>e0_extract</string>' \
'<key>CFBundlePackageType</key><string>APPL</string>' \
'<key>LSMinimumSystemVersion</key><string>13.0</string>' \
'</dict></plist>' > "$PLIST_PATH"
codesign --force --deep -s - /tmp/e0_extract.app
echo "built /tmp/e0_extract.app (bundle id com.xiaomi.hyperConnect)"
