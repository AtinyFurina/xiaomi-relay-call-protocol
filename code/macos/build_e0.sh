# ===== REDACTED FOR PUBLIC RELEASE: path uses HOME/tools placeholder
#!/bin/bash
set -e
cd "$HOME/tools"
clang++ -std=c++17 -arch arm64 e0_account.mm -o /tmp/e0_new \
  -F'/Applications/小米互联服务.app/Contents/Frameworks' \
  -framework micontinuity_sdk -framework miaccount -framework Foundation \
  -Xlinker -rpath -Xlinker '/Applications/小米互联服务.app/Contents/Frameworks'
rm -rf /tmp/e0_account.app
mkdir -p /tmp/e0_account.app/Contents/MacOS
cp /tmp/e0_new /tmp/e0_account.app/Contents/MacOS/e0_account
PLIST_PATH=/tmp/e0_account.app/Contents/Info.plist
printf '%s\n' \
'<?xml version="1.0" encoding="UTF-8"?>' \
'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
'<plist version="1.0"><dict>' \
'<key>CFBundleExecutable</key><string>e0_account</string>' \
'<key>CFBundleIdentifier</key><string>local.e0.probe</string>' \
'<key>CFBundleName</key><string>e0_account</string>' \
'<key>CFBundlePackageType</key><string>APPL</string>' \
'<key>LSMinimumSystemVersion</key><string>13.0</string>' \
'</dict></plist>' > "$PLIST_PATH"
codesign --force --deep -s - /tmp/e0_account.app
pkill -x e0_account 2>/dev/null || true
sleep 1
rm -f /tmp/e0_out.txt /tmp/skips.log /tmp/gui.log
nohup bash -c '/tmp/e0_account.app/Contents/MacOS/e0_account; echo EXIT_STATUS=$? >> /tmp/gui.log' > /dev/null 2>&1 &
echo "launched pid=$!"
