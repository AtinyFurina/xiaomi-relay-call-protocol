#!/bin/bash
# Mac 侧通话桥（备用方案：下行 + 控制面）
#   - 控制面与画面：scrcpy 镜像，Mac 上点接听、拨号
#   - 下行音频：voice-call-downlink 走 Wi-Fi 到 Mac 扬声器（已实测可用）
#   - 上行音频：本方案不覆盖（Android 禁止第三方注入通话上行）
# 用法: bash mac-call-bridge-run.sh
set -u

ADB="$HOME/tools/platform-tools/adb"
SCRCPY="$(command -v scrcpy || true)"
[ -z "$SCRCPY" ] && [ -x /opt/homebrew/bin/scrcpy ] && SCRCPY=/opt/homebrew/bin/scrcpy

if [ ! -x "$ADB" ]; then echo "未找到 adb: $ADB"; exit 1; fi
if [ -z "$SCRCPY" ]; then echo "未找到 scrcpy，先执行 brew install scrcpy"; exit 1; fi

echo "== 1. 通过 mDNS 发现已配对的无线调试端口 =="
"$ADB" start-server >/dev/null 2>&1
TARGET="$("$ADB" mdns services 2>/dev/null | awk '/_adb-tls-connect/ {print $3}' | head -1)"

if [ -z "$TARGET" ]; then
  echo "未发现设备。请在手机上打开 开发者选项 -> 无线调试，然后："
  echo "  1) 点『使用配对码配对设备』，记下 IP:配对端口 与 6 位配对码"
  echo "  2) 执行: $ADB pair IP:配对端口 配对码"
  echo "  3) 重新运行本脚本"
  exit 1
fi
echo "发现: $TARGET"
"$ADB" connect "$TARGET" >/dev/null 2>&1
sleep 1
"$ADB" devices -l | grep -q "$TARGET" || { echo "连接失败"; exit 1; }

echo "== 2. 把通话流音量压到 0（手机不出声，仅当基带与麦克风）=="
# 注意：Android 16 上没有 media 命令，通话流音量要用 media_session 子命令
"$ADB" -s "$TARGET" shell "cmd media_session volume --stream 0 --set 0" >/dev/null 2>&1 \
  || echo "提示: 自动置 0 失败，通话中请用手机音量键手动压到最低"

echo "== 3. 启动镜像 + 通话下行音频到 Mac =="
echo "接听、拨号在弹出窗口里操作；Ctrl+C 结束"
exec "$SCRCPY" -s "$TARGET" \
  --audio-source=voice-call-downlink \
  --audio-buffer=50 \
  --window-title="Xiaomi 17 (call bridge)" \
  --stay-awake \
  --keyboard=uhid
