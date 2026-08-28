#!/bin/bash
# Mac 侧通话桥环境安装（小米 17 -> Mac 下行音频 + 控制面）
# 用法: bash mac-call-bridge-setup.sh
set -u

echo "== 1. 检查 Homebrew =="
if ! command -v brew >/dev/null 2>&1; then
  echo "未找到 brew。请先安装 Homebrew: https://brew.sh"
  exit 1
fi
brew --version | head -1

echo "== 2. 安装 scrcpy 与 platform-tools =="
brew install scrcpy android-platform-tools || true

echo "== 3. 版本确认 =="
scrcpy --version | head -1
adb version | head -1

echo "== 4. 检查 scrcpy 是否支持通话音源 =="
if scrcpy --help 2>&1 | grep -q 'voice-call-downlink'; then
  echo "OK: 支持 voice-call-downlink"
else
  echo "警告: 当前 scrcpy 版本不支持 voice-call 音源，需要 4.x"
fi

echo "== 5. BlackHole 2ch（上行注入与音频路由用，需管理员密码，交互安装）=="
if [ -d "/Library/Audio/Plug-Ins/HAL/BlackHole2ch.driver" ]; then
  echo "已安装 BlackHole 2ch"
else
  echo "执行: brew install --cask blackhole-2ch"
  echo "（该步骤会要求输入 Mac 管理员密码，请手动运行）"
fi

echo "== 完成。下一步运行 mac-call-bridge-run.sh =="
