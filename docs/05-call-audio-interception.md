# Android 16 CALL_AUDIO_INTERCEPTION：API 语义与小米 HyperOS 3 实测

> 研究时间 2026-08。基准分支：android.googlesource.com platform/frameworks/base `refs/heads/android16-release`。真机：小米 17 / HyperOS 3 / Android 16（API 36），免 root，shell（uid 2000）。

## 1. 结论速览

1. 该权限不保护 TelecomManager listener，也不存在 `registerCallAudioInterceptionListener` 类接口。真正受保护的是 `android.media.AudioManager` 的三个 `@SystemApi/@TestApi` 隐藏方法，主题是 **call audio redirection（通话音频重定向）**。
2. 它拿到的是**双向通话音频流**：
   - 下行提取：`getCallDownlinkExtractionAudioRecord()` → AudioRecord（`VOICE_DOWNLINK` 预设）
   - 上行注入：`getCallUplinkInjectionAudioTrack()` → AudioTrack（`USAGE_CALL_ASSISTANT` + `FLAG_CALL_REDIRECTION`）
   - 均为 PCM：16bit 或 FLOAT32，8k~48kHz，单声道或立体声
3. 权限注释原文：*"access the uplink and downlink audio of an ongoing call"*——官方 API 明文支持的上行注入。
4. 已知先例：没有任何公开第三方 App 用它做通话拦截；仅被系统通话筛选（Call Screen / 来电助手）与 CTS 测试使用。

## 2. API 定义（AOSP 16）

权限（core/res/AndroidManifest.xml，约 6792-6797 行）：

```xml
<permission android:name="android.permission.CALL_AUDIO_INTERCEPTION"
            android:protectionLevel="signature|privileged|role" />
```

受保护方法（media/java/android/media/AudioManager.java，均 `@TestApi @SystemApi @RequiresPermission` `@hide`）：

```java
public boolean isPstnCallAudioInterceptable()
public AudioTrack getCallUplinkInjectionAudioTrack(AudioFormat format)
public AudioRecord getCallDownlinkExtractionAudioRecord(AudioFormat format)
```

配套常量与 Builder：

```java
AudioManager.CALL_REDIRECT_NONE = 0
AudioManager.CALL_REDIRECT_PSTN = 1
AudioManager.CALL_REDIRECT_VOIP = 2
AudioManager.MODE_CALL_REDIRECT           // 通话已建立且音频正被重定向
AudioManager.MODE_COMMUNICATION_REDIRECT
AudioTrack.Builder.setCallRedirectionMode(int)
AudioRecord.Builder.setCallRedirectionMode(int)
AudioAttributes.FLAG_CALL_REDIRECTION = 0x1 << 16
```

格式约束（checkCallRedirectionFormat）：PCM16BIT / PCM_FLOAT；8000~48000 Hz；Mono / Stereo。

## 3. 上行注入的底层实现

`AudioTrack.buildCallInjectionTrack()`（约 1346-1371 行）：用 AudioPolicy + AudioMixingRule 建 `MIX_ROLE_INJECTOR` 的 AudioMix，匹配 capture preset = `VOICE_COMMUNICATION`，`ROUTE_FLAG_LOOP_BACK`，再 `createAudioTrackSource()`。（CALL_REDIRECT_VOIP 走该动态策略路径；CALL_REDIRECT_PSTN 走 `FLAG_CALL_REDIRECTION` 直接把 track 标成 call redirection 源。）

服务端门禁（AudioService.isPstnCallAudioInterceptable，约 6870-6890 行）：遍历设备列表，**同时找到 `DEVICE_OUT_TELEPHONY_TX` 与 `DEVICE_IN_TELEPHONY_RX` 两个端点才返回 true**。

## 4. 真机实测（小米 17，HyperOS OS3.0.318）

### 4.1 权限与 API 可用性（shell 身份）

- `isPstnCallAudioInterceptable` = **true**（audio_policy 中 Port 11 telephony_tx / Port 25 telephony_rx 存在）
- `getCallUplinkInjectionAudioTrack` / `getCallDownlinkExtractionAudioRecord`：EXISTS，public
- 通话外创建 Downlink AudioRecord 抛异常（符合预期，须通话态创建）

### 4.2 真实通话测试：被 vendor 阉割

- 16k/8k、extract/inject/duplex 全部 `Cannot create AudioTrack/AudioRecord`（state UNINITIALIZED，AudioFlinger 拒绝）
- **根因（铁证）**：`/vendor/etc/audio_policy_configuration.xml` 与 sku 配置中完全没有 `call_redirection` mixPort 与 route——Telephony Tx 仅 `sources="voice_tx,incall_music_uplink"`，Telephony Rx 仅 `sink="voice_rx"`。小米把 AOSP 16 的 CALL_REDIRECT 路由从 vendor policy 里删了。
- 免 root 不可修复：/vendor 只读分区，audio policy 无运行时动态修改 API。

### 4.3 传统下行录音（对照）

`VOICE_COMMUNICATION` 源 + shell 身份：AudioRecord 创建成功，6 秒 96000 字节（8kHz PCM16 完整）；幅度分析 max_amplitude=7720 / mean_abs=74——真实语音信号，非静音。

## 5. 结论

- **语义上**：该 API 是官方双向通话音频通道（下行提取 + 上行注入），理论上可替代「模拟蓝牙耳机」路线。
- **落地上**：在小米 HyperOS 3 上被 vendor audio policy 阉割，免 root 判死，除非未来 OTA 补回 `call_redirection` 配置。
- 免 root 纯软件上限：控制面全套（shell 权限实机 granted）+ 单向下行录音。
- 全双向必须硬件端点（蓝牙 HFP dongle / USB 声卡桥）。

## 6. 源码索引

- 权限定义：core/res/AndroidManifest.xml（android16-release）
- AudioManager：isPstnCallAudioInterceptable（9358-9368）、CALL_REDIRECT_* 常量（9383/9388/9393）、getCallUplinkInjectionAudioTrack（9459-9507）、getCallDownlinkExtractionAudioRecord（9531-9578）、checkCallRedirectionFormat（9407-9424）、getCallRedirectMode（9396-9405）
- AudioService：isPstnCallAudioInterceptable 服务端（6870-6890）、setMode 权限（6662-6669）、USAGE_CALL_ASSISTANT 放行（11239-11264）、AudioMix.isForCallRedirection（13547-13548、13587-13589）
- AudioTrack：setCallRedirectionMode（1331-1344）、buildCallInjectionTrack（1346-1371）、build 分支（1417-1423）
- AudioRecord：setCallRedirectionMode（825-834）、build 分支（1040-1042）
- AudioAttributes：FLAG_CALL_REDIRECTION（511）、isForCallRedirection（755-756）
- CTS：platform/cts commit b1237baa `CallAudioInterceptionTest`（Bug 189472651）
- 先例：github.com/chenxiaolong/BCR（issue #784 实为 CAPTURE_AUDIO_OUTPUT 权限丢失问题）；github.com/kitsumed/ShizuCallRecorder（Shizuku 双端通话录音）
