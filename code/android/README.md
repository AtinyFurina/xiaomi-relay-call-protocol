# android/ —— 手机端免 root 探针（shell 身份）

三个独立探针，验证 Android 16 / HyperOS 3 上免 root（shell uid 2000）的通话音频能力边界。对应文档：[../docs/05-call-audio-interception.md](../docs/05-call-audio-interception.md)、[../docs/06-android-no-root-control-plane.md](../docs/06-android-no-root-control-plane.md)。

## 文件

| 文件 | 用途 |
| --- | --- |
| `ProbeInterception.java` | 反射探测 `AudioManager.isPstnCallAudioInterceptable()` / `getCallUplinkInjectionAudioTrack()` / `getCallDownlinkExtractionAudioRecord()` 的可用性与公开性 |
| `CallProbe.java` | 真实通话中尝试 extract / inject / duplex 创建（16k/8k），验证 `CALL_AUDIO_INTERCEPTION` 双工链路 |
| `LegacyRec.java` | 传统下行录音对照：`VOICE_COMMUNICATION` 源 + shell 身份 `AudioRecord`，验证免 root 单向听 |

## 构建与运行（免安装）

```
javac -release 11 <Probe>.java
# 转 dex：r8（com.android.tools:r8，自 dl.google.com/android/maven2 获取）
# 或 d8（输出目录须预先存在）
adb push <Probe>.dex /data/local/tmp/
adb shell app_process -Djava.class.path=/data/local/tmp/<Probe>.dex /data/local/tmp <Probe>
```

注意：

- `app_process` 以 shell（uid 2000）身份运行，自动持有 `CALL_AUDIO_INTERCEPTION` / `CAPTURE_AUDIO_OUTPUT` / `MODIFY_PHONE_STATE` 等签名权限（AOSP shell manifest 声明）。
- 需先 `Looper.prepareMainLooper()`（ActivityThread.systemMain 之前）。
- extract / inject 探针须在**真实通话进行中**运行（audio mode = MODE_IN_CALL）；空闲态创建会抛异常。

## 实测结论摘要（HyperOS 3，详见文档）

- `isPstnCallAudioInterceptable` = true（端点存在），但 vendor audio policy 删除 `call_redirection` 路由 → AudioFlinger 拒绝创建，双工判死。
- `LegacyRec`：6 秒 96000 字节（8kHz PCM16），max_amplitude=7720 —— 下行录音可行。
