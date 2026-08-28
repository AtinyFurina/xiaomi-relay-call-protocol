# 手机侧 Mirror Synergy 通话协同协议（新一代）逆向文档

> 来源：对 HyperOS 3 / Android 16 小米手机的三个系统 APK（`com.milink.service`、`com.xiaomi.mi_connect_service`、`com.xiaomi.mirror`）的反编译分析（jadx 1.5.6，共 3.5 万+ 类）。研究时间 2026-08。
> 相关：与 [01-mi-telephone-protocol.md](01-mi-telephone-protocol.md) 中的 `com.windows.phone:relayCall` 是**两代 / 两套协议**。

## 1. 一句话结论

手机侧「通话协同」不走 MiPlay，也不走 Netbus 的 `com.windows.phone` 通道。核心实现藏在 `com.xiaomi.mirror`（投屏 App）里：`MirrorCallService` 监听通话状态，把通话音频通过**独立加密 P2P UDP 通道（MirrorControl，默认端口 7102）**双向传输，控制面（振铃 / 接听 / 挂断 / 状态）走 Netbus / mirror 协议消息。

## 2. 服务名（Netbus 服务注册）

三个手机 APK 里都搜不到字符串 `com.windows.phone`——它只存在于电脑侧 `MiTelephone.dll`。手机侧使用：

| 服务名 | 说明 |
| --- | --- |
| `com.xiaomi.mirror:synergy` | 手机注册的投屏协同服务 |
| `pcmanager:synergy` | 电脑（PC 为对端）注册的投屏协同服务 |
| `com.ios.phone:relayCall` | iOS 电话接力（通知级）服务过滤名，手机去发现 iPhone 用 |

iOS 接力判定：服务数据 `serviceData[0]` 的低两位（bit1=WLAN，bit2=REMOTE）同时为 1 才判定支持 VoIP 接力。

## 3. 通话状态监听与上报

核心类 `com.xiaomi.mirror.relay.G`（日志 tag `MirrorCallService`，单例）：

- SDK < 31：`PhoneStateListener.onCallStateChanged(state, number)`
- SDK >= 31：`TelephonyCallback.CallStateListener.onCallStateChanged(state)`

回调汇聚到 `handleCallStateChange`：

```
state 0 = IDLE     → onCallEnd
state 1 = RINGING  → 判定支持后 setCallRelayActive
state 2 = OFF_HOOK → onCallStart
```

上报消息（protobuf / SimpleEventMessage，非明文字段 JSON）：

1. `DeviceStatusMessage`（底层 protobuf `DeviceStatus.isCall`，bool）——手机把「是否通话中」广播给投屏对端。
2. `CallMessageHelper$Content`（Gson 友好）——对端发给手机的接听 / 挂断命令载体：

   ```java
   public int operate = -1;   // 操作码：接听/挂断
   public String target;      // 目标号码/设备
   ```

3. `SimpleEventMessage.event` 事件码（控制面）：
   - 23 = 发送 KeyData（密钥交换，sendKeyBytes）
   - 24 = MirrorStart（onCallStart）
   - 25 = MirrorStop
   - 26 = MirrorClosed
   - 31 = SinkStart（携带端口）
4. `VoipMessage`（protobuf `Voip.VoipEvent`，应用音频接力）：
   - `eventType`：0=START_REQUEST，1=START，2=STOP_REQUEST，3=RING_START，4=RING_STOP
   - 字段：`port` / `key` / `audioBufferSize` / `pkg` / `appName` / `appIcon`

AIDL 接口（`com.xiaomi.mirror.ICallRelayService`，供系统内其他组件调用）：

```java
void setCallState(int)                    // 0=IDLE, 1=IN_USE
void sendRelayMessage(String)
void registerCallRelayListener(ICallRelayListener)
// ICallRelayListener: onAddressUpdate(String) / onMessage(String)
```

## 4. 音频通道（MirrorControl P2P UDP）

证据链：`com.xiaomi.mirror.relay.G` + `CallRelayAudioManager`。

- 通道类：
  - `MirrorControlAudioSource`（上行，手机 → 对端）
  - `MirrorControlAudioSink`（下行，对端 → 手机）
  - 描述符：`MirrorMetaInfo.AudioDesc.PHONERELAY`，`DeviceType.PHONE→PAD`（source）/ `PAD→PHONE`（sink）
- 传输参数：
  - 默认端口 7102，`getUnUsedPort` 每次 +3 协商
  - 采样率 8000 Hz、单声道、PCM16、码率 192000 bps
  - AAC 编码：MediaFormat `audio/mp4a-latm`
- 加密（ECDH 密钥协商）：
  1. `initECDH` → `KeyData { p2pIp, port, keyBytes }`
  2. 经 `SimpleEventMessage` event=23 交换
  3. 32 字节 key 拆分：前 16 字节 = IV，16..32 字节 = AES key
  4. 经 `setAudioSourceOption(7, key, 16)` / `(8, iv, 16)` 注入

## 5. 录音实现（AudioRecord）

无独立 audio 子进程——投屏 App 内部线程直接采集：

- 线程名 `CallRecordThread`（日志 tag `AudioHardEncoder`）：

```java
new AudioRecord.Builder()
  .setAudioFormat(8000, MONO, PCM_16BIT)
  .setAudioSource(i7)          // i7 = 3（VOICE_DOWNLINK）或 7（VOICE_COMMUNICATION）
  .build()
```

- 读取循环 → `MirrorControlAudioSource.WriteStream(false, buf, nanoTime/1000)`
- 调度层 `CallRelayAudioManager`：`startSource/startSink/stopSource/stopSink`
- 平板（`Build.IS_TABLET`）额外走蓝牙 HFP 路由：

```java
AudioManager.setMode(3 /* MODE_IN_COMMUNICATION */) + startBluetoothSco()
// 结束：setMode(0) + stopBluetoothSco()
// startBluetoothSco 前轮询 getDevices(2) 是否含 type==8（蓝牙 SCO 设备）
```

- 静音：`setMicrophoneMute` / `incall_music_mute=`
- 车机场景独立路径：`CarAudioHardEncoder` + `MiDynamicAudioRecord`，`AudioManager.setParameters("routecast=on;uid=...;device=remote_submix")`，AudioSource 8（REMOTE_SUBMIX）

## 6. 支持判定与开关

- 支持判定 `PhoneSupportUtils`：读 `com.android.incallui` 的 metaData `incall_mirror >= 1`；`isWiredHeadsetOn` / `isHeadsetConnected` 决定路由
- 全局设置项：
  - `Settings.Global "mirror_call_relay_active"`（通话接力激活态 1/0）
  - `Settings.Secure "pref_key_connectivity_relay_call_state"`（接力开关，默认 1 开）
- 苹果通话接力（通知级，非音频，与手机→电脑协同是两回事）：
  - `ro.miui.fromAppleRelayCall.version==1`、`persist.vendor.audio.cloud.enable.hfpclient`、`bluetooth.profile.hfp.hf.enabled` 三者同时 true 才启用
  - 广播 `com.milink.service.ancs.ACTION_ANCS_CALL`；手机当 HFP-HF 客户端接苹果来电

## 7. 两代协议对账

| 维度 | 电脑管家（Windows） | 手机侧（HyperOS 3） |
| --- | --- | --- |
| 服务名 | `com.windows.phone:relayCall` | `com.xiaomi.mirror:synergy` / `pcmanager:synergy` |
| 控制面 | JSON over micont channel | protobuf + SimpleEventMessage |
| 音频 | 独立 channel（OnChannelTransferProgressUpdate） | MirrorControl P2P UDP（7102，ECDH+AES） |
| 编码 | 待验证 | AAC 8kHz 192kbps |

结论：手机 APK 已不再包含 `com.windows.phone` 的实现，该 PC 通道在手机侧要么已下线、要么下沉到未反编译的系统组件（如 `com.android.phone` / 系统 framework）。若要做互操作客户端，应优先对齐手机侧 MirrorControl P2P UDP + ECDH 音频通道。

## 8. 关键类速查表

| 类 | 职责 |
| --- | --- |
| `com.xiaomi.mirror.relay.G` | MirrorCallService 单例；状态监听 / 音频启停 / 密钥交换 / 静音 |
| `com.xiaomi.mirror.relay.N` | PhoneSupportUtils；inCallUI 支持判定 |
| `p067i2.B` | CallRelayAudioManager；startSource/startSink |
| `p067i2.C0737v` | AudioHardEncoder（CallRecordThread）；AudioRecord 创建与读取 |
| `p156t3.C0986a` | AAC 编码参数（audio/mp4a-latm, 192000bps） |
| `com.xiaomi.mirror.message.VoipMessage` | 应用音频接力事件 |
| `com.xiaomi.mirror.message.DeviceStatusMessage` | 通话态广播 |
| `com.xiaomi.mirror.relay.KeyData` | p2pIp / port / keyBytes |
| `com.xiaomi.mirrorcontrol.MirrorControlAudioSource/Sink` | P2P UDP 音频收发 |
| `com.xiaomi.mirror.synergy.CallRelayService` | AIDL 客户端包装 |
