# 小米电脑管家通话组件架构（.NET 层反编译报告）

> 来源：小米电脑管家 5.8.1.121 .NET 程序集反编译（ilspycmd 8.2.0）+ 原生 DLL 字符串表。研究时间 2026-08。

## 1. 核心结论

小米电脑管家的「通话协同」不是常见的 `DllImport("MiTelephone.dll")` 直连模式，而是三层结构：

1. **原生层**（native C++）：`MiTelephone.dll`（`mitele::TelephoneImpl`，`Tele*` 导出）+ `MiSmartShareDLL.dll`（电话 / 相机 / 耳机业务逻辑）+ `micontinuity_sdk.dll`（micont channel，`com.windows.phone` 服务）
2. **C++/CLI 混合桥接层**：`MiSmartShareClrWrapper.dll`（/clr 编译，托管侧暴露 `TelephoneCooperationWrapper`，经空库名 `DllImport("")` 与函数指针 vtable 调用自身原生段）
3. **托管 UI 层**：`PcControlCenter.dll` 的 `SynergyUIService` + `TeleSynergyModel` 弹窗模型

真正的 JSON 协议、服务名、`Tele*` 导出全在原生 DLL；.NET 层只做回调翻译与 UI 驱动。

## 2. MiTelephone.dll 导出函数（原生符号）

```
TeleInitialize
TeleUninitialize
TeleReplyCall
TeleReplyRelease
TeleRegisterRingCallback
TeleRegisterCallStateCallback
TeleRegisteCallInfoCallback    <- 注意：原始导出名拼写就是 "Registe"（少一个 r）
TeleRegisterTransferCallback
TeleRegisterReleaseCallback
```

关联类型：`TeleOperateType`、`TeleReleaseType`（native enum）。

## 3. 业务接口 vtable 布局（ITelephoneCooperationBusiness）

托管方法通过 vtable 槽位直接调用原生段：

| 偏移 | 方法 | 对应原生 |
| --- | --- | --- |
| +0 | HandleTeleInit() | TeleInitialize |
| +8 | HandleAnswer(device_id) | 接听 |
| +16 | HandleReject(device_id) | 拒接 |
| +24 | HandleHangup(device_id) | 挂断 |
| +32 | HandleSilence(device_id, bool) | 静音 |
| +40 | HandleReleaseReply() | TeleReplyRelease |
| +48 | HandleTeleUnInit() | TeleUninitialize |

`device_id` 经 `marshal_as<std::string, System::String>` 转 UTF-8 std::string 后按 Cdecl 传入。

## 4. 原生 → 托管回调

```csharp
OnPhoneToastShow(sbyte* device_id, sbyte* address, sbyte* device_name, bool is_answered)
OnTeleActive(sbyte* device_id)
OnTeleToast(sbyte* device_id, midist.audio.ExceptionId exception_id)
OnContactNameUpdate(sbyte* device_id, sbyte* address, sbyte* contactName)
OnTeleTimeUpdate(sbyte* device_id, uint minutes, uint seconds)
OnPhoneToastClose(sbyte* device_id)
```

托管侧 `SynergyUIService` 状态机：`TelephoneStatus { None, Ringing, Answered }`。

异常枚举 `TeleExceptionId`：

```
UNKNOWN / CALL_TRANSFER / MIC_DEVICE_TERMINATE /
SPEAKER_DEVICE_TERMINATE / NET_OFFLINE / DEVICE_BUSY
```

## 5. JSON 字段（原生 DLL 字符串表）

### URI 与动作

- `relay://` URI scheme；`relayCall` 服务动作名

### 消息类型 / 动作

`ring`（type1）/ `transfer`（type2）/ `update_call_state`（type3）/ `update_call_info`（type4）/ `release`（type5）；`operate` / `operateType`（0=接听 1=挂断）

### 字段名（下划线 + 驼峰两种命名并存）

```
callState / call_state          通话状态（4=通话中 6=结束）
contactName                     联系人名
release / releaseType / release_type   释放（0=结束通知 1=会话释放）
relayType / relay_type          中继类型
support_relay                   是否支持中继
is_relay_valid_for_pc           中继是否对 PC 有效
channel / channel_id            音频通道（含 "channel:" "channel_id:" 拼接变体）
productChannel                  产品通道
kMiContChannelInfoConnMediumType 通道连接介质类型键
```

## 6. 原生层通话状态机骨架

`TelephoneImpl` 生命周期：`Initialize` / `Uninitialize`。

micont channel 相关：

```
micont::channel::ChannelManager::Get()
micont::channel::Channel / Packet / ConfirmInfo / PacketTransferProgress / IChannelListener
RegisterChannelListener / UnregisterChannelListener
AddServiceListener / AddServiceInfo
```

通道回调：

```
OnChannelConfirm
OnChannelCreateSuccess / OnChannelCreateFailed
OnChannelRelease
OnChannelReceive
OnChannelTransferProgressUpdate     <- 通话音频走独立通道，进度经此上报
OnServiceOnline / OnServiceOffline / OnServiceChanged
OnDeviceChanged / OnMessage / OnRequest / OnResponse
```

发送方法：`ReplayCall`（原文拼写，即 ReplyCall）、`ReplyRelease`、`SendResponse(int, ...)`（code 200 = 成功）。

`MiSmartShareDLL.dll` 相关：`TryCreateChannel` / `TryCreateP2PChannel` / `TryCreateP2PChannelTask`。

## 7. 音频控制

通话协同的麦克风 / 扬声器路由在 .NET 层没有实现——只有「设备异常」的 UI 呈现。实际音频引擎是原生 DLL：

- `MiDistributedAudio.dll`（471KB）、`MiPlayPCAudioDll.dll`（272KB）、`LibAudioRecorder.dll`
- swresample / avcodec 等 ffmpeg 组件
- `midist.audio` 命名空间（AudioEventType / ExceptionId）归 MiDistributedAudio 侧

结论：实现 Mac 侧通话音频需直接复刻原生层音频通道（channel 传输 + 本机采集 / 回放），.NET 层无可复用音频逻辑。

## 8. 两个勘误

- `IAppCallService`（定义在 PcControlCenter.dll）是「启动小米应用 / 小爱同学」的服务（OpenSystemOptimization / OpenXiaoaiApp / OpenSuperXiaoaiSearchBar），与电话通话无关。
- `CheckMicrophoneStatus / ExternalMicrophone / InterMicrophone`（XiaomiPcManager.dll）是会议助手 / 声纹录入的麦克风状态机，不是通话协同音频。通话协同的音频设备控制完全在原生层。
