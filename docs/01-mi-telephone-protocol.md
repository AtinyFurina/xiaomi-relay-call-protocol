# MiTelephone 通话协同协议（relayCall）逆向文档

> 核心协议文档。来源：小米电脑管家 5.8.1.121 的 `MiTelephone.dll` / `micontinuity_sdk.dll`（符号与字符串表）、真实会话日志、macOS 版互联服务内置 `micontinuity_sdk.framework`（符号交叉印证）、手机 logcat 与局域网 mDNS 实测。研究时间 2026-08。
> 说明：文档中所有设备标识、号码均为脱敏占位。

## 1. 服务标识

- Netbus 服务名：`com.windows.phone:relayCall`（完整带后缀）
- 手机侧过滤的服务名三件套：`com.android.phone:relayCall`、`com.ios.phone:relayCall`、`com.windows.phone:relayCall`
- 传输：MTP channel（`micontinuity_sdk` 的 CallSession 通道），channel_id 每次会话动态分配
- 角色：电脑端 role = 1
- 设备 ID：手机 `<phone-did>`，电脑 `<pc-did>`
  - 勘误：早期笔记曾将两者写反。以 operate/response 的 `requestDeviceId` / `responseDeviceId` 语义反推可证——**发送方填入自己的 ID**（见第 5 节）。

## 2. 初始化序列（TelephoneImpl::Initialize）

```
1. AddServiceListener          （result 0 = 成功）
2. AddServiceInfo
3. RegisterChannelListener
4. GetLocalDeviceInfo
5. Initialize completed
```

与 `NetbusRegisterService(0x00070020)` 的调用链一致（micont SDK 层）。PC 端 `MiTelephone.dll` 字符串确认 `AddServiceInfo` 存在（`service_data={hash,len}`）；Mac SDK 无对应 C 导出，等价物为 `NetbusRegisterService(uint serviceId=0x00070020, AppInfo, ServiceIdResultCallback)`。

## 3. 消息格式

通用形式：

```
relay://<action>:<messageId>/<direction>?<json>
```

- `direction`：`request`（对端发来）或 `response`（本端发出）
- `messageId`：单调递增整数（跨会话）

## 4. 消息类型表

| type | 动作 | 载荷示例 |
| --- | --- | --- |
| 1 | `ring`（来电） | `{"hostDeviceName":"Xiaomi 17","telecomCallId":"TC@63_1","address":"1XX-XXXX-XXXX","requestDeviceId":"<phone-did>"}` |
| 2 | `transfer`（通话转移 / 结束记录） | `{"connectDuration":3769,"connectTimeMillis":1787449245061,"hostDeviceName":"Xiaomi 17","address":"<REDACTED>","requestDeviceId":"<phone-did>"}` |
| 3 | `update_call_state`（通话状态） | `{"callState":6,"address":"1XX-XXXX-XXXX","requestDeviceId":"<phone-did>"}` |
| 4 | `update_call_info`（联系人信息） | `{"contactName":"<contact>","address":"1XX-XXXX-XXXX","requestDeviceId":"<phone-did>"}` |
| 5 | `release`（释放） | `{"releaseType":0|1,"address":"1XX-XXXX-XXXX","requestDeviceId":"<phone-did>"}` |

## 5. 操作（本端 → 手机）

`operate`（接听 / 挂断）：

```
relay://operate:<id>/request?{"address":"1XX-XXXX-XXXX","operateType":0|1,"requestDeviceId":"<pc-did>"}
```

- `operateType`：0 = 接听；1 = 拒接 / 挂断

响应：

```
{"address":"...","callstate":-1,"code":200,"msg":"ok","responseDeviceId":"<phone-did>"}
```

## 6. 状态值

- `callState`：4 = 通话中；6 = 通话结束
- `releaseType`：0 = 来电结束 / 拒接通知；1 = 会话释放（出现在 transfer 之后）
- 通道错误码：16032（正常释放）、16034

## 7. 会话生命周期（来电场景，实测时序）

```
1. OnChannelConfirm          （channel_id 分配）
2. OnChannelCreateSuccess    （role 1）
3. ring 消息（type 1）
4. update_call_info（type 4，联系人名）
5. 接听：operate(0) → update_call_state callState 4
   拒接：operate(1) 或直接 release(0) → callState 6
6. 通话结束：release(0) → transfer（带 connectDuration）→ release(1)
7. OnChannelRelease          （err_code 16032/16034）
```

## 8. 通道建立方向（关键结论）

PC 侧实时日志还原的完整服务端时序：

```
手机主动拨 PC 的 relayCall 服务
→ PC OnChannelConfirm
→ ConfirmChannel
→ 手机 OnRequestSocketPort
→ PC 建 KCP/UDP 数据通道（动态端口，security=1 加密，channel_mtu=65280）
→ NotifyChannelServerCreated
```

结论：**接收端（PC/Mac）必须做服务端**——注册 `com.windows.phone:relayCall` 并让手机发现；通话方向固定为手机 → PC。PC 也会反向拨手机的 `com.milink.service:universalClipboard`（对称协议，剪贴板业务），但通话通道方向固定。

## 9. 局域网发现（mDNS）

- 服务类型：`_lyra-mdns._udp`
- 广播端口：手机侧会旋转变化（实测 47658 附近）；PC 侧同样动态
- mDNS TXT AppData 结构（两样本对照解码）：

```
[type 02/00][ver 41][n 01/04][did 4B][18 95][00 05 19][2B 变体][07]
[0A 03 01 <port 2B BE>][01 <01|02> 20][23 00 23][02 <2B>][02 0F <设备名 UTF-8>]...
```

- 手机额外尾缀：`26 00 26 05 04`
- 介质类型：手机 wlan（MediumType=256）；PC 以太网（MediumType=8192）
- 注意：**广告广播依赖设备身份对 + 账号状态**，仅注册服务监听不足以发布 mDNS 记录

## 10. 手机侧发现过滤器（logcat 实测）

```
lyra-net-AdapterServiceListener:
{
  "trustedTypeFilter": [1],
  "serviceFilter": "com.android.phone:relayCall" | "com.ios.phone:relayCall" | "com.windows.phone:relayCall",
  "mediumTypeFilter": [2, 32, 128, 65536, 262144]
}
```

含义：手机只追踪**信任类型 1（同账号配对）**设备上这三个 relayCall 服务的上线 / 下线。对无身份 / 未配对设备的拨号请求，RTM 握手被静默忽略。

## 11. 通道传输进度

`OnChannelTransferProgressUpdate`（progress state 0，current/total 约 99-172）：消息收发后的通道字节 / 包计数心跳，通话期间伴随出现。音频数据是否复用此通道计数待验证。

## 12. 补充字段（.NET 反编译字符串表增补）

- `relayType` / `relay_type`：中继类型
- `support_relay`：是否支持中继
- `is_relay_valid_for_pc`：中继是否对 PC 有效
- `channel` / `channel_id`：音频通道标识（含 `"channel:"` `"channel_id:"` 冒号拼接变体）
- `kMiContChannelInfoConnMediumType`：通道连接介质类型键
- Windows 侧通道建立函数：`MiSmartShareDLL.dll` 的 `TryCreateChannel` / `TryCreateP2PChannel`
- Windows 侧音频引擎：`MiDistributedAudio.dll` + ffmpeg（swresample / avcodec）

## 13. 服务 ID 体系（手机侧实测）

- `00070424`：lyra 共享通道
- `00070727`：MiPlay
- `00070A2A`：SharedChannelImpl
- `0x00070020`：relayCall（来自旧项目逆向，手机侧日志待最终印证）

## 14. 待验证清单

- 通话音频承载：channel 内音频包 or 独立 MiPlay / MirrorControl 通道
- 拨出（dial）流程：日志中未见，需反编译补充（`TeleReplyCall` 的 operateType 应有拨号值）
- `operate` 请求的 `requestDeviceId` 语义在更多样本下复核
