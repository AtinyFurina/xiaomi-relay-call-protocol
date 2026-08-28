# xiaomi-relay-call-protocol

Xiaomi 跨设备「电话协同」（relayCall）私有协议逆向研究文档集。

本项目是对小米生态内「PC 接打手机电话」能力（对标 Apple Continuity 的通话流转）所做独立逆向研究的**知识结晶**：协议格式、消息语义、会话时序、音频通道形态与平台能力边界。面向互操作与安全研究。

- 研究对象：小米电脑管家（Windows）、互联服务 / HyperOS（Android 手机）、互联服务（macOS）
- 研究时间：2026-08
- 状态：研究进行中，本文档集将随研究推进更新

## 内容索引

### 文档（docs/）

| 文档 | 主题 |
| --- | --- |
| [docs/01-mi-telephone-protocol.md](docs/01-mi-telephone-protocol.md) | 核心协议：`com.windows.phone:relayCall`，JSON over micont channel，消息类型、会话生命周期、mDNS 发现与通道方向 |
| [docs/02-mirror-synergy-protocol.md](docs/02-mirror-synergy-protocol.md) | 手机侧新一代协议：`com.xiaomi.mirror:synergy`，protobuf 控制面 + MirrorControl P2P UDP 音频通道（ECDH+AES） |
| [docs/03-pc-client-architecture.md](docs/03-pc-client-architecture.md) | 小米电脑管家通话组件三层架构：原生 DLL / C++/CLI 桥接 / 托管 UI，Tele\* 导出与 vtable 布局 |
| [docs/04-mtp-netbus-findings.md](docs/04-mtp-netbus-findings.md) | 「MTP / Netbus」考证：两个名词均查无实据，官方互联通道的账号 / 设备身份 / 加密三重绑定 |
| [docs/05-call-audio-interception.md](docs/05-call-audio-interception.md) | Android 16 `CALL_AUDIO_INTERCEPTION` API 语义（AOSP 源码级）与小米 HyperOS 3 真机实测结论 |
| [docs/06-android-no-root-control-plane.md](docs/06-android-no-root-control-plane.md) | 免 root 控制面：ADB / Shizuku 权限边界实测，接打挂断 / 拨号 / 通话录音的可行性与硬阻断 |
| [docs/07-macos-native-capabilities.md](docs/07-macos-native-capabilities.md) | macOS 第三方通话类 App 的原生能力天花板：CallKit 缺失、通知限制、蓝牙 HF 角色实测判死 |
| [docs/08-audio-channel-survey.md](docs/08-audio-channel-survey.md) | 音频通道选型（Opus over UDP / aoo / WebRTC 对比）与竞品盘点（scrcpy、Phone Link、KDE Connect 等） |

### 代码（code/）

| 目录 | 内容 |
| --- | --- |
| [code/android/](code/android/) | 手机端免 root 探针：CALL_AUDIO_INTERCEPTION 探测、下行录音 PoC（Java） |
| [code/macos/](code/macos/) | e0 系列：micontinuity_sdk 通道注册 / 账号注入 / 密钥读取探针（ObjC++） |
| [code/mtp-legacy/](code/mtp-legacy/) | 早期 MTP SDK 探测五件套与蓝牙 HFP 桥（历史资产） |

## 关键结论速览

1. **两代协议并存**：Windows 电脑管家的 `com.windows.phone:relayCall`（JSON over micont channel）与 HyperOS 3 手机内的 `com.xiaomi.mirror:synergy` / `pcmanager:synergy`（protobuf 控制面 + MirrorControl P2P UDP 音频，8kHz AAC，ECDH+AES）是两套独立协议。
2. **通道方向**：通话通道由手机侧主动拨入 PC 侧注册的 relayCall 服务，接收端（PC/Mac）必须做服务端并发布 `_lyra-mdns` 记录。
3. **发现过滤器**：手机只追踪「同账号配对（trustedType=1）」设备上三个 relayCall 服务的上线 / 下线。
4. **免 root 边界**：控制面（来电 / 接打挂断 / 拨号 / 通话记录）在 shell 身份下完全可行；下行录音可行；上行音频注入在小米 HyperOS 3 上被 vendor audio policy 阉割（`CALL_AUDIO_INTERCEPTION` 的 `call_redirection` 路由被删除），免 root 判死。
5. **macOS 天花板**：CallKit / PushKit VoIP / 锁屏唤醒 / Focus 集成均不可用；`IOBluetoothHandsFreeDevice` 符号存在但实现级损坏，内置蓝牙无法做 HF 角色。

## 许可

- **代码（`code/`）**：GNU GPL v3.0，全文见 [code/LICENSE.GPL-3.0.txt](code/LICENSE.GPL-3.0.txt)
- **文档（`docs/`、本 README）**：[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)，全文见根目录 LICENSE

引用请署名并保持相同许可。

## 免责声明

- 本文档集与代码是独立安全研究产物，与小米公司无任何关联，亦未获得其任何支持。
- 文档仅描述协议格式、公开 AOSP 源码分析与真机观测结果，**不包含任何小米专有代码**；代码为研究者自研探针。
- 文中出现的设备标识、账号、电话号码、主机名等个人信息**均已脱敏**，示例值以 `<...>` 占位或使用掩码；代码中的 UID / 设备 ID / IP / 路径已替换为占位值（见 `code/README.md`）。
- **`code/macos/` 下的探针含伪账号注入、SDK patch 与密钥读取手法**，在部分司法辖区可能触及反规避条款并可能违反小米用户协议；仅限在自己合法持有的设备上进行互操作与安全研究。
- 本仓库内容仅供学习、互操作与安全研究用途。

## 关联项目

本文档集是「mac-to-mi-call」项目的公开知识层。该项目目标：在 Apple Silicon Mac 上原生接打小米手机电话（独立开源替代，对标 Continuity 体验）。
