# macOS 原生能力天花板：第三方通话类 App 可行性调研

> 研究时间 2026-08。调研对象：Apple Silicon Mac（macOS 15 Sequoia ~ 26 Tahoe）。方法：多轮网络检索，覆盖 Apple 官方文档、开发者论坛与第三方实现。

## 1. macOS 26 Tahoe 的 Phone 应用机制

- macOS 26（WWDC 2025 发布）新增独立 Phone 应用，但 Mac 没有蜂窝基带——Phone 应用是 **iPhone 中继**：同一 Apple ID + iCloud/FaceTime + 同一 Wi-Fi + iPhone 开启「Calls on Other Devices」，通话经 Apple 私有 Continuity 链路路由到 Mac。
- 对第三方项目的含义：这条 Continuity 通话链路是**私有、不可编程**的；第三方要做类 Continuity 体验只能自建中继（局域网 NWConnection 或云）。

## 2. 第三方可用的原生框架（上限）

| 能力 | 结论 |
| --- | --- |
| UserNotifications 通知 + 操作按钮 | 可用但受限：横幅默认需悬停才显示按钮；仅「提醒（Alert）」样式常驻显示按钮；第三方无法强制 Alert 样式 |
| MenuBarExtra 菜单栏常驻 | 可用（macOS 13+；配合 LSUIElement=true 做纯菜单栏 agent） |
| 自绘全屏来电窗口 | 可用（普通窗口置顶自绘），但非系统级、不能覆盖锁屏 |
| VoiceProcessingIO 低延迟全双工音频 | 可用（内置 AEC + AGC，macOS VoIP 标准选择） |
| AppIntents / App Shortcuts | 可用（Siri / Spotlight 集成） |
| SMAppService 登录自启 | 可用（macOS 13+，替代废弃的 LaunchAgent） |
| NWConnection / Network framework | 可用（需 NSLocalNetworkUsageDescription） |

## 3. 第三方无法触碰的系统行为

- **CallKit 不可用**：官方平台标注仅 iOS / iPadOS（及 visionOS），macOS / Catalyst 均不支持。PushKit VoIP 静默推送同样仅 iOS。
- **锁屏唤醒 / 覆盖锁屏**：不可行，无公开 API。
- **Focus / 勿扰集成**：无公开 API 读写 Focus 状态（仅私有手段可「读取」）。
- **系统通话状态栏 / 指示灯**：只能通过实际占用麦克风被动触发橙色指示灯。
- **系统级蓝牙免提接听事件**：第三方 App 无法作为系统 HFP 来电事件源。

## 4. 蓝牙 HF（耳机）角色实测判死

- SDK 层面：`IOBluetoothHandsFreeDevice` 头文件与 dyld 符号在 macOS 26.5.1 均存在，看似可做 HFP-HF 角色。
- 实测（SSH + clang 编译 ObjC 验证程序，真机 + 蓝牙配对 + ACL 连接 + SDP 查询全通）：
  - SDP 查询全通：24 个服务，Handsfree Gateway chan=1、Headset Gateway chan=2 均在。
  - 但 `IOBluetoothHandsFreeDevice connect` 在 ACL+SDP 全通条件下永远无法建立 HFP 连接。
  - 手机日志铁证：RFCOMM 复用层握手成功后 `port_find_mcb_dlci_port: Cannot find allocated RFCOMM app port for DLCI 8`——macOS 26 的实现发出 DLCI 8，手机侧没有任何服务注册该通道（HFP AG 在 channel 1），手机拒绝。
- **结论：macOS 26.5.1 的 IOBluetoothHandsFreeDevice 是「符号保留、功能已死」的实现级损坏。零硬件全双向判死。**
- 教训：SDK 头文件存在 ≠ 功能活着，必须运行时实测。

## 5. 蓝牙 HF 路线的可行替代：BTstack + USB dongle

- macOS 内置蓝牙控制器不对用户态暴露 HCI；BTstack 需经 libusb + USB 蓝牙 dongle（Broadcom/CSR 等 HCI 芯片）作为 HCI 传输。
- BTstack 支持 HFP（含 HF 与 AG 角色）、A2DP、AVRCP、GATT、LE Audio（BAP unicast、TMAP、LC3）。
- 音质边界：HFP 窄带 8kHz CVSD 或宽带 16kHz mSBC；LE Audio（LC3）音质更好但 unicast client 成熟度需验证。
- 授权：BTstack 双授权模型——非商业 / 教育免费，商业需向 BlueKitchen GmbH 购买；与 GPL-3.0 分发的兼容性需单独评估。

## 6. 音频工程已知坑（Apple Silicon 48kHz 全双工链路）

- 沙箱麦克风 entitlement / TCC 授权弹窗。
- 设备热切换：插拔耳机、蓝牙切换需监听 `kAudioHardwarePropertyDefaultOutputDevice` 并重配置。
- 锁屏 / 后台生命周期：锁屏时播放可继续（QA1606 方案），录音取决于进程存活。
- 无 AVAudioSession：设备选择靠 Audio Hardware API；与系统音乐是混音关系，无 iOS 式自动避让。
- 蓝牙耳机 HFP 模式下麦克风仅 8/16kHz，音质受限（协议本身限制）。

## 7. 总结

macOS 第三方通话类 App 的体验天花板：

> 菜单栏常驻 + 通知横幅（带声音与受限操作按钮）+ 自绘全屏来电窗口 + VoiceProcessingIO 低延迟全双工音频 + 登录自启 + AppIntents + 局域网中继。

做不到：系统级来电全屏、锁屏唤醒、CallKit 通话状态、Focus 集成、系统级蓝牙免提接听。引入 USB 蓝牙 dongle + BTstack 后可在应用层模拟 HFP-HF 耳机实现免 root 双向通话，属硬件外挂而非原生能力。
