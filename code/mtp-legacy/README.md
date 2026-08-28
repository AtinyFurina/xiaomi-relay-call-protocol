# mtp-legacy/ —— 早期 MTP SDK 探测五件套（历史资产）

2026-08 前一个研究阶段的产物：对官方互联 SDK 的早期探测程序。因「MTP / Netbus」路线的名词查无实据（见 [../docs/04-mtp-netbus-findings.md](../docs/04-mtp-netbus-findings.md)），本套代码定位为**历史参考**：SDK 调用序列、结构体布局（AuthInfo / CallerKey / ServerInfo）与运行结论仍有参考价值。

## 文件

| 文件 | 用途 |
| --- | --- |
| `mtp_probe.c` | SDK 基础探测 |
| `mtp_init_probe.c` | `MTPEntryInit` 冒烟（实测返回 SUCCESS） |
| `mtp_listen_probe.c` | `MTPEntryListen` 监听探测 |
| `mtp_register_probe.c` | `NetbusRegisterService(0x00070020)` 服务注册探测 |
| `mtp_connect_probe.c` | `MTPEntryConnect` 连接探测（AuthInfo / CallerKey 字节级布局） |
| `netbus_state_probe.c` | Netbus 运行时状态查询 |
| `mtp_app.mm` | Lyra BusinessAuthService `GetCurrentAppInfo`（AppInfo 签名认证） |
| `hfbridge.m` | Mac 蓝牙 HFP 桥（已判死路线，保留作参考） |
| `mac-call-bridge-*.sh` | 桥接运行 / 安装脚本 |

## 构建

依赖官方 App 内置 `micontinuity_sdk.framework`（rpath 指向其 Frameworks 目录），clang / clang++ 直接编译。

## 已知结论

- `MTPEntryInit` 返回 SUCCESS；`MTPEntryConnect` 的 serverInfo / authInfo / callerKey 字节布局已逆出（见源码注释）。
- `BusinessAuthService` 是官方 App 内部类（framework 不导出）——`mtp_app.mm` 直接链接会失败，需动态解析。
- `hfbridge.m` 路线已判死：macOS 26 的 `IOBluetoothHandsFreeDevice` 实现级损坏（见 [../docs/07-macos-native-capabilities.md](../docs/07-macos-native-capabilities.md) 第 4 节）。
