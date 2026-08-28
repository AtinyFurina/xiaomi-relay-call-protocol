# macos/ —— e0 系列探针（micontinuity_sdk 通道研究）

在 macOS 上驱动官方「小米互联服务」内置 `micontinuity_sdk.framework`，复刻 relayCall 服务端行为的实验探针。对应文档：[../docs/01-mi-telephone-protocol.md](../docs/01-mi-telephone-protocol.md)。

## 文件

| 文件 | 用途 |
| --- | --- |
| `e0_account.mm` | 完整启动序列：MTPEntryInit → 身份对注入（如存在）→ 伪账号注入 → NetbusInit → 账号模块自检 → `RegisterChannelListener("com.windows.phone:relayCall")` → mDNS 端口发现 + 拨号循环。含 crash-skip 信号处理器与 SDK 运行时 patch |
| `e0_brute3.mm` | 进程内读取钥匙串密钥材料（密钥不打印到终端），输出到指定文件 |
| `e0_extract.mm` | 经 SDK `LoadSymmetricKey` 路径提取 storage.lyra 解密密钥 |
| `build_e0.sh` / `build_extract.sh` | 构建脚本（clang++，链接官方 App Frameworks，ad-hoc 签名 .app） |

## 构建

前置：Apple Silicon Mac、Command Line Tools、已安装官方「小米互联服务」App（其 Frameworks 目录含 `micontinuity_sdk.framework`、`miaccount.framework`）。

```
bash build_e0.sh        # 产出 /tmp/e0_account.app 并启动
bash build_extract.sh   # 产出 /tmp/e0_extract.app
```

## 关键事实（研究记录）

- SDK 按 bundle id 隔离存储与钥匙串项；`RegisterChannelListener` 需要账号实例（`IMiAccountMediator`），否则返回 52002。
- `RegisterService(0x00070020)` 调用会引发 SDK 跳转到数据地址（本探针已隔离到环境变量开关 `E0_REGISTER`）。
- 广告广播（`_lyra-mdns`）依赖设备身份对（storage.lyra 解密）+ 账号状态，仅注册监听不足以发布。
- 官方 App 为沙盒应用：真实 storage.lyra 位于 `~/Library/Containers/com.xiaomi.hyperConnect/Data/Library/Caches/com.xiaomi.hyperConnect/storage.lyra`。

## 风险（务必阅读）

- **伪账号注入与 SDK patch 是对官方鉴权与代码完整性的主动规避**；密钥读取探针直接接触官方 App 的密钥材料。在部分司法辖区可能触及反规避条款，并可能违反小米用户协议。
- 仅限在**你自己的设备**上用于互操作与安全研究。
- 官方 App 更新（含 macOS 更新重置 DevToolsSecurity、钥匙串密钥轮换）会使本代码失效，属预期。
