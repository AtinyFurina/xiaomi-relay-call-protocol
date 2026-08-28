# code/ —— 逆向探针与研究代码

本目录是 xiaomi-relay-call-protocol 研究项目的**代码部分**：用于验证 [../docs](../docs) 中协议结论的探针与 PoC。

## 许可

本目录下全部代码以 **GNU General Public License v3.0（GPL-3.0）** 分发，全文见 [LICENSE.GPL-3.0.txt](LICENSE.GPL-3.0.txt)。

仓库其余部分（`docs/`、`README.md`）以 CC BY-SA 4.0 分发，见仓库根目录 LICENSE。

## 目录

| 目录 | 内容 | 平台 |
| --- | --- | --- |
| [android/](android/) | `CALL_AUDIO_INTERCEPTION` 权限探测、下行录音 PoC（3 个 Java 探针） | Android（免 root，shell 身份） |
| [macos/](macos/) | e0 系列：micontinuity_sdk 通道注册 / 账号注入 / 密钥读取探针（ObjC++） | macOS（Apple Silicon） |
| [mtp-legacy/](mtp-legacy/) | 早期 MTP SDK 探测五件套与蓝牙 HFP 桥（历史资产） | macOS |

## 脱敏说明

- 代码中的账号 UID 已替换为 `0000000000`，设备 ID 替换为 `XXXXXXXX`，局域网 IP 替换为 `192.168.1.10/20`，本机路径替换为 `/Users/YOUR_USERNAME/` 或 `$HOME`。
- 恢复真实值后方可复现原文行为；替换点均有头部注释标记。

## 风险披露（重要）

- `macos/e0_account.mm` 含**伪造账号注入**（向官方 SDK 注入构造的账号对象）与 **SDK 运行时 patch**，`macos/e0_brute3.mm` / `e0_extract.mm` 用于**读取本机已安装官方 App 的密钥材料**。这些手法在部分司法辖区可能触及反规避（如 DMCA §1201 类）条款，并可能违反小米用户协议。
- 本目录代码**仅供在自己拥有、合法安装软件的设备上进行互操作与安全研究**。请勿用于获取他人设备数据、破坏软件完整性或任何违反当地法律与服务条款的用途。
- 研究代码是「实验室状态」：缺少生产级健壮性，部分依赖未文档化的二进制偏移与行为，可能随时因官方 App 更新失效。

## 构建与运行

各子目录 README 有简要构建说明。真实运行环境依赖（仅 macos/）：

- 官方「小米互联服务」App 已安装（SDK 位于其 Frameworks 目录）
- Apple Silicon Mac + Command Line Tools（clang++）
