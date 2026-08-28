# 免 root 控制面：ADB / Shizuku 权限边界实测

> 真机：小米 17 / HyperOS 3 / Android 16（API 36），未 root（ro.secure=1），仅无线 ADB。研究时间 2026-08。

## 1. 核心机制：Shizuku 与 shell 身份

- Shizuku 的 UserService 让代码以 **shell（uid 2000）** 身份运行。
- AOSP 的 shell 进程 AndroidManifest 已声明一批 `signature|privileged` 权限，因此无需给自己 app 授权即可在 shell 进程内调用它们。
- Shizuku 作者 RikkaW 确认：*"Use UserService, your code will run under shell (adb) user (uid 2000), no need to request these permissions as they are already granted to adb."*
- 注意：UserService 进程不是合法 app 进程，Context 类 API（registerReceiver、getContentResolver 等）受限；但 AudioManager / TelecomManager 等系统服务 Binder 绑定可用。

## 2. shell 身份权限清单（真机 dumpsys package 实测）

| 权限 | 状态 | 用途 |
| --- | --- | --- |
| MODIFY_PHONE_STATE | granted=true | 接听 / 挂断 / 拨号 |
| CAPTURE_AUDIO_OUTPUT | granted=true | 通话录音（双端） |
| MODIFY_AUDIO_ROUTING | granted=true | 音频路由切换 |
| CALL_AUDIO_INTERCEPTION | granted=true | 通话音频拦截（见 05 号文档，vendor 阉割） |
| CONTROL_INCALL_EXPERIENCE | 权限定义存在 | 通话状态 / 通话中控制 |
| BIND_INCALL_SERVICE | 权限定义存在 | InCallService 绑定 |

另实测：`adb root` 不可用（production build），root 边界确认焊死。

## 3. pm grant 的硬边界

- `adb shell pm grant` 只能授予 protection level 为 **normal / dangerous** 的权限；`signature|privileged` 权限（MODIFY_PHONE_STATE、CAPTURE_AUDIO_OUTPUT、CONTROL_INCALL_EXPERIENCE、MODIFY_AUDIO_ROUTING）对普通应用 pm grant 必然失败。
- 小米的「USB 调试（安全设置）」只放开 GRANT_RUNTIME_PERMISSIONS，不改变 signature 权限的不可授予性。
- dangerous 权限可 pm grant：`READ_PHONE_STATE`、`CALL_PHONE`、`READ_CALL_LOG` / `WRITE_CALL_LOG`（部分场景仍受默认拨号器角色限制）。
- 因此正确路径是 **pm grant 授 dangerous 权限给 app + Shizuku UserService 承载 signature 权限调用**，两者配合。

## 4. 控制面可行性（逐项）

| 需求 | 结论 | 途径 |
| --- | --- | --- |
| 来电 / 去电 / 通话状态与号码 | 可行 | dumpsys telecom / telephony.registry 完整可读（CallsManager、CallAudioModeStateMachine、mCallIncomingNumber）；app 内 READ_PHONE_STATE（pm grant）或 shell CONTROL_INCALL_EXPERIENCE |
| 拨出电话 | 可行 | CALL_PHONE（pm grant）或 shell MODIFY_PHONE_STATE + placeCall |
| 接听 / 挂断 | 可行 | shell MODIFY_PHONE_STATE + acceptRingingCall / endCall（无需默认拨号器角色） |
| 通话录音（双端） | 可行 | shell CAPTURE_AUDIO_OUTPUT（先例：ShizuCallRecorder） |
| 音频路由切换 | 可行 | shell MODIFY_AUDIO_ROUTING + AudioManager.setCommunicationDevice |
| 上行音频注入 | **不可行（免 root）** | 无上行写入 API；vendor 阉割 CALL_REDIRECT（见 05 号文档） |

## 5. 实测证据

- `dumpsys telecom`：完整读取 CallsManager 通话列表与 CallAudioModeStateMachine 状态机历史（RINGING / SIM_CALL / MODE_IN_CALL / TONE/HOLDING / UNFOCUSED）——HyperOS 3 保留 AOSP telecomm 架构。
- `dumpsys telephony.registry`：完整读取 mCallState、mCallIncomingNumber、断开原因、运营商注册信息。
- 默认拨号器 role 持有者：com.android.contacts（HyperOS 3 沿用 AOSP 16 的 contacts 内嵌拨号器模式）。
- 下行录音 PoC（shell 身份、零安装、纯反射 app_process 运行）：VOICE_COMMUNICATION 源 6 秒 96000 字节，max_amplitude=7720，真实语音。

## 6. 结论

免 root（无线 ADB + Shizuku）下：**控制面 + 下行录音 + 音频路由切换高度可行，Shizuku 是关键解锁手段；唯一硬阻断是上行注入，必须以硬件端点（蓝牙 HFP 最稳但窄带；USB 声卡带宽高但 in-call 路由需实测）替代。**

推荐架构：Shizuku 控制面 + shell 双端录音做下行 + 蓝牙 HFP / USB 声卡做上行 + Mac 侧 AEC。
