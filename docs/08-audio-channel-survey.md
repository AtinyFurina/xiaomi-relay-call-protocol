# 音频通道选型与竞品盘点

> 研究时间 2026-08。场景：Mac（Apple Silicon）与安卓手机局域网内低延迟双向实时通话音频桥接。目标约束：单向延迟 80ms 以内、纯局域网 P2P（无公网服务器）。

## 1. 结论速览

- 音频通道：推荐**自定义 Opus over UDP**，不推荐全量 libwebrtc。同局域网固定双端场景下，自定义 UDP 延迟下限更低、体积更小、无需 ICE/STUN。
- 抖动与时钟漂移：不要手写朴素播放器——首选参考 aoo（C++ 库，动态抖动缓冲 + 时钟漂移补偿），退而参考 WebRTC NetEQ 的漂移补偿思路。
- 最大的可行性风险不在通道选型，而在**如何拿到手机通话音频**（见 05 / 06 号文档）。

## 2. 通道选型对比

| 候选 | 集成成本 | 延迟 | 结论 |
| --- | --- | --- | --- |
| 自定义 Opus over UDP（libopus） | 低（Mac：CoreAudio+libopus；Android：AAudio+libopus） | 最低（20-40ms 可期） | **推荐**。同网段直连无需 ICE/STUN；唯一硬难点是抖动缓冲与晶振漂移，可复用 aoo |
| libwebrtc | 高（构建数十 GB、产物数十 MB） | 好但非最优（NetEQ 默认目标延迟偏高，需调 min_delay） | 作为算法参考（NetEQ 丢包隐藏 / 漂移补偿）价值高，作为运行时依赖性价比低 |
| libdatachannel | 中 | 同裸 UDP + DTLS/SCTP 开销 | 拿不到媒体栈收益，不推荐 |
| GStreamer webrtcbin / aiortc | 高 / 栈不匹配 | — | 不推荐 |

**时钟漂移专项**：设备晶振偏差典型 10-100 ppm，48kHz 下约 0.5-5 样本/秒累积；不校正则数分钟出现可闻卡顿。成熟处理：NetEQ 的加速 / 预扩展伸缩；aoo 内置自适应校正；朴素方案用 speexdsp resampler 按抖动缓冲水位变采样。

参考实现 **aoo**：C++ 实时点对点音频流与消息库（UDP 传输、Opus、动态抖动缓冲、时钟漂移自适应校正，跨平台含 macOS / Android / iOS），copyleft 许可（与 GPL-3.0 定位兼容）。权威介绍见 soundingfuture.com；GitHub 镜像 Spacechild1/aoo。

## 3. 竞品与参考实现

| 项目 | 状态 | 与本目标的差异 |
| --- | --- | --- |
| scrcpy | Apache-2.0，极活跃 | 采集「媒体播放音频」（AudioPlaybackCapture / REMOTE_SUBMIX），**明确不支持通话音频**（issue #5412）；TCP 复用非 UDP。可借鉴其 Opus+抖动缓冲工程 |
| KDE Connect / GSConnect | GPL，活跃 | 仅来电提醒 / 拒接等通知级，双向通话音频多年未解决（多年 bug） |
| Microsoft Phone Link | 商业闭源 | 通话走蓝牙 HFP 窄带（8/16kHz SCO），PC 作为 AG；非局域网、非开放、非宽带 |
| 小米妙享 / HyperConnect | 商业闭源，私有协议 | 跨设备通话最贴合需求但完全封闭，是本研究的逆向对象 |
| echidna | 开源（root 音频拦截） | 变声器，聚焦应用麦克风路径拦截，可作 root 侧音频拦截参考 |
| vortex | 开源，年轻 | BLE+LAN 加密桥接，偏通知 / 短消息，通话音频成熟度待观察 |
| aoo | copyleft，长期维护 | 音频通道层的最佳现成地基（不做通话语义） |

**结论：不存在「原生 Mac 客户端 + 纯局域网双向通话音频桥接」的直接开源等价物。** 竞品普遍回避「通话音频」这个最难环节——这正是差异化空间：通话双向音频 + 纯局域网 P2P + 宽带 + 原生 Mac 客户端 + 开源。

## 4. 前置约束：通话音频的采集与注入（比选型更致命）

- 下行（远端 → 手机 → Mac）：scrcpy 不支持；root 可打 audio HAL patch 或系统级 VOICE_CALL 源；免 root 需 shell CAPTURE_AUDIO_OUTPUT（双端混合流）。
- 上行（Mac → 手机 → 远端）：免 root 下无公开 API（vendor 阉割，见 05 号文档），必须硬件端点：
  1. 官方互联协议接收端（手机已内置「通话音频经 WLAN 流转」，实现其协议即可——即 01 / 02 号文档的逆向路线）
  2. 蓝牙 HFP / LE Audio（Mac 模拟蓝牙耳机，窄带 8/16kHz）
  3. USB 音频路由（通用性存疑，需机型实测）
- 若走路线 1，通道协议由对端定义，自有「Opus UDP vs WebRTC」的选择只在自研手机端客户端直连分支成立。

## 5. 选型建议

- 通道：自定义 Opus over UDP（同局域网双端固定，ICE/STUN 是多余开销），以 aoo 为地基或参照 NetEQ 自建抖动 / 漂移处理，不引入 libwebrtc。
- 差异化定位：不与 scrcpy（媒体音频）、KDE Connect（通知）、Phone Link（蓝牙窄带）正面比较，主打「通话双向音频」空白 + 独立开源替代。
- 最小可行路径：优先验证「手机通话音频如何流出来」（协议逆向或硬件端点），音频通道本身用 aoo 兜底即可，不在选型上过度投入。
