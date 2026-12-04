# PARK-001 · 协议线挂起，待评估

日期：2026-12-04
状态：**挂起 / 已被 MLOL-001 替代**
负责人：lead
驾驶舱：dashboard/index.html 的「挂起的技术路线」

## 为什么挂起

目标数据（每局 8 人名次/阵容/装备）不依赖协议。

协议线被两层硬阻断：

1. TGCP 使用 DH 会话密钥，抓包无法离线解密；
2. ACE 反作弊拒绝用户态读内存/注入，也拒绝 LiveKD mirror dump。

已经投入约 30 轮 goal 循环，仍未得到协议明文。继续加码的边际收益低于数据主线。

## 已确认

- 20008/10012 最终传输是 TGCP
- TDR header 20 字节结构已反出
- LockStep / LockStepConnector / TGCP 调用链已定位
- TGCP 有 DH 会话密钥、加密/压缩
- 用户态 ReadProcessMemory/NtReadVirtualMemory 被拒绝
- CreateRemoteThread / DLL 注入失败
- GCloud.dll 代理侧载失败
- LiveKD mirror dump 被反作弊驱动拒绝
- 原生内核 live dump 只有内核内存，没有游戏用户内存

## 未完成

- TGCP 会话密钥
- 20008 lockstep 帧明文
- 8 人名次/阵容/装备自动解析
- 可重复解析新对局

## 可选路线

| ID | 路线 | 风险 |
|---|---|---|
| A | 停反作弊驱动后 LiveKD mirror dump | 高：可能终止游戏/封号 |
| B | WinDbg 内核调试模式（重启） | 高：需重启，本地调试能力有限 |
| C | 冻结协议，记录页截图/OCR 保数据 | 中：UI 自动化 + 人工校验 |
| D | 官方/测试环境 API | 未知 |

## 待拍板

1. 是否接受停反作弊/内核调试的封号与系统风险？
2. 是否接受记录页截图作为数据来源，并保留原始证据？
3. 是否把协议线降级为 R&D，不再阻塞数据验收？
4. 是否设置止损：X 天内无明文则冻结？

## 恢复条件

- 拿到可用 TGCP 会话密钥/明文
- 或获得反作弊关闭的测试环境
- 或确认官方记录 API

## 数据影响

当前：13 局 / 8 局 complete / 5 局 partial。

协议挂起不影响已有数据，但 5 局 partial 和后续自动采集仍需另一条 ingestion。

## 不做什么

- 不把截图数据说成协议结果
- 不把 partial 混进强度统计
- 不在未评估风险前继续内核/反作弊对抗
