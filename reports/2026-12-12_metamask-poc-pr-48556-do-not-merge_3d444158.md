# MetaMask 扩展后量子账户实验性 PoC PR #48556（标记 DO-NOT-MERGE）安全说明

> **声明**：本文档由防御向 Crypto 安全情报 Agent 基于公开披露信息自动整理，仅用于社区风险预警、安全科普与资产自查防护，不包含任何漏洞利用（Exploit）或复现代码（PoC）。

## 情报速览

| 字段 | 内容 |
| --- | --- |
| 风险等级 | ⚪ INFO（提示） |
| 事件日期 | `2026-12-12` |
| 漏洞分类 | 软件钱包 |
| 修复状态 | 待确认（该 PR 为实验性概念验证，状态 OPEN 且明确标注 DO-NOT-MERGE，无对应安全修复待发布；合并状态待官方进一步披露） |
| 情报来源 | MetaMask Extension — Security PRs |
| 分析模式 | `llm` |
| 记录指纹 | `3d444158a6cfbfb5f146356e` |

## 一句话摘要（TL;DR）

MetaMask PR #48556 只是后量子账户实验性 PoC，标记 DO-NOT-MERGE，仅跑本地测试网，不是漏洞也不是正式功能。请勿安装任何第三方“后量子版”扩展，勿把 PoC 的公开测试助记词用于真实资产，升级只认官方商店版本。

## 事件时间线

- 2026-12-12: 仓库 MetaMask/metamask-extension 出现 PR #48556《poc: post-quantum》，作者 @matthewwalsh0，分支 poc-post-quantum -> main，状态 OPEN，标签 DO-NOT-MERGE、team-confirmations
- 2026-12-12: PR 描述声明其为“仅供讨论的实验性概念验证，不用于评审或合并”，基于 EIP-8141 frame transactions，需配合本地 hegota-devnet-0 开发网运行
- 后续是否合并、是否有正式后量子账户路线图与审计计划：待官方进一步披露

## 技术成因简析（防御视角）

该条目并非漏洞披露或攻击事件，而是一份后量子（PQ）账户迁移方向的概念验证代码提交。其思路是：借助 EIP-7702 将既有账户升级为支持后量子签名的智能账户，通过 EIP-8130 Keystore actor 在账户自身存储中登记由 SRP 派生的后量子公钥（可选 ML-DSA-44、leanSPHINCS、SLH-DSA-SHA2-128s），并可选在同一笔交易中依据 EIP-7851 永久禁用原 ECDSA 密钥；后续交易以 EIP-8141 帧交易形式携带后量子签名发送。由于该实现依赖未发布的核心代码、使用公开测试助记词与一次性开发网，且被明确标记为不可合并，其风险属性属于“实验性代码与演示环境的管理风险”，而非可被利用的签名或密钥缺陷。

## 影响范围与风险评估

**受影响组件 / 条件：**

- MetaMask 浏览器扩展仓库 metamask-extension 的 poc-post-quantum 实验分支（PR #48556，状态 OPEN，标签 DO-NOT-MERGE）
- 该 PoC 依赖尚未发布的 MetaMask core 改动与本地 geth 开发网 hegota-devnet-0
- 预构建演示镜像 ghcr.io/matthewwalsh0/pq-poc 与配套 Frame Scan 区块浏览器（仅限本地演示环境）
- 不涉及 MetaMask 正式发行版（main 分支）或应用商店版本；具体发行版号待官方进一步披露

**影响说明：**

对使用 MetaMask 正式发行版的普通用户无直接资产影响：该 PR 未合并、未进入发行版本，演示环境运行在一次性本地开发网。潜在风险集中在三类场景：一是用户误装来源不明的“后量子版 MetaMask”构建，导致助记词被窃；二是参与 PoC 的人员将公开测试 SRP 派生地址误用于真实资产；三是设计层面的长期议题——按描述，禁用原 ECDSA 密钥为不可逆操作，若后量子签名方案或密钥管理实现存在缺陷，届时影响面会扩大，相关密码学选型与审计结论待官方进一步披露。

## 用户自查清单

- [ ] 确认自己使用的 MetaMask 扩展来自官方应用商店或官方发布渠道，并核对扩展 ID 与版本号，不安装任何自称“后量子/PQ 版”的第三方构建或未审核分支打包件
- [ ] 检查是否曾按该 PR 指引打开过 Codespaces、拉取过 pq-poc 镜像或在本地运行过该 PoC；若运行过，确认其中使用的助记词与密码仅为公开测试用途
- [ ] 核查是否存在使用该公开测试 SRP 派生地址、或与其共享同一助记词的真实资产账户；如有，立即视为已暴露并迁移资产
- [ ] 订阅 MetaMask 官方公告渠道，辨别社区中把该实验性 PR 渲染为“已被攻破”“必须立刻升级”的恐慌性或钓鱼性信息

## 官方修复与防护建议

1. 不要为“体验后量子账户”而安装非官方分发的扩展包或执行来源不明的脚本；该 PoC 明确标注 DO-NOT-MERGE，仅用于本地演示
2. 严禁将公开测试助记词（演示密码等公开凭据）导入任何持有真实资产的账户环境，演示账户与生产账户必须完全隔离
3. 关注官方后续发布的后量子迁移路线、密码学方案评审与安全审计结论，等待正式版本与官方迁移指引后再行动
4. 任何“禁用原 ECDSA 密钥”之类的不可逆操作，务必在官方正式支持并完成备份校验后，按官方文档执行

## 关联历史安全记忆（Agent Memory Recall）

- 2026-08-20_zilliqa_legacy_schnorr_nonce_bias | Zilliqa Legacy Ledger 应用“8 字节清零”Schnorr 签名偏差事件（官方 Post-mortem 深度知识库）
- 2013-08-11_android_securerandom_ecdsa_nonce_reuse | Android `SecureRandom` 缺陷与 ECDSA Nonce 复用事件（倒逼全生态转向 RFC 6979）
- 2022-09-15_profanity_vanity_32bit_seed_vulnerability | Profanity 以太坊靓号生成器 32 位弱种子漏洞（1inch 披露 · 损失超 1.6 亿美元）

## 社区分享短文案（X / Telegram 适用）

```text
🚨 Crypto 安全预警 | MetaMask 扩展后量子账户实验性 PoC PR #48556（标记 DO-NOT-MERGE）安全说明
风险等级：⚪ INFO（提示）
事件要点：MetaMask PR #48556 只是后量子账户实验性 PoC，标记 DO-NOT-MERGE，仅跑本地测试网，不是漏洞也不是正式功能。请勿安装任何第三方“后量子版”扩展，勿把 PoC 的公开测试助记词用于真实资产，升级只认官方商店版本。
核心防护：不要为“体验后量子账户”而安装非官方分发的扩展包或执行来源不明的脚本；该 PoC 明确标注 DO-NOT-MERGE，仅用于本地演示
完整防御自查指南见社区文档。DYOR & Stay SAFU! #CryptoSecurity
```

## 参考来源

- https://github.com/MetaMask/metamask-extension/pull/48556
