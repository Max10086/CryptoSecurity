# MetaMask 扩展 PR #48616：用编译期约束强制 Basic functionality 隐私开关（加固中，未合并）

> **声明**：本文档由防御向 Crypto 安全情报 Agent 基于公开披露信息自动整理，仅用于社区风险预警、安全科普与资产自查防护，不包含任何漏洞利用（Exploit）或复现代码（PoC）。

## 情报速览

| 字段 | 内容 |
| --- | --- |
| 风险等级 | 🔵 LOW（低危） |
| 事件日期 | `2026-12-12` |
| 漏洞分类 | 软件钱包 |
| 修复状态 | 修复中 |
| 情报来源 | MetaMask Extension — Security PRs |
| 分析模式 | `llm` |
| 记录指纹 | `235df920834a8cc03b2cadcd` |

## 一句话摘要（TL;DR）

MetaMask 扩展 PR #48616 拟用编译期 token 强制 6 个外部服务客户端遵守 Basic functionality 开关。当前版本关闭该开关后仍可能向外部主机发请求（E2E 已知 15 个）。暂未见资产风险，待 release-13.62.0 合并后升级，并可用出站白名单降低元数据外泄。

## 事件时间线

- 2026-12-11: PR 分支 head-f61fd821adc 的构建与行数统计日志生成，改动在该日已完成构建验证（依据 PR 正文日志链接时间戳）
- 2026-12-12: PR #48616 以 OPEN 状态公开，标签 team-extension-platform、size-XL、release-13.62.0，规模约 +620 / -69 行（不含测试、证明、注释与空行）

## 技术成因简析（防御视角）

这是隐私开关的一致性工程缺陷，而非已确认的密钥或资产漏洞。Basic functionality 开关此前依赖各外部服务客户端逐一自行检查，缺少类型系统或 lint 层面的强制约束，因此新增请求路径容易遗漏检查，导致设置关闭时仍产生对外请求。该 PR 通过引入“仅在设置开启时才存在”的 token 类型与外部服务客户端注册表，把检查提升为编译期约束（tsc 与 jest 完整性测试），并使未注册或跳过检查的调用直接构建失败。需要说明：材料中命中的安全关键词 rce 属自动标签匹配，PR 正文未提供任何远程代码执行相关事实，不应据此推断存在 RCE 风险，相关细节待官方进一步披露。

## 影响范围与风险评估

**受影响组件 / 条件：**

- MetaMask 浏览器扩展（PR 标注目标版本 release-13.62.0，当前状态 OPEN 尚未合并）
- 六类外部服务客户端：Basic functionality 关闭时仍可能向外部主机发起请求
- 五条未读取该设置的请求路径，含 Snaps registry 抓取与 Sentinel API（依 shared/lib/external-service-clients.ts 注册表条目）
- PR #48601 新增的 DataLakeApiService 与 LighterNotificationApiService（均使用 globalThis.fetch，初始化未检查该设置）
- 可被其他文件调用的 fetchCarouselSlidesFromContentful、checkHyperliquidHasReferralCode、fetchSurveys、loadSafeChains
- SnapController 与 ProfileMetricsController 的构建路径（缺 gateOnBasicFunctionality 将编译失败）
- E2E 隐私测试中主网已知违规主机列表（15 个主机）

**影响说明：**

影响集中在隐私与元数据层面：用户在关闭 Basic functionality 后，扩展仍可能向外部主机发送请求（E2E 测试已列出主网 15 个已知违规主机），潜在暴露网络元数据与使用行为信息。输入材料未提及私钥、助记词、签名流程或资产受损的任何证据，也没有披露在野利用情况。该 PR 本身为防御性加固，未合并前相关行为维持现状。

## 用户自查清单

- [ ] 在扩展的“关于”页确认当前 MetaMask 扩展版本，并对照是否已达到或超过 release-13.62.0。
- [ ] 若关注隐私，可在设置中关闭 Basic functionality，随后用浏览器开发者工具或本地网络监控观察扩展是否仍有对外请求，重点留意 Snaps registry、Sentinel、内容轮播与指标上报类域名。
- [ ] 在 GitHub 查看 PR #48616 的合并状态与对应版本的 Release Notes，确认加固是否已随正式版本发布。
- [ ] 核查是否存在自行修改或第三方分发的 MetaMask 扩展构建；非官方渠道构建无法保证包含该约束。

## 官方修复与防护建议

1. 待 PR #48616 合并并随 release-13.62.0 或后续正式版本发布后，通过官方扩展商店升级，不要使用未审计的侧加载版本。
2. 在加固版本落地前，不要假设关闭 Basic functionality 即可完全阻断对外请求；可结合系统防火墙或出站域名白名单限制浏览器扩展的外联范围。
3. 持续关注官方 Release Notes 与后续安全公告，确认六类客户端与注册表覆盖范围是否全部纳入。
4. 开发者若基于该仓库分支构建，需按 PR 说明同步更新 shared/lib/external-service-clients.ts 注册表及 token 类型声明，避免 tsc 与 jest 完整性测试失败。

## 关联历史安全记忆（Agent Memory Recall）

- 2026-12-08_cve_2026_142748_nemesiis_ai_era_rce | CVE-2026-142748 (NemesIIS) 微软 IIS/ASP.NET 单请求 RCE 与 AI 自动化后渗透里程碑（CVSS 9.8 · CISA KEV）
- 2026-08-20_zilliqa_legacy_schnorr_nonce_bias | Zilliqa Legacy Ledger 应用“8 字节清零”Schnorr 签名偏差事件（官方 Post-mortem 深度知识库）
- 2023-08-08_libbitcoin_bx_milk_sad_cve_2023_39910 | Libbitcoin Explorer (`bx`) “Milk Sad” 32 位梅森旋转 PRNG 漏洞（CVE-2023-39910）

## 社区分享短文案（X / Telegram 适用）

```text
🚨 Crypto 安全预警 | MetaMask 扩展 PR #48616：用编译期约束强制 Basic functionality 隐私开关（加固中，未合并）
风险等级：🔵 LOW（低危）
事件要点：MetaMask 扩展 PR #48616 拟用编译期 token 强制 6 个外部服务客户端遵守 Basic functionality 开关。当前版本关闭该开关后仍可能向外部主机发请求（E2E 已知 15 个）。暂未见资产风险，待 release-13.62.0 合并后升级，并可用出站白名单降低元数据外泄。
核心防护：待 PR #48616 合并并随 release-13.62.0 或后续正式版本发布后，通过官方扩展商店升级，不要使用未审计的侧加载版本。
完整防御自查指南见社区文档。DYOR & Stay SAFU! #CryptoSecurity
```

## 参考来源

- https://github.com/MetaMask/metamask-extension/pull/48616
