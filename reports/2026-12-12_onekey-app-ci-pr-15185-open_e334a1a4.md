# OneKey App 仓库 CI 缓存键稳定性优化 PR #15185（OPEN）安全信号研判简报

> **声明**：本文档由防御向 Crypto 安全情报 Agent 基于公开披露信息自动整理，仅用于社区风险预警、安全科普与资产自查防护，不包含任何漏洞利用（Exploit）或复现代码（PoC）。

## 情报速览

| 字段 | 内容 |
| --- | --- |
| 风险等级 | ⚪ INFO（提示） |
| 事件日期 | `2026-12-12` |
| 漏洞分类 | 基础设施 |
| 修复状态 | 修复中 |
| 情报来源 | OneKey App — Security PRs |
| 分析模式 | `llm` |
| 记录指纹 | `e334a1a46f6ebec1bba66e85` |

## 一句话摘要（TL;DR）

OneKey 仓库 PR #15185 为 OPEN 状态的 CI 缓存稳定性优化，非已确认的用户私钥漏洞。虽命中 rce/replay 等安全标签，公开正文未披露具体漏洞细节。请以官方公告为准，勿传播未经证实的风险说法，并从官方渠道核验 App 版本。

## 事件时间线

- 2026-12-12: 仓库提交安全相关 PR #15185（状态 OPEN，作者 @huhuanming），标题为 perf: stabilize mobile dev shell keys and ci
- 2026-12-12: PR 描述披露审计范围覆盖 v6.8.0 tag 及 release/v6.8.0 上 33 个后续提交，指出 Sui SDK v3 升级导致两个 DevShell 精确输入缓存键发生变化
- 2026-12-12: PR 提出多项 CI 缓存键计算与构建流程修复，包括按平台精确解析 Yarn 描述符、纳入 workspace peer 绑定、优化并发 push 与远程 OCI 标签校验逻辑等
- 待官方进一步披露: PR 当前为 OPEN 状态，尚未合并，最终合并时间与发布版本待确认

## 技术成因简析（防御视角）

该 PR 本质为 CI/CD 构建缓存稳定性与可复现性优化，而非面向终端用户资产的漏洞修复公告。PR 描述中所述问题集中于：DevShell 缓存键此前基于整份 lockfile 哈希计算，导致无关 JS 依赖变更即令两个平台缓存失效；间接 workspace peer 版本变化可能不改变缓存摘要；并发 push 可能在精确 OCI 标签发布前重复调度构建；共享 setup 阶段 ORAS 下载返回 HTTP 403 可能阻塞 shell 分发；Android 常规构建路径重复配置 Gradle 造成耗时；旧 CI 断言测试与新工作流不匹配。材料中标注命中了 rce、replay 等安全关键词，但公开正文未披露任何具体远程代码执行或重放漏洞细节，相关安全影响待官方进一步披露。

## 影响范围与风险评估

**受影响组件 / 条件：**

- OneKeyHQ/app-monorepo 仓库 CI 构建基础设施
- iOS Simulator DevShell 缓存键
- Android DevShell 缓存键
- 审计覆盖范围：v6.8.0 tag 及 release/v6.8.0 分支上后续 33 个提交

**影响说明：**

从公开材料看，影响面主要为 OneKey App 开发与发布流水线的构建效率、缓存命中率与构建可复现性，涉及 iOS Simulator 与 Android DevShell 的缓存键计算逻辑；PR 明确说明新的精确摘要版本会造成一次性缓存未命中并重新发布。材料未披露该 PR 涉及任何用户私钥、助记词、签名流程或已发布钱包客户端的直接资产风险。由于安全关键词命中但缺乏具体漏洞细节，是否存在供应链或构建完整性层面的实际安全影响，待官方进一步披露。

## 用户自查清单

- [ ] 通过 OneKey 官方渠道核验所使用 App 的版本号与发布来源，避免从非官方镜像或第三方构建产物安装
- [ ] 关注 OneKey 官方安全公告与 release 说明，确认 PR #15185 的合并状态及是否关联任何安全修复
- [ ] 不要仅凭 PR 标签中的 rce、replay 等关键词自行推断资产已受影响，避免传播未经官方确认的漏洞说法
- [ ] 如为开发者或 CI 维护者，可复核自身流水线中同类缓存键计算逻辑是否覆盖精确依赖描述符与 peer 绑定

## 官方修复与防护建议

1. 等待 PR #15185 完成评审与合并，并以官方后续发布的版本说明为准进行升级或配置调整
2. CI 维护方应按 PR 建议采用按平台精确 Yarn 描述符与 resolved locator 计算缓存摘要，并将 workspace 选定 peer 绑定纳入摘要
3. 对并发构建请求增加精确 OCI 标签复核与失败即中止策略，避免在制品未发布时重复调度原生构建
4. 将 ORAS 等外部制品拉取失败与构建调度解耦，并按需对 Foojay 插件解析错误设置有限重试上限
5. 持续关注 OneKey 官方渠道对安全关键词命中情况的进一步说明，在官方确认前不采取非必要的资产迁移操作

## 关联历史安全记忆（Agent Memory Recall）

- 2026-12-08_cve_2026_142748_nemesiis_ai_era_rce | CVE-2026-142748 (NemesIIS) 微软 IIS/ASP.NET 单请求 RCE 与 AI 自动化后渗透里程碑（CVSS 9.8 · CISA KEV）
- 2023-08-08_libbitcoin_bx_milk_sad_cve_2023_39910 | Libbitcoin Explorer (`bx`) “Milk Sad” 32 位梅森旋转 PRNG 漏洞（CVE-2023-39910）
- 2026-12-13_prng_three_catastrophic_failure_modes_framework | PRNG / CSPRNG 密码学灾难三大模式总纲与防御审计框架（9 大经典案例对照）

## 社区分享短文案（X / Telegram 适用）

```text
🚨 Crypto 安全预警 | OneKey App 仓库 CI 缓存键稳定性优化 PR #15185（OPEN）安全信号研判简报
风险等级：⚪ INFO（提示）
事件要点：OneKey 仓库 PR #15185 为 OPEN 状态的 CI 缓存稳定性优化，非已确认的用户私钥漏洞。虽命中 rce/replay 等安全标签，公开正文未披露具体漏洞细节。请以官方公告为准，勿传播未经证实的风险说法，并从官方渠道核验 App 版本。
核心防护：等待 PR #15185 完成评审与合并，并以官方后续发布的版本说明为准进行升级或配置调整
完整防御自查指南见社区文档。DYOR & Stay SAFU! #CryptoSecurity
```

## 参考来源

- https://github.com/OneKeyHQ/app-monorepo/pull/15185
