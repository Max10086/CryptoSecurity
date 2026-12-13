# OneKey App 仓库 CI/CD 与发布权限安全加固 PR（OPEN）安全简报

> **声明**：本文档由防御向 Crypto 安全情报 Agent 基于公开披露信息自动整理，仅用于社区风险预警、安全科普与资产自查防护，不包含任何漏洞利用（Exploit）或复现代码（PoC）。

## 情报速览

| 字段 | 内容 |
| --- | --- |
| 风险等级 | 🟡 MEDIUM（中危） |
| 事件日期 | `2026-12-13` |
| 漏洞分类 | 供应链/前端 |
| 修复状态 | 修复中 |
| 情报来源 | OneKey App — Security PRs |
| 分析模式 | `llm` |
| 记录指纹 | `45c8733de23364705e7b452d` |

## 一句话摘要（TL;DR）

OneKey App 仓库安全加固 PR #15187 仍 OPEN：收紧 CI 密钥作用域、发布权限与 AI 审查工具白名单。普通用户无需恐慌，仅从官方渠道更新 App，警惕钓鱼“安全补丁”；开发者关注合并与后续签名密钥迁移。

## 事件时间线

- 2026-12-13: OneKeyHQ/app-monorepo 提交安全相关 PR #15187，状态为 OPEN，作者 @huhuanming，分支 fix/review-release-safety -> x。
- 2026-12-13: PR 描述提出通过 CODEOWNERS 保护 AI 指令与审查辅助文件、收紧 1k-address-pr-review 预批准工具、移除 secrets: inherit 与未使用凭据、为 8 个发布工作流设置显式只读权限并固定 CLI actions。
- 2026-12-13: PR 验证项显示供应链检查脚本 16/16 通过、17 个修改工作流 actionlint 通过、CODEOWNERS 检查 0 错误；PR 仍为 OPEN。
- 后续: 生产签名密钥与 NPM_TOKEN 迁入审批门控 GitHub Environments、默认 GITHUB_TOKEN 只读、npm Trusted Publishing 迁移列为 Out of Scope，待后续 PR 或官方进一步披露。

## 技术成因简析（防御视角）

高层次成因是发布与 CI 配置的最小权限边界不足：AI 指令和审查辅助文件缺少 CODEOWNERS 保护，PR 审查自动化允许工具范围偏宽；部分工作流使用 secrets: inherit 或携带未使用签名凭据；多个发布工作流未统一显式只读 permissions，CLI 发布相关 actions 未固定。此类配置会扩大供应链篡改、凭据误用和未授权发布的风险面。PR 未披露实际利用事件、漏洞编号或具体攻击活动。

## 影响范围与风险评估

**受影响组件 / 条件：**

- OneKeyHQ/app-monorepo 仓库的 GitHub Actions 发布工作流、CLI 发布工作流与代码审查辅助配置
- PR #15187 涉及：CODEOWNERS 对 AI 指令/审查辅助文件的覆盖、1k-address-pr-review 预批准工具白名单、workflow secret 作用域、8 个 release 工作流权限与 CLI actions 固定
- 未披露具体受影响 OneKey App 版本、硬件钱包固件版本或用户地址类型

**影响说明：**

若相关配置被恶意利用，可能影响代码审查完整性和发布供应链，增加发布签名凭据暴露、未授权构建或发布的风险。当前为 OPEN 状态的安全加固 PR，未披露实际入侵、资产损失或受影响用户版本；对普通钱包用户暂无已确认的直接资产风险，但应关注官方后续公告及签名密钥迁移进展。

## 用户自查清单

- [ ] 普通用户仅从 OneKey 官网或官方应用商店更新 App，核对官方发布公告与版本号，不点击来源不明的“安全补丁”链接。
- [ ] 不要向任何页面、客服或社群成员泄露助记词、私钥或 Passphrase；对要求“重新导入钱包”的通知保持警惕。
- [ ] 开发者/贡献者检查本地 fork 的 GitHub Actions 是否使用 secrets: inherit、是否显式设置最小 permissions、第三方 actions 是否固定到 commit SHA。
- [ ] 开发者核对 CODEOWNERS 是否覆盖 AGENTS.md、CLAUDE.md、.claude/、.cursor/、.mcp.json 等 AI 指令与审查辅助文件。
- [ ] 关注 PR #15187 的合并状态及 OneKey 官方安全公告；使用 CLI 发布时核对版本来源与校验值。

## 官方修复与防护建议

1. 维护者应合并 #15187 并启用分支保护与必需审查，确保 CODEOWNERS 对 AI 指令和审查辅助文件生效。
2. 移除 secrets: inherit 和未使用凭据，按工作流显式传递最小必要 secret；发布工作流设置 actions/contents/packages: read，固定 actions 并禁用 persist-credentials。
3. 将生产签名密钥与 NPM_TOKEN 迁入需审批的 GitHub Environments，将仓库默认 GITHUB_TOKEN 权限设为只读，并推进 npm Trusted Publishing 与硬件 2FA 迁移。
4. 普通用户仅通过官方渠道更新 App 并关注官方公告；除非官方另行披露，无需执行链上迁移或撤销授权。
5. 开发者应在 PR 合并后同步最新 CI 配置，并审计自有 fork 和发布环境中的 secrets 使用情况。

## 关联历史安全记忆（Agent Memory Recall）

- 2026-12-08_cve_2026_142748_nemesiis_ai_era_rce | CVE-2026-142748 (NemesIIS) 微软 IIS/ASP.NET 单请求 RCE 与 AI 自动化后渗透里程碑（CVSS 9.8 · CISA KEV）
- 2026-12-13_prng_three_catastrophic_failure_modes_framework | PRNG / CSPRNG 密码学灾难三大模式总纲与防御审计框架（9 大经典案例对照）
- 2013-08-11_android_securerandom_ecdsa_nonce_reuse | Android `SecureRandom` 缺陷与 ECDSA Nonce 复用事件（倒逼全生态转向 RFC 6979）

## 社区分享短文案（X / Telegram 适用）

```text
🚨 Crypto 安全预警 | OneKey App 仓库 CI/CD 与发布权限安全加固 PR（OPEN）安全简报
风险等级：🟡 MEDIUM（中危）
事件要点：OneKey App 仓库安全加固 PR #15187 仍 OPEN：收紧 CI 密钥作用域、发布权限与 AI 审查工具白名单。普通用户无需恐慌，仅从官方渠道更新 App，警惕钓鱼“安全补丁”；开发者关注合并与后续签名密钥迁移。
核心防护：维护者应合并 #15187 并启用分支保护与必需审查，确保 CODEOWNERS 对 AI 指令和审查辅助文件生效。
完整防御自查指南见社区文档。DYOR & Stay SAFU! #CryptoSecurity
```

## 参考来源

- https://github.com/OneKeyHQ/app-monorepo/pull/15187
