# OneKey App 移动端 JustLend TRON provider 注入修复 PR #15183（OPEN）安全简报

> **声明**：本文档由防御向 Crypto 安全情报 Agent 基于公开披露信息自动整理，仅用于社区风险预警、安全科普与资产自查防护，不包含任何漏洞利用（Exploit）或复现代码（PoC）。

## 情报速览

| 字段 | 内容 |
| --- | --- |
| 风险等级 | 🔵 LOW（低危） |
| 事件日期 | `2026-12-12` |
| 漏洞分类 | 供应链/前端 |
| 修复状态 | 修复中 |
| 情报来源 | OneKey App — Security PRs |
| 分析模式 | `llm` |
| 记录指纹 | `5dca29b2ef8f4732f1f442ae` |

## 一句话摘要（TL;DR）

OneKey #15183（OPEN）修复移动端在 app.justlend.org 识别不到 TRON provider、连不上 JustLend 的问题；改动仅在指定域暴露注入并保留原有授权确认，未涉资产损失。请勿使用第三方注入脚本，升级到含该修复的版本后核对弹窗域名与完整地址，谨慎签名与授权。

## 事件时间线

- 2026-12-12: OneKeyHQ/app-monorepo 提交 PR #15183（作者 @huhuanming），状态 OPEN，目标分支 release/v6.8.0
- 2026-12-12: PR 描述称在 Android 模拟器与 iPhone 模拟器上完成 JustLend 生产页 /home 的 TRON 连接验证，连接后展示地址与所选 OneKey 账户一致且流程停留在 OneKey 内
- 2026-12-12: macOS 桌面端回归检查显示首次授权后站点返回钱包选择器、需二次选择同选项才完成连接，作者标注站点 Cloudflare 挑战导致首次授权后自动展示地址“未验证”
- 2026-12-12: PR 称 37 项聚焦测试与本地提交配置通过，GitHub lint、单元测试汇总、启动预算与安全检查在最新 head 上通过
- 待官方进一步披露: PR 合并时间、正式发版版本号与完整变更说明

## 技术成因简析（防御视角）

高层次看，这是移动端内置浏览器的 provider 可见性与注入时机问题：在 app.justlend.org 顶层文档中，DApp 前端探测不到已有的 OneKey TRON provider，从而进入错误的连接分支或无法完成连接；Android WebView 还存在文档加载时序导致注入过早失效的兼容问题。修复思路是在指定源下按域限定地暴露既有 provider、不覆盖页面已有 provider，并重试注入以适配 WebView 时序，同时沿用原有钱包选择器与 OneKey 权限确认流程。PR 未披露任何私钥、签名算法或授权绕过层面的缺陷，相关细节待官方进一步披露。

## 影响范围与风险评估

**受影响组件 / 条件：**

- OneKey App 移动端内置浏览器（Android WebView / iOS WebView）在 app.justlend.org 的 TRON 钱包连接流程
- PR 目标分支 release/v6.8.0（源分支 fix/justlend-mobile-wallet-connection），具体受影响版本区间待官方进一步披露
- DApp 侧依赖 window.tron 探测决定连接分支的 JustLend 前端页面
- macOS 桌面端不在本次代码改动范围内，仅作回归验证参考

**影响说明：**

当前公开材料显示影响集中在可用性与连接体验层面：移动端用户可能无法通过 OneKey 连接 JustLend 的 TRON 钱包，或连接流程脱离 OneKey 环境。PR 明确说明验收仅覆盖“连接钱包”，生产环境的支付、借贷与还款操作不在本次验证范围内，因此这些路径的回归情况待官方进一步披露。未见到资产损失、私钥泄露或签名/授权被绕过的公开事实。需关注的防御边界是：provider 注入若非严格限定源与权限确认，理论上会扩大 DApp 自动探测与授权请求的暴露面，本次改动声明保留原有 provider 与权限流程以收敛该风险。

## 用户自查清单

- [ ] 确认所用 OneKey App 的版本号与下载渠道，判断是否已包含该 PR 对应的 release/v6.8.0 及后续版本
- [ ] 在 app.justlend.org 发起连接时，核对授权弹窗的来源域名与请求内容，确认由 OneKey 自身弹出而非页面伪造
- [ ] 连接完成后比对站点显示的完整地址与 OneKey 中所选账户是否完全一致，不要只看缩略地址
- [ ] 留意页面钱包选择器是否被替换、是否出现非预期的额外 provider 或多重授权弹窗，如有异常立即断开连接
- [ ] 桌面端用户注意首次授权后可能需要再次选择同一选项才会连接成功，这属于 PR 已记录的已知行为，不要因此改用第三方脚本或插件
- [ ] 在任何情况下都不要在非官方域名输入助记词、私钥，也不要安装来源不明的注入脚本或浏览器扩展

## 官方修复与防护建议

1. 等待 PR #15183 合并并随 release/v6.8.0 或后续正式版本发布后，通过官方渠道升级 OneKey App
2. 升级后在 JustLend 重新建立连接并核对地址；对涉及资金的操作（抵押、借贷、还款）先小额验证流程是否符合预期
3. 定期复核并撤销不再使用的 JustLend 合约授权额度，遵循最小授权原则
4. 连接异常时先在 OneKey 与站点两侧断开连接再重试，不要使用非官方注入或调试工具绕过连接流程
5. 关注 OneKey 官方渠道关于该 PR 合并状态、发版说明与后续安全公告的更新

## 关联历史安全记忆（Agent Memory Recall）

- 2026-08-20_zilliqa_legacy_schnorr_nonce_bias | Zilliqa Legacy Ledger 应用“8 字节清零”Schnorr 签名偏差事件（官方 Post-mortem 深度知识库）

## 社区分享短文案（X / Telegram 适用）

```text
🚨 Crypto 安全预警 | OneKey App 移动端 JustLend TRON provider 注入修复 PR #15183（OPEN）安全简报
风险等级：🔵 LOW（低危）
事件要点：OneKey #15183（OPEN）修复移动端在 app.justlend.org 识别不到 TRON provider、连不上 JustLend 的问题；改动仅在指定域暴露注入并保留原有授权确认，未涉资产损失。请勿使用第三方注入脚本，升级到含该修复的版本后核对弹窗域名与完整地址，谨慎签名与授权。
核心防护：等待 PR #15183 合并并随 release/v6.8.0 或后续正式版本发布后，通过官方渠道升级 OneKey App
完整防御自查指南见社区文档。DYOR & Stay SAFU! #CryptoSecurity
```

## 参考来源

- https://github.com/OneKeyHQ/app-monorepo/pull/15183
