# Trezor Suite Connect 新增「联系人地址证明与签名时显示联系人名称」功能 PR #35652（尚未合并）

> **声明**：本文档由防御向 Crypto 安全情报 Agent 基于公开披露信息自动整理，仅用于社区风险预警、安全科普与资产自查防护，不包含任何漏洞利用（Exploit）或复现代码（PoC）。

## 情报速览

| 字段 | 内容 |
| --- | --- |
| 风险等级 | ⚪ INFO（提示） |
| 事件日期 | `2026-12-12` |
| 漏洞分类 | 硬件钱包 |
| 修复状态 | 待确认 |
| 情报来源 | Trezor Suite — Security PRs |
| 分析模式 | `llm` |
| 记录指纹 | `7826b3403a6d5bd3aa832213` |

## 一句话摘要（TL;DR）

Trezor Suite 仓库出现 OPEN 状态 PR #35652，为转账新增「联系人地址证明+签名时显示联系人名」，属安全增强而非漏洞公告，尚未合并发布。提醒：设备屏幕上的地址才是唯一真相，别信主机端标签；请成套升级官方固件与 Suite，大额转账前逐字核对地址并保持实验性功能关闭。

## 事件时间线

- 2026-12-12: 公开安全信号监测到 trezor/trezor-suite 提交 PR #35652（OPEN），标题为 feat(connect): contact address attestation and contact names at signing，命中 signing/signature 安全关键词
- 2026-12-12: PR 描述说明该变更为「pay-to-contact」功能的 Connect 侧实现，依赖固件 PR #8401 与 wardd 会话 #35651，整体功能由 #35655 描述
- 2026-12-12: PR 描述指出该分支基于 petrsusil/ward-draft (#31691)，包含 fixup! 提交且未 rebase 到 develop，明确表示本 PR 内容不面向 Petr 的分支
- 2026-12-12: PR 描述说明联系人字段非实验性；付款方设备显示联系人名称所依赖的 WARD 消息属实验性，仅在开启实验功能（#36308）时显示，关闭时仍以裸地址完成支付
- 后续合并、发布版本号与生效时间: 待官方进一步披露

## 技术成因简析（防御视角）

本条目并非已披露的漏洞，而是一项进行中的安全增强型功能变更。概念层面，其针对的既有缺口是：签名请求中缺少由收款方设备背书的地址归属证明（attestation），付款方设备在展示交易输出时只能依赖主机侧传入的信息，无法对「该地址是否确属某联系人」进行独立核验，从而在概念上扩大了地址替换/误导类风险面。该 PR 通过在 protobuf 中为 GetAddress/Address、TxOutput/TxAck 增加联系人公钥与签名相关字段，并为 NostrGetPubkey 增加 show_display 字段，使付款方 Trezor 可基于 WARD 数据在设备屏幕上显示经背书的联系人名称；同时对 contact_pubkey/contact_signature 施加按字段名精确匹配的脱敏策略，避免敏感元数据进入日志。具体密码学构造、签名验证流程与信任模型细节，PR 正文未完整披露，待官方进一步披露。

## 影响范围与风险评估

**受影响组件 / 条件：**

- trezor/trezor-suite 仓库 packages/connect（Connect 端，PR #35652，状态 OPEN，作者 @mroz22）
- protobuf 定义：messages-bitcoin、messages-nostr（.ts 与 _pb.js），新增 GetAddress.contact_attestation(11)、Address.contact_signature(3)/contact_pubkey(4)、TxOutput/TxAck TxOutputType contact_pubkey(13)/contact_signature(14)、NostrGetPubkey.show_display(2)
- 手写补丁 packages/protobuf/scripts/protobuf-patches/TxOutputType.ts（仅外部输出分支新增字段，change 与 OP_RETURN 置 never）
- redactionPolicy.ts（按字段名精确脱敏 contact_pubkey / contact_signature）
- 依赖项：trezor/trezor-firmware#8401 固件提交、wardd 会话 #35651、整体功能说明 #35655、实验性开关 #36308
- 基线分支：petrsusil/ward-draft (#31691)，未 rebase 到 develop
- Trezor 硬件设备与 Trezor Suite 桌面/网页端用户（功能未发布，当前无已上线版本受影响）

**影响说明：**

当前无已发布版本被确认为受影响，风险影响为潜在与前瞻性：若相关地址归属证明机制设计或实现不当，用户在向「联系人」转账时可能被主机端展示的错误标签误导，导致资金发送至非预期地址；此外 contact_pubkey/contact_signature 属可关联地址与钱包的元数据，若脱敏不完整存在隐私泄露面。该 PR 自身引入的新字段与手写 protobuf 补丁（TxOutputType 仅在外部输出分支允许、change 与 OP_RETURN 拒绝）也需在合并前接受完整审计。实际资产损失、受影响用户规模与是否存在在野利用: 待官方进一步披露。

## 用户自查清单

- [ ] 确认所用 Trezor Suite / Connect 版本号，并与官方发布说明比对，判断是否已包含该功能；未发布前不应假定设备具备联系人名称核验能力
- [ ] 在任何转账前，逐字核对硬件设备屏幕显示的收款地址与目标地址，不依赖主机端（浏览器/插件/聊天工具）显示的联系人名称或标签
- [ ] 收款地址尽量通过独立信道（当面、二次确认电话、已签名的历史通信）交叉验证，避免单一来源确认
- [ ] 检查是否开启了实验性功能；如持有大额资产，建议在官方明确说明前保持实验性功能关闭（关闭时按 PR 描述仍以裸地址完成支付）
- [ ] 定期检查并撤销不再使用或不认识的代币授权与合约许可，降低单次误签的实际损失上限
- [ ] 关注 Trezor 官方渠道（GitHub Release、官方博客、X）关于该 PR 合并与固件配套版本的公告，警惕冒充「新功能」的钓鱼页面或第三方固件

## 官方修复与防护建议

1. 在官方发布包含该功能的 Suite/Connect 与配套固件正式版本前，不安装来源不明的构建或第三方修改版固件
2. 官方版本发布后，成套升级 Trezor 固件与 Trezor Suite/Connect，避免固件与客户端版本不匹配（PR 明确依赖 trezor-firmware#8401）
3. 升级后验证行为：开启实验性功能时设备应显示经背书的联系人名称，关闭时应仅显示裸地址且支付流程正常
4. 对高价值转账保持「设备屏幕核对地址」的既有操作规范，将联系人名称视为辅助信息而非唯一信任依据
5. 若曾向被标注为「联系人」的地址发生过可疑转账，立即在链上复核交易明细并将剩余资产转移至新生成地址
6. 持续跟踪 #35652、#35651、#35655、#8401 的评审与合并状态，等待官方披露完整信任模型与审计结论

## 关联历史安全记忆（Agent Memory Recall）

- 2026-08-20_zilliqa_legacy_schnorr_nonce_bias | Zilliqa Legacy Ledger 应用“8 字节清零”Schnorr 签名偏差事件（官方 Post-mortem 深度知识库）

## 社区分享短文案（X / Telegram 适用）

```text
🚨 Crypto 安全预警 | Trezor Suite Connect 新增「联系人地址证明与签名时显示联系人名称」功能 PR #35652（尚未合并）
风险等级：⚪ INFO（提示）
事件要点：Trezor Suite 仓库出现 OPEN 状态 PR #35652，为转账新增「联系人地址证明+签名时显示联系人名」，属安全增强而非漏洞公告，尚未合并发布。提醒：设备屏幕上的地址才是唯一真相，别信主机端标签；请成套升级官方固件与 Suite，大额转账前逐字核对地址并保持实验性功能关闭。
核心防护：在官方发布包含该功能的 Suite/Connect 与配套固件正式版本前，不安装来源不明的构建或第三方修改版固件
完整防御自查指南见社区文档。DYOR & Stay SAFU! #CryptoSecurity
```

## 参考来源

- https://github.com/trezor/trezor-suite/pull/35652
