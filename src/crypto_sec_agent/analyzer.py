"""Defensive-only analyzer converting raw security disclosures into structured briefs.

Supports any OpenAI-compatible Chat Completions endpoint (OpenAI, DeepSeek,
OpenRouter, Gemini OpenAI-compatible API, Ollama/vLLM) with a deterministic
offline heuristic fallback.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any
import urllib.error
import urllib.request

from .collectors.base import USER_AGENT, validate_http_url
from .config import LLMConfig
from .memory import KnowledgeMemory, KnowledgeRecord
from .models import RawAdvisory, SecurityBrief, VALID_SEVERITIES

logger = logging.getLogger(__name__)


DEFENSIVE_SYSTEM_PROMPT = """你是一位严谨的 Crypto / Web3 防御向安全情报分析师，负责将公开的安全公告整理成面向社区用户的中文安全预警与防护文档。

严格安全边界（必须遵守）：
1. 仅输出防御性信息：事件时间线、受影响产品/版本/地址类型、高层次缺陷成因（概念级）、影响评估、用户自查步骤、官方补丁与防护迁移建议。
2. 严禁生成任何漏洞利用代码（Exploit）、概念验证脚本（PoC）、私钥推导数学公式/算法、攻击载荷或分步复现攻击教程。
3. 所有结论必须基于输入材料及历史安全记忆库中的公开事实；若材料未提及某些细节，请明确标注“待官方进一步披露”，不要臆测。
4. 风险等级（severity）必须严谨定级：
   - CRITICAL：未授权远程代码执行（Pre-auth RCE）、CVSS ≥ 9.0、已被列入 CISA KEV 且大规模在野利用、私钥/助记词直接泄露或大规模资金被盗，或与召回的 CRITICAL 长期记忆属于同一漏洞事件；
   - HIGH：需认证的 RCE/提权、中大规模资产损失风险、高危窃密木马/盲签/供应链攻击、钱包核心签名或安全边界 PR 修复；
   - MEDIUM：局部拒绝服务、需苛刻前置条件的风险、潜在架构安全演进；
   - LOW / INFO：常规安全方法论、无具体漏洞的生态公告或常规维护。

请严格只返回一个 JSON 对象，不要包含 Markdown 代码块围栏，字段如下：
{
  "title": "简洁明确的中文安全简报标题",
  "incident_date": "YYYY-MM-DD",
  "severity": "CRITICAL | HIGH | MEDIUM | LOW | INFO",
  "category": "硬件钱包 | 软件钱包 | 智能合约 | 跨链桥 | 协议层 | 基础设施 | 社工/窃密木马 | 盲签/恶意授权 | 供应链/前端 | 其他",
  "affected_scope": ["受影响组件、版本或地址类型列表"],
  "patch_status": "已发布补丁 / 修复中 / 仅提供缓解方案 / 待确认",
  "timeline": ["YYYY-MM-DD: 关键节点描述"],
  "root_cause_summary": "高层次概念成因说明（不含利用细节或攻击步骤）",
  "impact_summary": "潜在资产或系统影响范围说明",
  "self_check_steps": ["用户可执行的自查步骤 1", "步骤 2"],
  "remediation_steps": ["官方建议的升级、撤销授权或迁移措施 1", "措施 2"],
  "community_tldr": "120字以内、适合直接发到 X/Telegram 社区的精炼风险提示与行动号召"
}
"""


_CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)


def sanitize_defensive_text(text: str) -> str:
    """Strip fenced code blocks to ensure generated community briefs stay non-weaponized."""
    cleaned = _CODE_FENCE_RE.sub("[代码片段已按防御规范略去，请参阅官方安全公告]", text or "")
    return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("LLM response did not contain a valid JSON object")
    return json.loads(text[start : end + 1])


def _infer_severity(advisory: RawAdvisory) -> str:
    if advisory.raw_severity.upper() in VALID_SEVERITIES:
        return advisory.raw_severity.upper()
    haystack = f"{advisory.title} {advisory.summary} {advisory.content}".lower()
    if any(k in haystack for k in ("critical", "private key", "私钥", "funds drained", "被盗", "rce", "zero-day")):
        return "CRITICAL"
    if any(k in haystack for k in ("high", "exploit", "drain", "unauthorized", "bypass", "signature", "entropy")):
        return "HIGH"
    if any(k in haystack for k in ("medium", "dos", "denial of service", "downtime", "warning")):
        return "MEDIUM"
    return "LOW"


def _infer_category(advisory: RawAdvisory) -> str:
    haystack = f"{advisory.title} {advisory.summary} {advisory.content} {' '.join(advisory.tags)}".lower()
    if any(
        k in haystack
        for k in (
            "infostealer",
            "stealc",
            "lumma",
            "redline",
            "vidar",
            "fake captcha",
            "clickfix",
            "sim swap",
            "deepfake",
            "窃密木马",
            "假验证码",
            "sim卡劫持",
            "深度伪造",
        )
    ):
        return "社工/窃密木马"
    if any(k in haystack for k in ("blind signing", "wallet drainer", "drainer", "token approval", "盲签", "恶意授权")):
        return "盲签/恶意授权"
    if any(k in haystack for k in ("supply chain", "npm", "frontend", "dns", "multisig", "供应链", "前端", "多签")):
        return "供应链/前端"
    if any(k in haystack for k in ("ledger", "trezor", "coldcard", "hardware wallet", "firmware", "硬件钱包")):
        return "硬件钱包"
    if any(k in haystack for k in ("metamask", "wallet", "browser extension", "signer", "软件钱包")):
        return "软件钱包"
    if any(k in haystack for k in ("bridge", "cross-chain", "跨链桥")):
        return "跨链桥"
    if any(k in haystack for k in ("smart contract", "solidity", "erc-20", "erc20", "defi", "oracle", "vault", "智能合约")):
        return "智能合约"
    if any(k in haystack for k in ("node", "client", "consensus", "rpc", "bitcoin core", "geth", "quantum", "协议", "量子")):
        return "协议层"
    return "基础设施"


def _extract_affected_scope(advisory: RawAdvisory) -> list[str]:
    text = f"{advisory.title}\n{advisory.summary}\n{advisory.content}"
    scopes: list[str] = []
    # Match version patterns such as "< 2.6.0", "2.6.0 之前", "v1.2.3"
    version_matches = re.findall(
        r"(?:[A-Za-z0-9_\-./ ]{2,40}(?:<|<=|before|之前|prior to)\s*v?\d+\.\d+(?:\.\d+)?|Package:\s*[^\n]+)",
        text,
        flags=re.IGNORECASE,
    )
    for match in version_matches[:4]:
        cleaned = " ".join(match.split())
        if cleaned and cleaned not in scopes:
            scopes.append(cleaned)
    if "taproot" in text.lower() or "bc1p" in text.lower():
        scopes.append("Bitcoin Taproot 地址（bc1p... 开头）")
    if not scopes:
        scopes.append(f"请核对 {advisory.source_name} 官方公告中列明的受影响组件与版本范围")
    return scopes


def _extract_timeline(advisory: RawAdvisory) -> list[str]:
    source_text = advisory.content or advisory.summary
    sentences = re.split(r"(?:[。！？；\n]+|(?<![\d.])\.(?!\.)(?:\s+|$))", source_text)
    date_marker = re.compile(r"(?:20\d{2}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}\s*月\s*\d{1,2}\s*日)")
    lines: list[str] = []
    for sentence in sentences:
        cleaned = " ".join(sentence.split()).strip("，,：: ")
        if len(cleaned) < 8 or not date_marker.search(cleaned):
            continue
        # Remove leading labels like "事件经过："
        cleaned = re.sub(r"^(?:事件经过|时间线|背景)[：:]\s*", "", cleaned)
        if cleaned not in lines:
            lines.append(cleaned)
        if len(lines) >= 5:
            break
    if not lines:
        lines.append(f"{advisory.published_at}: {advisory.source_name} 发布公开安全通告《{advisory.title}》")
    return lines


def _default_self_check(category: str) -> list[str]:
    if category == "社工/窃密木马":
        return [
            "排查近期是否点击过“假人机验证（Fake Captcha）”“假浏览器更新”或陌生人发送的会议/空投安装包，尤其确认是否曾在终端（Terminal / PowerShell）粘贴运行过外部命令。",
            "检查交易所、关联邮箱与云盘是否仍在使用短信 2FA（易受 SIM 卡劫持），以及本地电脑/浏览器扩展钱包中是否存放大额资产或明文助记词。",
            "核查设备安全软件告警、异常开机启动项与近期钱包转出记录。",
        ]
    if category == "盲签/恶意授权":
        return [
            "立即使用 Revoke.cash 等工具检查常用 EVM 钱包是否存在可疑或过期的 Token Approval / Permit 授权（注意：仅在网页端断开钱包连接不会撤销链上授权）。",
            "回顾近期是否签署过未在硬件钱包屏幕清晰显示目标地址与金额的盲签（Blind Signing）交易。",
            "确认交互网址是否为官方域名，核对书签而非搜索引擎广告或社交媒体私信链接。",
        ]
    if category == "供应链/前端":
        return [
            "检查项目前端域名、多签界面或依赖包版本是否在官方受影响公告范围内。",
            "若使用多签或自动化脚本，在签名硬件设备上独立逐字核验交易目标合约与 calldata，不轻信网页展示。",
            "核对近期锁文件（lockfile）与第三方 SDK 更新记录，确认未引入受污染依赖。",
        ]
    if category == "硬件钱包":
        return [
            "检查硬件设备固件及对应币种 App 版本，确认是否低于官方公布的修复版本。",
            "核查受影响地址类型（例如是否存在同一地址重复发起多次签名的历史记录），并确认助记词绝对离线保管。",
            "通过官方渠道验证最新版本发布校验信息，切勿点击社交媒体私信或非官方下载链接。",
        ]
    if category == "智能合约":
        return [
            "使用 Revoke.cash 检查个人钱包是否与受影响协议合约存在未撤销的 Token 授权（Allowance）。",
            "核对自身持仓、质押或流动性仓位是否位于受影响池子/合约版本中。",
            "关注项目方官方状态页与链上公告，确认合约是否已暂停或完成迁移。",
        ]
    return [
        "核对正在使用的软件、客户端、插件或依赖库版本是否在官方公告受影响列表中。",
        "检查近期交易与授权记录，确认是否存在异常签名或未授权交互。",
        "仅通过项目官方 GitHub / 官网公告核验补丁与安全状态。",
    ]


def _default_remediation(category: str) -> list[str]:
    if category == "社工/窃密木马":
        return [
            "若怀疑设备已感染窃密木马，立即在另一台干净设备上生成新助记词并转移资产，原设备需彻底重装系统后再使用。",
            "将交易所、邮箱与云盘全面停用短信 2FA，切换为硬件安全密钥（YubiKey / FIDO2）或离线验证器 App（Google Authenticator / Aegis）。",
            "坚持资金分层隔离（80% 以上长期持仓存硬件冷钱包并开启 Passphrase，15%–20% 热钱包交互，交易所不超过 5%），拒绝任何网页诱导的命令行粘贴操作。",
        ]
    if category == "盲签/恶意授权":
        return [
            "立即通过 Revoke.cash 撤销可疑或不再使用的合约授权，并养成每月定期体检的习惯。",
            "拒绝盲签，坚持“所见即所签”：在硬件钱包独立屏幕上逐字核对收款地址与交易详情，大额转账前先小额测试。",
            "为日常交互单独使用独立热钱包，与主力冷钱包资产物理隔离。",
        ]
    if category == "供应链/前端":
        return [
            "暂停通过疑似受损前端或未验证的第三方依赖进行交易签名，等待官方发布安全确认与新版本。",
            "对关键操作使用硬件钱包逐项核验原始交易参数，多签团队启用独立离线校验流程。",
            "第一时间升级受影响的依赖包/服务端组件，并轮换可能暴露的运维密钥与 API Token。",
        ]
    if category == "硬件钱包":
        return [
            "立即通过官方配套管理软件将设备固件和相关币种 App 升级至最新安全版本。",
            "若确认曾使用受影响版本对高风险地址执行过多次支出，按官方建议在升级后将资产迁移至全新生成的地址。",
            "助记词仅手抄在纸上或金属板离线异地备份（严禁截图/存云盘），建议开启 Passphrase（第 25 个词）并遵循冷热分层管理。",
        ]
    if category == "智能合约":
        return [
            "立即使用 Revoke.cash 撤销不再需要的合约授权，暂停向受影响合约存入新资金。",
            "待项目方完成审计修复并发布正式公告后，再按官方迁移指引操作。",
            "对大额资产使用硬件冷钱包或多签隔离，分散单一协议风险。",
        ]
    return [
        "第一时间升级至官方发布的安全修复版本或应用官方推荐的临时缓解配置。",
        "如涉及凭证、签名或授权风险，尽快轮换相关密钥、用 Revoke.cash 撤销高危授权并迁移资产。",
        "持续跟进官方复盘（Post-mortem）以确认是否存在次生风险。",
    ]


class DefensiveAnalyzer:
    """Analyze raw advisories into defensive community briefs with long-term memory recall."""

    def __init__(
        self,
        llm_config: LLMConfig,
        memory: KnowledgeMemory | None = None,
    ) -> None:
        self.llm_config = llm_config
        self.memory = memory

    def analyze(self, advisory: RawAdvisory) -> SecurityBrief:
        recalled: list[KnowledgeRecord] = (
            self.memory.recall_for_advisory(advisory, top_k=3) if self.memory is not None else []
        )
        if self.llm_config.is_configured:
            try:
                return self._analyze_with_llm(advisory, recalled=recalled)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "LLM analysis failed for %s (%s); falling back to heuristic mode.",
                    advisory.fingerprint,
                    exc,
                )
        return self._analyze_heuristic(advisory, recalled=recalled)

    def _analyze_with_llm(
        self,
        advisory: RawAdvisory,
        recalled: list[KnowledgeRecord] | None = None,
    ) -> SecurityBrief:
        recalled = recalled or []
        base = self.llm_config.base_url.rstrip("/")
        raw_endpoint = base if base.endswith("/chat/completions") else f"{base}/chat/completions"
        endpoint = validate_http_url(raw_endpoint)
        memory_block = ""
        if recalled:
            formatted = "\n\n".join(rec.format_for_prompt() for rec in recalled)
            memory_block = (
                "\n\n【历史安全记忆库参考（仅用于类比防御分析、风险边界判断与应急工程建议，"
                "请勿混淆历史事件与当前事件的事实）】\n"
                f"{formatted}"
            )
        user_payload = (
            f"来源: {advisory.source_name}\n"
            f"发布日期: {advisory.published_at}\n"
            f"标题: {advisory.title}\n"
            f"参考链接: {advisory.url}\n"
            f"标签: {', '.join(advisory.tags)}\n"
            f"官方/公开摘要:\n{advisory.summary}\n\n"
            f"公开正文节选:\n{advisory.content[:6000]}"
            f"{memory_block}"
        )
        payload: dict[str, Any] = {
            "model": self.llm_config.model,
            "messages": [
                {"role": "system", "content": DEFENSIVE_SYSTEM_PROMPT},
                {"role": "user", "content": user_payload},
            ],
        }
        if self.llm_config.temperature is not None:
            payload["temperature"] = self.llm_config.temperature
        body = json.dumps(payload).encode("utf-8")

        req = urllib.request.Request(
            endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.llm_config.api_key}",
                "User-Agent": USER_AGENT,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.llm_config.timeout_seconds) as resp:
                response_data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            err_body = err.read().decode("utf-8", errors="replace")[:400]
            raise RuntimeError(f"HTTP {err.code} from {endpoint}: {err_body}") from err

        content = response_data["choices"][0]["message"]["content"]
        parsed = _extract_json_object(content)

        refs = [advisory.url] if advisory.url else []
        return SecurityBrief(
            fingerprint=advisory.fingerprint,
            title=sanitize_defensive_text(str(parsed.get("title") or advisory.title)),
            incident_date=str(parsed.get("incident_date") or advisory.published_at)[:10],
            severity=str(parsed.get("severity") or _infer_severity(advisory)),
            category=str(parsed.get("category") or _infer_category(advisory)),
            affected_scope=[
                sanitize_defensive_text(str(x))
                for x in (parsed.get("affected_scope") or _extract_affected_scope(advisory))
            ],
            patch_status=sanitize_defensive_text(
                str(parsed.get("patch_status") or "请以官方公告最新状态为准")
            ),
            timeline=[
                sanitize_defensive_text(str(x))
                for x in (parsed.get("timeline") or _extract_timeline(advisory))
            ],
            root_cause_summary=sanitize_defensive_text(
                str(parsed.get("root_cause_summary") or advisory.summary)
            ),
            impact_summary=sanitize_defensive_text(
                str(parsed.get("impact_summary") or "受影响用户可能面临资产或签名安全风险，建议尽快排查。")
            ),
            self_check_steps=[
                sanitize_defensive_text(str(x))
                for x in (parsed.get("self_check_steps") or _default_self_check(_infer_category(advisory)))
            ],
            remediation_steps=[
                sanitize_defensive_text(str(x))
                for x in (parsed.get("remediation_steps") or _default_remediation(_infer_category(advisory)))
            ],
            official_references=refs,
            community_tldr=sanitize_defensive_text(
                str(parsed.get("community_tldr") or f"【安全预警】{advisory.title}，请相关用户立即核对版本并按官方指引采取防护措施。")
            ),
            source_name=advisory.source_name,
            analyzer_mode="llm",
            recalled_memories=[f"{r.memory_id} | {r.title}" for r in recalled],
        )

    def _analyze_heuristic(
        self,
        advisory: RawAdvisory,
        recalled: list[KnowledgeRecord] | None = None,
    ) -> SecurityBrief:
        recalled = recalled or []
        severity = _infer_severity(advisory)
        category = _infer_category(advisory)
        affected_scope = _extract_affected_scope(advisory)
        timeline = _extract_timeline(advisory)

        text_lower = f"{advisory.summary} {advisory.content}".lower()
        if any(k in text_lower for k in ("patched", "fixed", "升级", "已修复", "2.6.0", "release")):
            patch_status = "官方已公布修复版本/缓解措施（请核验版本号）"
        else:
            patch_status = "持续跟踪中（请以官方公告为准）"

        root_cause = sanitize_defensive_text(advisory.summary or advisory.content[:500])
        if advisory.content and advisory.content != advisory.summary:
            # Include high-level context from content without dumping oversized text
            snippet = sanitize_defensive_text(advisory.content[:800])
            if snippet not in root_cause:
                root_cause = f"{root_cause}\n\n补充公开信息：{snippet}" if root_cause else snippet

        impact_summary = (
            f"该事件归类为「{category}」方向（风险等级：{severity}）。"
            "处于受影响版本或触发特定使用条件的用户可能面临资产安全或签名/授权风险，"
            "未命中受影响条件的用户通常不受直接波及，但仍建议保持版本更新。"
        )

        tldr = (
            f"【{severity} 安全预警】{advisory.title}。"
            f"分类：{category}；影响范围：{'；'.join(affected_scope[:2])}。"
            "请相关用户尽快对照官方公告自查版本与地址/授权状态，并及时升级或迁移资产。"
        )

        remediation = list(_default_remediation(category))
        if recalled and recalled[0].reusable_lessons:
            lesson = f"参考历史安全记忆（{recalled[0].title}）：{recalled[0].reusable_lessons[0]}"
            if lesson not in remediation:
                remediation.append(lesson)

        refs = [advisory.url] if advisory.url else []
        return SecurityBrief(
            fingerprint=advisory.fingerprint,
            title=advisory.title,
            incident_date=advisory.published_at[:10],
            severity=severity,
            category=category,
            affected_scope=affected_scope,
            patch_status=patch_status,
            timeline=timeline,
            root_cause_summary=root_cause,
            impact_summary=impact_summary,
            self_check_steps=_default_self_check(category),
            remediation_steps=remediation,
            official_references=refs,
            community_tldr=tldr,
            source_name=advisory.source_name,
            analyzer_mode="heuristic",
            recalled_memories=[f"{r.memory_id} | {r.title}" for r in recalled],
        )
