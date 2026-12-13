"""DeFiLlama Hacks public JSON API collector."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any

from ..models import FeedSource, RawAdvisory, utc_now_iso
from .base import BaseCollector, http_get_text


def _format_usd(amount: Any) -> str:
    if amount is None:
        return "未公开/无用户损失"
    try:
        val = float(amount)
    except (TypeError, ValueError):
        return str(amount)
    if val <= 0:
        return "$0（无直接资金损失）"
    if val >= 1_000_000:
        return f"${val / 1_000_000:.2f}M"
    return f"${val:,.0f}"


def _infer_hack_severity(entry: dict[str, Any]) -> str:
    bridge = bool(entry.get("bridgeHack"))
    amount_raw = entry.get("amount")
    try:
        amount = float(amount_raw) if amount_raw is not None else 0.0
    except (TypeError, ValueError):
        amount = 0.0
    if bridge or amount >= 10_000_000:
        return "CRITICAL"
    if amount >= 500_000:
        return "HIGH"
    if amount > 0:
        return "MEDIUM"
    return "LOW"


def _unix_to_iso_date(ts: Any) -> str:
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).date().isoformat()
    except (TypeError, ValueError, OSError):
        return utc_now_iso()[:10]


def parse_defillama_hacks_json(
    payload_text: str,
    source: FeedSource,
    max_items: int = 20,
) -> list[RawAdvisory]:
    """Parse https://api.llama.fi/hacks JSON array sorted by newest date first."""
    data = json.loads(payload_text)
    if not isinstance(data, list):
        return []

    sorted_entries = sorted(
        (item for item in data if isinstance(item, dict)),
        key=lambda x: int(x.get("date") or 0),
        reverse=True,
    )

    advisories: list[RawAdvisory] = []
    for entry in sorted_entries[:max_items]:
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        date_str = _unix_to_iso_date(entry.get("date"))
        classification = str(entry.get("classification") or "Security Incident").strip()
        technique = str(entry.get("technique") or "Under Investigation").strip()
        chains = [str(c) for c in (entry.get("chain") or []) if c]
        target_type = str(entry.get("targetType") or "DeFi Protocol").strip()
        amount_str = _format_usd(entry.get("amount"))
        description = str(entry.get("description") or "").strip()
        ref_url = str(entry.get("source") or "").strip()
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "incident"
        canonical_url = ref_url if ref_url.startswith(("http://", "https://")) else f"https://defillama.com/hacks#{slug}-{date_str}"

        title = f"[DeFiLlama Hacks] {name} — {classification}（损失：{amount_str}）"
        summary = (
            f"{date_str} {name}（{target_type}，链：{', '.join(chains) or '未注明'}）发生安全事件，"
            f"分类：{classification}，手法：{technique}，报告损失：{amount_str}。"
        )
        content_lines = [
            f"受影响项目：{name}",
            f"目标类型：{target_type}",
            f"涉及公链：{', '.join(chains) or '待确认'}",
            f"事件分类：{classification}",
            f"攻击/故障手法：{technique}",
            f"报告损失金额：{amount_str}",
            f"是否跨链桥事件：{'是' if entry.get('bridgeHack') else '否'}",
        ]
        if entry.get("returnedFunds"):
            content_lines.append(f"追回/返还资金：{_format_usd(entry.get('returnedFunds'))}")
        if description:
            content_lines.append(f"\n公开事件描述：\n{description}")

        tags = list(source.tags) + [classification, target_type] + chains
        advisories.append(
            RawAdvisory(
                source_name=source.name,
                source_kind=source.kind,
                title=title,
                url=canonical_url,
                published_at=date_str,
                summary=summary,
                content="\n".join(content_lines),
                tags=sorted({t for t in tags if t}),
                external_id=f"defillama:{entry.get('defillamaId') or slug}:{date_str}",
                raw_severity=_infer_hack_severity(entry),
            )
        )
    return advisories


class DeFiLlamaHacksCollector(BaseCollector):
    """Collect structured crypto/DeFi incident records from DeFiLlama Hacks API."""

    def collect(
        self,
        source: FeedSource,
        max_items: int = 20,
        timeout: int = 20,
    ) -> list[RawAdvisory]:
        payload = http_get_text(source.url, timeout=timeout)
        return parse_defillama_hacks_json(payload, source=source, max_items=max_items)
