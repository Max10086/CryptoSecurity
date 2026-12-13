"""Community-ready Markdown briefing & social alert publisher."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from .models import SecurityBrief


SEVERITY_BADGE = {
    "CRITICAL": "🔴 CRITICAL（极高危）",
    "HIGH": "🟠 HIGH（高危）",
    "MEDIUM": "🟡 MEDIUM（中危）",
    "LOW": "🔵 LOW（低危）",
    "INFO": "⚪ INFO（提示）",
}


def safe_slug(text: str, fallback: str = "advisory") -> str:
    """Create a filesystem-safe slug without path separators."""
    ascii_part = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    if ascii_part:
        return ascii_part[:48]
    return fallback


def render_brief_markdown(brief: SecurityBrief) -> str:
    """Render a SecurityBrief into a clean community-ready Markdown report."""
    badge = SEVERITY_BADGE.get(brief.severity, brief.severity)
    affected_md = "\n".join(f"- {item}" for item in brief.affected_scope)
    timeline_md = "\n".join(f"- {item}" for item in brief.timeline)
    self_check_md = "\n".join(f"- [ ] {step}" for step in brief.self_check_steps)
    remediation_md = "\n".join(f"{idx}. {step}" for idx, step in enumerate(brief.remediation_steps, 1))
    refs_md = (
        "\n".join(f"- {url}" for url in brief.official_references)
        if brief.official_references
        else "- 请查阅相关项目官方安全通告渠道"
    )
    memories_section = ""
    if brief.recalled_memories:
        mem_lines = "\n".join(f"- {m}" for m in brief.recalled_memories)
        memories_section = f"\n## 关联历史安全记忆（Agent Memory Recall）\n\n{mem_lines}\n"

    social_draft = (
        f"🚨 Crypto 安全预警 | {brief.title}\n"
        f"风险等级：{badge}\n"
        f"事件要点：{brief.community_tldr}\n"
        f"核心防护：{brief.remediation_steps[0] if brief.remediation_steps else '请立即按官方公告升级修复'}\n"
        f"完整防御自查指南见社区文档。DYOR & Stay SAFU! #CryptoSecurity"
    )

    return f"""# {brief.title}

> **声明**：本文档由防御向 Crypto 安全情报 Agent 基于公开披露信息自动整理，仅用于社区风险预警、安全科普与资产自查防护，不包含任何漏洞利用（Exploit）或复现代码（PoC）。

## 情报速览

| 字段 | 内容 |
| --- | --- |
| 风险等级 | {badge} |
| 事件日期 | `{brief.incident_date}` |
| 漏洞分类 | {brief.category} |
| 修复状态 | {brief.patch_status} |
| 情报来源 | {brief.source_name} |
| 分析模式 | `{brief.analyzer_mode}` |
| 记录指纹 | `{brief.fingerprint}` |

## 一句话摘要（TL;DR）

{brief.community_tldr}

## 事件时间线

{timeline_md}

## 技术成因简析（防御视角）

{brief.root_cause_summary}

## 影响范围与风险评估

**受影响组件 / 条件：**

{affected_md}

**影响说明：**

{brief.impact_summary}

## 用户自查清单

{self_check_md}

## 官方修复与防护建议

{remediation_md}
{memories_section}
## 社区分享短文案（X / Telegram 适用）

```text
{social_draft}
```

## 参考来源

{refs_md}
"""


class CommunityPublisher:
    """Writes Markdown reports and maintains a navigable reports/INDEX.md."""

    def __init__(self, reports_dir: Path) -> None:
        self.reports_dir = reports_dir
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def publish_brief(self, brief: SecurityBrief) -> Path:
        slug = safe_slug(brief.title, fallback=brief.fingerprint[:12])
        filename = f"{brief.incident_date}_{slug}_{brief.fingerprint[:8]}.md"
        target = (self.reports_dir / filename).resolve()
        # Guard against unexpected path escapes
        if self.reports_dir.resolve() not in target.parents:
            raise ValueError(f"Unsafe report path computed: {target}")
        target.write_text(render_brief_markdown(brief), encoding="utf-8")
        return target

    def update_index(self, stored_briefs: list[dict[str, Any]]) -> Path:
        index_path = self.reports_dir / "INDEX.md"
        lines = [
            "# Crypto 安全情报简报索引",
            "",
            "> 纯防御向安全预警归档：追踪公开披露事件、受影响版本与社区防护建议。",
            "",
            "| 日期 | 风险等级 | 分类 | 标题 | 报告文件 |",
            "| --- | --- | --- | --- | --- |",
        ]
        for row in stored_briefs:
            report_file = Path(row["report_path"]).name
            title = str(row["title"]).replace("|", "\\|")
            lines.append(
                f"| `{row['incident_date']}` | {row['severity']} | {row['category']} "
                f"| {title} | [{report_file}](./{report_file}) |"
            )
        lines.append("")
        index_path.write_text("\n".join(lines), encoding="utf-8")
        return index_path

    def render_digest(self, stored_briefs: list[dict[str, Any]], limit: int = 10) -> str:
        """Render a concise multi-incident digest suitable for weekly community roundups."""
        selected = stored_briefs[:limit]
        if not selected:
            return "# Crypto 安全情报汇总\n\n暂无已归档的安全简报。\n"
        lines = [
            "# Crypto 安全情报社区汇总",
            "",
            f"共收录最近 **{len(selected)}** 条公开安全预警（纯防御与自查视角）：",
            "",
        ]
        for idx, row in enumerate(selected, 1):
            brief = row.get("brief", {})
            tldr = brief.get("community_tldr", "")
            remediation = (brief.get("remediation_steps") or [""])[0]
            lines.extend(
                [
                    f"### {idx}. [{row['severity']}] {row['title']} (`{row['incident_date']}`)",
                    f"- **分类**：{row['category']}",
                    f"- **要点**：{tldr}",
                    f"- **首要防护建议**：{remediation}",
                    f"- **完整报告**：`{Path(row['report_path']).name}`",
                    "",
                ]
            )
        return "\n".join(lines)
