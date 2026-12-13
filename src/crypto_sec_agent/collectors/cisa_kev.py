"""CISA Known Exploited Vulnerabilities (KEV) official JSON catalog collector."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from ..models import FeedSource, RawAdvisory, utc_now_iso
from .base import BaseCollector, http_get_text

logger = logging.getLogger(__name__)


_URL_RE = re.compile(r"https?://[^\s;]+")
_REPO_GHSA_RE = re.compile(
    r"https?://github\.com/([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)/security/advisories/(GHSA-[A-Za-z0-9\-]+)"
)
_GLOBAL_GHSA_RE = re.compile(r"https?://github\.com/advisories/(GHSA-[A-Za-z0-9\-]+)")
_POC_HEADING_RE = re.compile(
    r"(?im)^#{1,6}\s*(?:poc|proof of concept|exploit|reproduction|repro|attack)\b.*?(?=^#{1,6}\s|\Z)",
    re.DOTALL,
)
_CODE_FENCE_RE = re.compile(r"```.*?```", re.DOTALL)


def extract_ghsa_api_url(notes: str) -> tuple[str, str] | None:
    """Return (ghsa_id, github_api_url) if CISA KEV notes reference a GitHub Advisory."""
    m_repo = _REPO_GHSA_RE.search(notes or "")
    if m_repo:
        owner, repo, ghsa_id = m_repo.groups()
        return (
            ghsa_id,
            f"https://api.github.com/repos/{owner}/{repo}/security-advisories/{ghsa_id}",
        )
    m_global = _GLOBAL_GHSA_RE.search(notes or "")
    if m_global:
        ghsa_id = m_global.group(1)
        return (ghsa_id, f"https://api.github.com/advisories/{ghsa_id}")
    return None


def strip_poc_and_code(description: str) -> str:
    """Remove PoC/Exploit sections and code blocks so enrichment stays strictly defensive."""
    cleaned = _POC_HEADING_RE.sub("", description or "")
    cleaned = _CODE_FENCE_RE.sub("", cleaned)
    return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def format_ghsa_enrichment(ghsa_id: str, ghsa_data: dict[str, Any]) -> str:
    """Format strictly defensive version & impact metadata from a GitHub Advisory JSON."""
    lines = [f"【关联 GitHub 官方安全通告精确信息（{ghsa_id}）】"]
    summary = str(ghsa_data.get("summary") or "").strip()
    if summary:
        lines.append(f"官方标题：{summary}")
    severity = str(ghsa_data.get("severity") or "").upper()
    cvss = ghsa_data.get("cvss") or {}
    cvss_score = cvss.get("score") if isinstance(cvss, dict) else None
    if severity or cvss_score:
        score_txt = f" (CVSS {cvss_score})" if cvss_score else ""
        lines.append(f"官方定级：{severity or 'N/A'}{score_txt}")

    vuln_lines: list[str] = []
    for v in ghsa_data.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        pkg = v.get("package") or {}
        eco = pkg.get("ecosystem") or ""
        name = pkg.get("name") or "unknown"
        vrange = v.get("vulnerable_version_range") or "unspecified"
        patched = v.get("patched_versions") or v.get("first_patched_version") or "见官方通告"
        if isinstance(patched, dict):
            patched = patched.get("identifier") or "见官方通告"
        vuln_lines.append(f"- Package: {eco}/{name} | 受影响版本: {vrange} | 修复版本: {patched}")

    if vuln_lines:
        lines.append("精确受影响与修复版本：")
        lines.extend(vuln_lines)

    desc = strip_poc_and_code(str(ghsa_data.get("description") or ""))
    if desc:
        lines.append("官方防御向影响与前置条件说明（已自动剥离 PoC 与代码块）：")
        lines.append(desc[:1600])

    return "\n".join(lines)


def _infer_kev_severity(entry: dict[str, Any]) -> str:
    ransomware = str(entry.get("knownRansomwareCampaignUse") or "").strip().lower()
    forensic = str(entry.get("forensicTriage") or "").strip().lower()
    hay = " ".join(
        [
            str(entry.get("vulnerabilityName") or ""),
            str(entry.get("shortDescription") or ""),
        ]
    ).lower()
    if ransomware == "known" or any(
        k in hay
        for k in (
            "remote code execution",
            "arbitrary code execution",
            "unauthenticated",
            "code injection",
            "command injection",
            "authentication bypass",
            "authorization bypass",
        )
    ):
        return "CRITICAL"
    if forensic == "yes":
        return "HIGH"
    return "HIGH"


def parse_cisa_kev_json(
    payload_text: str,
    source: FeedSource,
    max_items: int = 10,
) -> list[RawAdvisory]:
    """Parse official CISA KEV JSON feed sorted by newest dateAdded first."""
    data = json.loads(payload_text)
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        return []

    sorted_vulns = sorted(
        (v for v in vulns if isinstance(v, dict)),
        key=lambda x: (str(x.get("dateAdded") or ""), str(x.get("cveID") or "")),
        reverse=True,
    )

    advisories: list[RawAdvisory] = []
    for entry in sorted_vulns[:max_items]:
        cve_id = str(entry.get("cveID") or "").strip()
        vendor = str(entry.get("vendorProject") or "").strip()
        product = str(entry.get("product") or "").strip()
        vuln_name = str(entry.get("vulnerabilityName") or "").strip()
        if not cve_id or not vuln_name:
            continue

        date_added = str(entry.get("dateAdded") or utc_now_iso()[:10])[:10]
        due_date = str(entry.get("dueDate") or "").strip()
        desc = str(entry.get("shortDescription") or "").strip()
        action = str(entry.get("requiredAction") or "").strip()
        ransomware = str(entry.get("knownRansomwareCampaignUse") or "Unknown").strip()
        forensic = str(entry.get("forensicTriage") or "").strip()
        notes = str(entry.get("notes") or "").strip()
        cwes = [str(c) for c in (entry.get("cwes") or []) if c]

        # Extract primary reference URL from notes (prefer vendor advisory or NVD link)
        urls = [u.rstrip(".,;") for u in _URL_RE.findall(notes)]
        nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        canonical_url = next((u for u in urls if "cisa.gov/news-events/directives" not in u), nvd_url)

        title = f"[CISA KEV · {cve_id}] {vendor} {product} — {vuln_name}"
        summary = (
            f"CISA KEV 于 {date_added} 收录已在野利用漏洞 {cve_id}（{vendor} / {product}）："
            f"{desc}"
        )
        content_lines = [
            f"CVE 编号：{cve_id}",
            f"受影响厂商 / 产品：{vendor} / {product}",
            f"CISA 收录日期（已在野利用）：{date_added}",
            f"联邦机构强制修复截止日：{due_date or '见官方指令'}",
            f"已知勒索软件关联：{ransomware}",
            f"是否要求应急取证排查（Forensic Triage）：{forensic or '未标注'}",
            f"CWE 分类：{', '.join(cwes) if cwes else '未注明'}",
            f"\n漏洞概述：\n{desc}",
            f"\n官方要求缓解动作：\n{action}",
        ]
        if urls:
            content_lines.append("\n参考链接：\n" + "\n".join(f"- {u}" for u in urls[:5]))

        tags = list(source.tags) + ["cisa-kev", "actively-exploited", cve_id, vendor.lower(), product.lower()] + cwes
        advisories.append(
            RawAdvisory(
                source_name=source.name,
                source_kind=source.kind,
                title=title,
                url=canonical_url,
                published_at=date_added,
                summary=summary,
                content="\n".join(content_lines),
                tags=sorted({t for t in tags if t}),
                external_id=f"cisa-kev:{cve_id}",
                raw_severity=_infer_kev_severity(entry),
            )
        )
    return advisories


class CisaKevCollector(BaseCollector):
    """Collect newest actively exploited CVEs from CISA KEV with automatic GHSA version enrichment."""

    def __init__(self, github_token: str = "", enrich_ghsa: bool = True) -> None:
        self.github_token = github_token.strip()
        self.enrich_ghsa = enrich_ghsa

    def _fetch_ghsa_enrichment(self, notes: str, timeout: int) -> str:
        ref = extract_ghsa_api_url(notes)
        if not ref:
            return ""
        ghsa_id, api_url = ref
        headers: dict[str, Any] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        try:
            raw = http_get_text(api_url, timeout=timeout, headers=headers)
            data = json.loads(raw)
            if isinstance(data, dict):
                return format_ghsa_enrichment(ghsa_id, data)
        except Exception as exc:  # noqa: BLE001
            logger.debug("GHSA enrichment skipped for %s: %s", ghsa_id, exc)
        return ""

    def collect(
        self,
        source: FeedSource,
        max_items: int = 10,
        timeout: int = 20,
    ) -> list[RawAdvisory]:
        payload = http_get_text(source.url, timeout=timeout)
        advisories = parse_cisa_kev_json(payload, source=source, max_items=max_items)
        if self.enrich_ghsa:
            for item in advisories:
                enrichment = self._fetch_ghsa_enrichment(item.content, timeout=timeout)
                if enrichment:
                    item.content = f"{item.content}\n\n{enrichment}"
        return advisories
