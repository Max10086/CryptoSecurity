"""GitHub public Security Advisories REST API collector."""

from __future__ import annotations

import json
from typing import Any

from ..models import FeedSource, RawAdvisory, utc_now_iso
from .base import BaseCollector, http_get_text


def parse_github_advisories_json(
    payload_text: str,
    source: FeedSource,
    max_items: int = 20,
) -> list[RawAdvisory]:
    """Parse GitHub /security-advisories or /advisories REST response."""
    data = json.loads(payload_text)
    if not isinstance(data, list):
        return []

    results: list[RawAdvisory] = []
    for entry in data[:max_items]:
        if not isinstance(entry, dict):
            continue
        ghsa_id = str(entry.get("ghsa_id") or "")
        cve_id = str(entry.get("cve_id") or "")
        summary = str(entry.get("summary") or "").strip()
        description = str(entry.get("description") or "").strip()
        html_url = str(entry.get("html_url") or "").strip()
        published_raw = str(entry.get("published_at") or entry.get("updated_at") or "")
        published_at = published_raw[:10] if len(published_raw) >= 10 else utc_now_iso()[:10]
        severity = str(entry.get("severity") or "").upper()

        title_prefix = f"[{cve_id or ghsa_id}] " if (cve_id or ghsa_id) else ""
        title = f"{title_prefix}{summary}" if summary else (cve_id or ghsa_id)
        if not title:
            continue

        tags = list(source.tags)
        if ghsa_id:
            tags.append(ghsa_id)
        if cve_id:
            tags.append(cve_id)

        vuln_lines: list[str] = []
        for vuln in entry.get("vulnerabilities", []) or []:
            if not isinstance(vuln, dict):
                continue
            pkg = vuln.get("package") or {}
            pkg_name = pkg.get("name") or "unknown"
            eco = pkg.get("ecosystem") or ""
            vuln_range = vuln.get("vulnerable_version_range") or "unspecified"
            patched = vuln.get("first_patched_version") or "check official release"
            vuln_lines.append(
                f"Package: {eco}/{pkg_name} | Vulnerable: {vuln_range} | Patched: {patched}"
            )

        content_parts = [description]
        if vuln_lines:
            content_parts.append("Affected Packages:\n" + "\n".join(vuln_lines))

        results.append(
            RawAdvisory(
                source_name=source.name,
                source_kind=source.kind,
                title=title,
                url=html_url,
                published_at=published_at,
                summary=summary or description[:300],
                content="\n\n".join(p for p in content_parts if p),
                tags=sorted(set(tags)),
                external_id=ghsa_id or cve_id,
                raw_severity=severity,
            )
        )
    return results


class GitHubAdvisoriesCollector(BaseCollector):
    """Collect public security advisories from GitHub REST API endpoints."""

    def __init__(self, github_token: str = "") -> None:
        self.github_token = github_token.strip()

    def collect(
        self,
        source: FeedSource,
        max_items: int = 20,
        timeout: int = 20,
    ) -> list[RawAdvisory]:
        headers: dict[str, Any] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        payload = http_get_text(source.url, timeout=timeout, headers=headers)
        return parse_github_advisories_json(payload, source=source, max_items=max_items)
