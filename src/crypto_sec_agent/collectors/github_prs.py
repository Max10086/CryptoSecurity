"""GitHub Pull Requests & Releases security collectors for major wallet repositories."""

from __future__ import annotations

import json
import re
from typing import Any

from ..models import FeedSource, RawAdvisory, utc_now_iso
from .base import BaseCollector, http_get_text


PR_SECURITY_SIGNALS: tuple[str, ...] = (
    "security",
    "cve-",
    "ghsa-",
    "vuln",
    "vulnerability",
    "exploit",
    "nonce",
    "entropy",
    "csprng",
    "rng",
    "schnorr",
    "ecdsa",
    "ed25519",
    "taproot",
    "secp256k1",
    "private key",
    "privkey",
    "seed phrase",
    "mnemonic",
    "bip32",
    "bip39",
    "passphrase",
    "blind sign",
    "clear sign",
    "eip-712",
    "eip712",
    "psbt",
    "signing",
    "signature",
    "buffer",
    "overflow",
    "underflow",
    "out-of-bounds",
    "out of bounds",
    "zeroing",
    "zero padding",
    "memory leak",
    "use-after-free",
    "xss",
    "rce",
    "ssrf",
    "csrf",
    "injection",
    "sanitize",
    "sanitise",
    "bypass",
    "phishing",
    "drainer",
    "approval",
    "permit",
    "revoke",
    "audit",
    "hotfix",
    "critical",
    "replay",
    "malleability",
    "key derivation",
    "multisig",
    "zeroize",
    "wipe",
    "bootloader",
    "firmware verify",
)

_NOISE_PREFIX_RE = re.compile(
    r"^(?:chore\(deps[^\)]*\)|build\(deps[^\)]*\)|docs?|ci|style|i18n|l10n|test|bump)\b",
    re.IGNORECASE,
)


def _matched_security_signals(title: str, body: str, labels: list[str]) -> list[str]:
    lower_labels = " ".join(labels).lower()
    lower_title = title.lower()
    lower_body = body[:2500].lower()

    # Always keep PRs explicitly labeled as security / vulnerability / hotfix
    explicit_label = any(
        k in lower_labels for k in ("security", "vuln", "cve", "critical", "hotfix", "audit")
    )
    if not explicit_label and _NOISE_PREFIX_RE.search(title.strip()):
        # Only allow chore/bump PRs if title explicitly mentions CVE / security / vulnerability
        if not any(k in lower_title for k in ("cve-", "security", "vuln", "exploit")):
            return []

    haystack = f"{lower_title}\n{lower_labels}\n{lower_body}"
    matched = [sig for sig in PR_SECURITY_SIGNALS if sig in haystack]
    # Require either a strong match in title/labels OR at least 2 distinct signals in body
    title_or_label_hit = any(sig in f"{lower_title} {lower_labels}" for sig in PR_SECURITY_SIGNALS)
    if explicit_label or title_or_label_hit or len(matched) >= 2:
        return matched[:8]
    return []


def _repo_from_url(url: str) -> str:
    m = re.search(r"api\.github\.com/repos/([^/]+/[^/]+)/", url)
    return m.group(1) if m else ""


def parse_github_prs_json(
    payload_text: str,
    source: FeedSource,
    max_items: int = 20,
) -> list[RawAdvisory]:
    """Parse GitHub /pulls REST API response and filter for security-relevant PRs."""
    data = json.loads(payload_text)
    if not isinstance(data, list):
        return []

    security_only = bool(source.extra.get("security_only", True))
    repo = str(source.extra.get("repo") or _repo_from_url(source.url) or source.name)
    advisories: list[RawAdvisory] = []

    for pr in data:
        if not isinstance(pr, dict):
            continue
        number = pr.get("number")
        pr_title = str(pr.get("title") or "").strip()
        if not pr_title:
            continue
        body = str(pr.get("body") or "").strip()
        labels = [
            str(lbl.get("name") or "").strip()
            for lbl in (pr.get("labels") or [])
            if isinstance(lbl, dict) and lbl.get("name")
        ]

        signals = _matched_security_signals(pr_title, body, labels)
        if security_only and not signals:
            continue

        merged_at = str(pr.get("merged_at") or "")
        raw_state = str(pr.get("state") or "open").upper()
        pr_state = "MERGED" if merged_at else raw_state
        date_raw = merged_at or str(pr.get("updated_at") or pr.get("created_at") or "")
        published_at = date_raw[:10] if len(date_raw) >= 10 else utc_now_iso()[:10]
        html_url = str(pr.get("html_url") or "").strip()
        author = str((pr.get("user") or {}).get("login") or "unknown")
        base_ref = str((pr.get("base") or {}).get("ref") or "")
        head_ref = str((pr.get("head") or {}).get("ref") or "")

        severity = "MEDIUM"
        signal_str = " ".join(signals).lower()
        if any(k in signal_str for k in ("cve-", "ghsa-", "exploit", "private key", "nonce", "entropy", "critical", "rce", "overflow")):
            severity = "HIGH"

        title = f"[PR #{number} · {pr_state}] {repo}: {pr_title}"
        summary = (
            f"仓库 {repo} 提交了安全相关 PR #{number}（状态：{pr_state}，作者：@{author}，"
            f"命中安全信号：{', '.join(signals) if signals else 'manual'}）：{pr_title}"
        )
        content_parts = [
            f"仓库：{repo}",
            f"PR 编号：#{number}",
            f"状态：{pr_state}",
            f"作者：@{author}",
            f"分支：{head_ref} -> {base_ref}" if head_ref and base_ref else "",
            f"标签：{', '.join(labels)}" if labels else "",
            f"命中安全关键词：{', '.join(signals)}" if signals else "",
            f"PR 链接：{html_url}",
            f"\nPR 描述：\n{body[:3000]}" if body else "",
        ]

        tags = list(source.tags) + ["github-pr", f"pr-{pr_state.lower()}", repo] + labels + signals[:4]
        advisories.append(
            RawAdvisory(
                source_name=source.name,
                source_kind=source.kind,
                title=title,
                url=html_url,
                published_at=published_at,
                summary=summary,
                content="\n".join(p for p in content_parts if p),
                tags=sorted({t for t in tags if t}),
                external_id=f"ghpr:{repo}#{number}",
                raw_severity=severity,
            )
        )
        if len(advisories) >= max_items:
            break

    return advisories


def parse_github_releases_json(
    payload_text: str,
    source: FeedSource,
    max_items: int = 10,
) -> list[RawAdvisory]:
    """Parse GitHub /releases REST API response for wallet security/firmware releases."""
    data = json.loads(payload_text)
    if not isinstance(data, list):
        return []

    security_only = bool(source.extra.get("security_only", True))
    repo = str(source.extra.get("repo") or _repo_from_url(source.url) or source.name)
    advisories: list[RawAdvisory] = []

    for rel in data:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        tag_name = str(rel.get("tag_name") or "").strip()
        rel_name = str(rel.get("name") or tag_name).strip()
        body = str(rel.get("body") or "").strip()
        if not rel_name:
            continue

        signals = _matched_security_signals(rel_name, body, ["release"])
        if security_only and not signals:
            continue

        published_raw = str(rel.get("published_at") or rel.get("created_at") or "")
        published_at = published_raw[:10] if len(published_raw) >= 10 else utc_now_iso()[:10]
        html_url = str(rel.get("html_url") or "").strip()

        title = f"[Release {tag_name}] {repo}: {rel_name}"
        summary = (
            f"仓库 {repo} 发布版本 {tag_name}（命中安全信号：{', '.join(signals) if signals else 'release'}）。"
        )
        content = (
            f"仓库：{repo}\n版本标签：{tag_name}\n发布链接：{html_url}\n"
            f"命中安全关键词：{', '.join(signals)}\n\nRelease Notes：\n{body[:3500]}"
        )
        tags = list(source.tags) + ["github-release", repo, tag_name] + signals[:4]
        advisories.append(
            RawAdvisory(
                source_name=source.name,
                source_kind=source.kind,
                title=title,
                url=html_url,
                published_at=published_at,
                summary=summary,
                content=content,
                tags=sorted({t for t in tags if t}),
                external_id=f"ghrel:{repo}@{tag_name}",
                raw_severity="MEDIUM",
            )
        )
        if len(advisories) >= max_items:
            break

    return advisories


class GitHubPullRequestsCollector(BaseCollector):
    """Collect security-relevant Pull Requests from major wallet/protocol GitHub repos."""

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
        return parse_github_prs_json(payload, source=source, max_items=max_items)


class GitHubReleasesCollector(BaseCollector):
    """Collect security-relevant Releases from major wallet GitHub repos."""

    def __init__(self, github_token: str = "") -> None:
        self.github_token = github_token.strip()

    def collect(
        self,
        source: FeedSource,
        max_items: int = 10,
        timeout: int = 20,
    ) -> list[RawAdvisory]:
        headers: dict[str, Any] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        payload = http_get_text(source.url, timeout=timeout, headers=headers)
        return parse_github_releases_json(payload, source=source, max_items=max_items)
