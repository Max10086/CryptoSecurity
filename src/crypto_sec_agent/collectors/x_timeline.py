"""Official X (Twitter) timeline collector via X API v2 or self-hosted RSSHub bridge."""

from __future__ import annotations

import json
import logging
from typing import Any

from ..models import FeedSource, RawAdvisory, utc_now_iso
from .base import BaseCollector, http_get_text
from .rss import parse_feed_xml

logger = logging.getLogger(__name__)


def parse_x_api_tweets_json(
    payload_text: str,
    handle: str,
    source: FeedSource,
    max_items: int = 10,
) -> list[RawAdvisory]:
    """Parse X API v2 /2/users/{id}/tweets JSON response."""
    data = json.loads(payload_text)
    tweets = data.get("data") or []
    if not isinstance(tweets, list):
        return []

    results: list[RawAdvisory] = []
    for tw in tweets[:max_items]:
        if not isinstance(tw, dict):
            continue
        tid = str(tw.get("id") or "").strip()
        text = str(tw.get("text") or "").strip()
        if not tid or not text:
            continue
        created = str(tw.get("created_at") or "")
        published_at = created[:10] if len(created) >= 10 else utc_now_iso()[:10]
        first_line = text.splitlines()[0][:100]
        url = f"https://x.com/{handle}/status/{tid}"
        results.append(
            RawAdvisory(
                source_name=source.name,
                source_kind=source.kind,
                title=f"[X @{handle}] {first_line}",
                url=url,
                published_at=published_at,
                summary=text[:280],
                content=f"官方 X 账号：@{handle}\n推文链接：{url}\n发布时间：{created}\n\n原文内容：\n{text}",
                tags=sorted(set(list(source.tags) + ["x-twitter", f"@{handle}"])),
                external_id=f"x:{handle}:{tid}",
            )
        )
    return results


class XTimelineCollector(BaseCollector):
    """Fetch official wallet/security X (Twitter) posts via sanctioned API or RSSHub bridge.

    Priority:
      1. Official X API v2 when `X_BEARER_TOKEN` is set in `.env`.
      2. Self-hosted RSSHub bridge when `RSSHUB_BASE_URL` is set in `.env`.
      3. Graceful no-op (returns `[]`) when neither is configured, so the account
         remains listed in the dashboard watchlist without failing pipeline runs.
    """

    def __init__(self, x_bearer_token: str = "", rsshub_base_url: str = "") -> None:
        self.x_bearer_token = x_bearer_token.strip()
        self.rsshub_base_url = rsshub_base_url.strip().rstrip("/")

    def collect(
        self,
        source: FeedSource,
        max_items: int = 10,
        timeout: int = 20,
    ) -> list[RawAdvisory]:
        handle = str(source.extra.get("handle") or "").lstrip("@").strip()
        if not handle:
            # Fallback: extract handle from https://x.com/<handle>
            handle = source.url.rstrip("/").rsplit("/", 1)[-1].lstrip("@")

        if self.x_bearer_token:
            headers: dict[str, Any] = {"Authorization": f"Bearer {self.x_bearer_token}"}
            user_url = f"https://api.x.com/2/users/by/username/{handle}"
            user_resp = json.loads(http_get_text(user_url, timeout=timeout, headers=headers))
            user_id = (user_resp.get("data") or {}).get("id")
            if not user_id:
                return []
            limit = max(5, min(int(max_items), 20))
            tweets_url = (
                f"https://api.x.com/2/users/{user_id}/tweets"
                f"?exclude=replies&max_results={limit}&tweet.fields=created_at"
            )
            tweets_payload = http_get_text(tweets_url, timeout=timeout, headers=headers)
            return parse_x_api_tweets_json(
                tweets_payload,
                handle=handle,
                source=source,
                max_items=max_items,
            )

        if self.rsshub_base_url:
            bridge_url = f"{self.rsshub_base_url}/twitter/user/{handle}"
            xml_text = http_get_text(bridge_url, timeout=timeout)
            return parse_feed_xml(xml_text, source=source, max_items=max_items)

        logger.debug(
            "Skipping live fetch for X handle @%s (configure X_BEARER_TOKEN or RSSHUB_BASE_URL in .env to enable).",
            handle,
        )
        return []
