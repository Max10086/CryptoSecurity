"""Local JSON advisory collector for offline demos, manual inputs, and testing."""

from __future__ import annotations

import json
from pathlib import Path

from ..models import FeedSource, RawAdvisory, utc_now_iso
from .base import BaseCollector


class LocalJsonCollector(BaseCollector):
    """Load public advisory records from a local JSON file."""

    def collect(
        self,
        source: FeedSource,
        max_items: int = 20,
        timeout: int = 20,
    ) -> list[RawAdvisory]:
        del timeout  # unused for local files
        file_path = Path(source.url)
        data = json.loads(file_path.read_text(encoding="utf-8"))
        entries = data.get("advisories", data if isinstance(data, list) else [])

        advisories: list[RawAdvisory] = []
        for entry in entries[:max_items]:
            advisories.append(
                RawAdvisory(
                    source_name=str(entry.get("source_name") or source.name),
                    source_kind=source.kind,
                    title=str(entry["title"]),
                    url=str(entry.get("url") or ""),
                    published_at=str(entry.get("published_at") or utc_now_iso()[:10]),
                    summary=str(entry.get("summary") or ""),
                    content=str(entry.get("content") or entry.get("summary") or ""),
                    tags=sorted(set(list(source.tags) + [str(t) for t in entry.get("tags", [])])),
                    external_id=str(entry.get("external_id") or ""),
                    raw_severity=str(entry.get("severity") or ""),
                )
            )
        return advisories
