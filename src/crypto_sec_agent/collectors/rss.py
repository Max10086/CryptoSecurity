"""RSS 2.0 and Atom feed collector built on Python's standard library."""

from __future__ import annotations

from email.utils import parsedate_to_datetime
import xml.etree.ElementTree as ET

from ..models import FeedSource, RawAdvisory, utc_now_iso
from .base import BaseCollector, http_get_text, strip_html


def _normalize_date(raw_date: str) -> str:
    text = raw_date.strip()
    if not text:
        return utc_now_iso()[:10]
    try:
        dt = parsedate_to_datetime(text)
        return dt.date().isoformat()
    except (TypeError, ValueError):
        pass
    # ISO 8601 fallback (e.g., 2026-12-11T10:00:00Z)
    if len(text) >= 10 and text[4] == "-" and text[7] == "-":
        return text[:10]
    return utc_now_iso()[:10]


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _child_text(elem: ET.Element, *names: str) -> str:
    target = {n.lower() for n in names}
    for child in elem:
        if _local_name(child.tag) in target and child.text:
            return child.text.strip()
    return ""


def parse_feed_xml(xml_text: str, source: FeedSource, max_items: int = 20) -> list[RawAdvisory]:
    """Parse RSS 2.0 or Atom XML text into RawAdvisory objects."""
    root = ET.fromstring(xml_text)
    root_name = _local_name(root.tag)
    items: list[RawAdvisory] = []

    if root_name == "feed":
        # Atom feed
        for entry in root:
            if _local_name(entry.tag) != "entry":
                continue
            title = _child_text(entry, "title")
            link = ""
            for child in entry:
                if _local_name(child.tag) == "link":
                    href = child.attrib.get("href", "").strip()
                    rel = child.attrib.get("rel", "alternate")
                    if href and (rel == "alternate" or not link):
                        link = href
            published = _normalize_date(_child_text(entry, "published", "updated"))
            summary = strip_html(_child_text(entry, "summary"))
            content = strip_html(_child_text(entry, "content"))
            external_id = _child_text(entry, "id")
            if not title:
                continue
            items.append(
                RawAdvisory(
                    source_name=source.name,
                    source_kind=source.kind,
                    title=title,
                    url=link,
                    published_at=published,
                    summary=summary or content[:400],
                    content=content or summary,
                    tags=list(source.tags),
                    external_id=external_id,
                )
            )
            if len(items) >= max_items:
                break
        return items

    # RSS 2.0 / RDF
    channel = None
    for child in root:
        if _local_name(child.tag) == "channel":
            channel = child
            break
    container = channel if channel is not None else root
    for item in container:
        if _local_name(item.tag) != "item":
            continue
        title = _child_text(item, "title")
        link = _child_text(item, "link")
        published = _normalize_date(_child_text(item, "pubdate", "date"))
        description = strip_html(_child_text(item, "description"))
        encoded = strip_html(_child_text(item, "encoded", "content"))
        guid = _child_text(item, "guid")
        categories = [
            child.text.strip()
            for child in item
            if _local_name(child.tag) == "category" and child.text and child.text.strip()
        ]
        if not title:
            continue
        items.append(
            RawAdvisory(
                source_name=source.name,
                source_kind=source.kind,
                title=title,
                url=link,
                published_at=published,
                summary=description or encoded[:400],
                content=encoded or description,
                tags=sorted(set(list(source.tags) + categories)),
                external_id=guid,
            )
        )
        if len(items) >= max_items:
            break

    return items


class RSSCollector(BaseCollector):
    """Collect public advisories from RSS 2.0 / Atom feeds."""

    def collect(
        self,
        source: FeedSource,
        max_items: int = 20,
        timeout: int = 20,
    ) -> list[RawAdvisory]:
        xml_text = http_get_text(source.url, timeout=timeout)
        return parse_feed_xml(xml_text, source=source, max_items=max_items)
