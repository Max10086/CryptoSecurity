"""Base collector interface and safe HTTP utilities."""

from __future__ import annotations

from abc import ABC, abstractmethod
from html.parser import HTMLParser
import urllib.parse
import urllib.request

from ..models import FeedSource, RawAdvisory


USER_AGENT = "CryptoSecIntelAgent/0.1 (+defensive-advisory-tracker)"


def validate_http_url(url: str) -> str:
    """Ensure remote fetch URLs use only http/https schemes."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported or invalid remote URL: {url!r}")
    return url.strip()


class _HTMLTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._parts: list[str] = []

    def handle_data(self, data: str) -> None:
        text = data.strip()
        if text:
            self._parts.append(text)

    def get_text(self) -> str:
        return " ".join(self._parts)


def strip_html(raw_html: str) -> str:
    """Convert simple HTML snippets from RSS/Atom feeds into clean plain text."""
    if not raw_html:
        return ""
    parser = _HTMLTextExtractor()
    parser.feed(raw_html)
    return " ".join(parser.get_text().split())


def http_get_text(
    url: str,
    timeout: int = 20,
    headers: dict[str, str] | None = None,
) -> str:
    """Fetch remote text content safely with explicit scheme validation."""
    safe_url = validate_http_url(url)
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(safe_url, headers=req_headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.read().decode(charset, errors="replace")


class BaseCollector(ABC):
    """Abstract base class for public security intelligence collectors."""

    @abstractmethod
    def collect(
        self,
        source: FeedSource,
        max_items: int = 20,
        timeout: int = 20,
    ) -> list[RawAdvisory]:
        """Collect public security advisories from the configured source."""
