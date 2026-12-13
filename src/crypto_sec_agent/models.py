"""Core data models for the defensive crypto security intelligence agent."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
from typing import Any


VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass(frozen=True)
class FeedSource:
    """Configuration for a single public security intelligence feed."""

    name: str
    kind: str  # "rss", "github_advisories", "local_json"
    url: str
    enabled: bool = True
    tags: tuple[str, ...] = ()
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class RawAdvisory:
    """A raw public security disclosure or advisory fetched from an upstream source."""

    source_name: str
    source_kind: str
    title: str
    url: str
    published_at: str
    summary: str
    content: str = ""
    tags: list[str] = field(default_factory=list)
    external_id: str = ""
    raw_severity: str = ""

    @property
    def fingerprint(self) -> str:
        """Stable deduplication key derived from canonical URL or source + title."""
        basis = self.url.strip().lower() or f"{self.source_name}:{self.title.strip().lower()}"
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:24]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["fingerprint"] = self.fingerprint
        return data


@dataclass
class SecurityBrief:
    """Structured defensive security analysis & community briefing."""

    fingerprint: str
    title: str
    incident_date: str
    severity: str
    category: str
    affected_scope: list[str]
    patch_status: str
    timeline: list[str]
    root_cause_summary: str
    impact_summary: str
    self_check_steps: list[str]
    remediation_steps: list[str]
    official_references: list[str]
    community_tldr: str
    source_name: str
    analyzed_at: str = field(default_factory=utc_now_iso)
    analyzer_mode: str = "heuristic"  # "llm" or "heuristic"
    recalled_memories: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        normalized = self.severity.upper().strip()
        self.severity = normalized if normalized in VALID_SEVERITIES else "MEDIUM"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AgentRunSummary:
    """Metrics produced by a single pipeline run."""

    run_id: str
    started_at: str
    finished_at: str
    sources_checked: int
    items_collected: int
    items_relevant: int
    items_new: int
    reports_generated: list[str]
    errors: list[str] = field(default_factory=list)
