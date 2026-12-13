"""End-to-end defensive crypto security intelligence pipeline."""

from __future__ import annotations

import logging
import uuid

from .analyzer import DefensiveAnalyzer
from .collectors import (
    BaseCollector,
    CisaKevCollector,
    DeFiLlamaHacksCollector,
    GitHubAdvisoriesCollector,
    GitHubPullRequestsCollector,
    GitHubReleasesCollector,
    LocalJsonCollector,
    RSSCollector,
    XTimelineCollector,
)
from .config import AgentConfig
from .filter import deduplicate_advisories, is_crypto_security_relevant
from .memory import KnowledgeMemory
from .models import AgentRunSummary, FeedSource, RawAdvisory, utc_now_iso
from .publisher import CommunityPublisher
from .storage import StateStore

logger = logging.getLogger(__name__)


class CryptoSecurityAgent:
    """Orchestrates collect -> filter -> deduplicate -> defensive analyze -> publish."""

    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.store = StateStore(config.db_path)
        self.memory = KnowledgeMemory(config.db_path, knowledge_dir=config.knowledge_dir)
        self.memory.sync_from_directory()
        self.analyzer = DefensiveAnalyzer(config.llm, memory=self.memory)
        self.publisher = CommunityPublisher(config.reports_dir)
        self._collectors: dict[str, BaseCollector] = {
            "rss": RSSCollector(),
            "github_advisories": GitHubAdvisoriesCollector(github_token=config.github_token),
            "github_prs": GitHubPullRequestsCollector(github_token=config.github_token),
            "github_releases": GitHubReleasesCollector(github_token=config.github_token),
            "defillama_hacks": DeFiLlamaHacksCollector(),
            "cisa_kev": CisaKevCollector(github_token=config.github_token),
            "x_timeline": XTimelineCollector(
                x_bearer_token=config.x_bearer_token,
                rsshub_base_url=config.rsshub_base_url,
            ),
            "local_json": LocalJsonCollector(),
        }

    def _get_collector(self, source: FeedSource) -> BaseCollector:
        collector = self._collectors.get(source.kind)
        if collector is None:
            raise ValueError(f"Unsupported feed source kind: {source.kind!r}")
        return collector

    def run_once(
        self,
        force_reanalyze: bool = False,
        limit_new: int | None = None,
    ) -> AgentRunSummary:
        """Execute one full collection, defensive analysis, and publishing cycle."""
        run_id = uuid.uuid4().hex[:12]
        started_at = utc_now_iso()
        collected: list[RawAdvisory] = []
        source_ctx_flags: dict[str, bool] = {}
        errors: list[str] = []
        sources_checked = 0

        for source in self.config.sources:
            if not source.enabled:
                continue
            sources_checked += 1
            source_ctx_flags[source.name] = bool(source.extra.get("require_crypto_context", False))
            try:
                collector = self._get_collector(source)
                items = collector.collect(
                    source=source,
                    max_items=self.config.max_items_per_source,
                    timeout=self.config.http_timeout_seconds,
                )
                logger.info("Collected %d items from %s", len(items), source.name)
                collected.extend(items)
            except Exception as exc:  # noqa: BLE001
                msg = f"[{source.name}] collection failed: {exc}"
                logger.error(msg)
                errors.append(msg)

        unique_items = deduplicate_advisories(collected)
        relevant_items = [
            item
            for item in unique_items
            if is_crypto_security_relevant(
                item,
                self.config.keywords,
                require_crypto_context=source_ctx_flags.get(item.source_name, False),
            )
        ]
        # Prefer newest advisories first when capping initial backfill
        relevant_items.sort(key=lambda x: x.published_at, reverse=True)

        # Always persist newly discovered wallet PRs/Releases into advisories table
        # so the Wallet PR Watchlist in the web UI shows firsthand GitHub PRs immediately,
        # even when LLM analysis is capped by limit_new.
        for item in relevant_items:
            if item.source_kind in ("github_prs", "github_releases"):
                self.store.save_advisory(item)

        new_items: list[RawAdvisory] = []
        existing_brief_fps = {b["fingerprint"] for b in self.store.list_briefs(limit=2000)}
        for item in relevant_items:
            already_done = (
                item.fingerprint in existing_brief_fps
                if item.source_kind in ("github_prs", "github_releases")
                else self.store.has_advisory(item.fingerprint)
            )
            if force_reanalyze or not already_done:
                new_items.append(item)

        if limit_new is not None and limit_new >= 0:
            new_items = new_items[:limit_new]

        reports_generated: list[str] = []
        for item in new_items:
            try:
                self.store.save_advisory(item)
                brief = self.analyzer.analyze(item)
                report_path = self.publisher.publish_brief(brief)
                self.store.save_brief(brief, str(report_path))
                reports_generated.append(str(report_path))
            except Exception as exc:  # noqa: BLE001
                msg = f"[{item.title}] analysis/publish failed: {exc}"
                logger.error(msg)
                errors.append(msg)

        if reports_generated or not (self.config.reports_dir / "INDEX.md").exists():
            self.publisher.update_index(self.store.list_briefs(limit=200))

        summary = AgentRunSummary(
            run_id=run_id,
            started_at=started_at,
            finished_at=utc_now_iso(),
            sources_checked=sources_checked,
            items_collected=len(collected),
            items_relevant=len(relevant_items),
            items_new=len(new_items),
            reports_generated=reports_generated,
            errors=errors,
        )
        self.store.save_run(summary)
        return summary
