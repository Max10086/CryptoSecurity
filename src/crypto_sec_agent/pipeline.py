"""End-to-end defensive crypto security intelligence pipeline."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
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
from .storage import create_storage_backends

logger = logging.getLogger(__name__)


def _analysis_priority_key(item: RawAdvisory) -> tuple[int, str]:
    """Prioritize high-impact security advisories ahead of routine wallet PRs."""
    sev = (item.raw_severity or "").upper()
    if item.source_kind in ("cisa_kev", "defillama_hacks", "github_advisories") or sev == "CRITICAL":
        tier = 4
    elif item.source_kind in ("rss", "x_timeline", "local_json"):
        tier = 3
    elif item.source_kind in ("github_prs", "github_releases") and sev == "HIGH":
        tier = 2
    else:
        tier = 1
    return (tier, item.published_at)


class CryptoSecurityAgent:
    """Orchestrates collect -> filter -> deduplicate -> defensive analyze -> publish."""

    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.store, self.memory = create_storage_backends(config)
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

    def _collect_single_source(self, source: FeedSource) -> tuple[str, list[RawAdvisory], str | None]:
        try:
            collector = self._get_collector(source)
            per_source_limit = int(source.extra.get("max_items") or self.config.max_items_per_source)
            items = collector.collect(
                source=source,
                max_items=per_source_limit,
                timeout=self.config.http_timeout_seconds,
            )
            logger.info("Collected %d items from %s", len(items), source.name)
            return (source.name, items, None)
        except Exception as exc:  # noqa: BLE001
            msg = f"[{source.name}] collection failed: {exc}"
            logger.error(msg)
            return (source.name, [], msg)

    def _save_advisory_fast(self, item: RawAdvisory, *, known_new: bool = False) -> None:
        try:
            self.store.save_advisory(item, known_new=known_new)
        except TypeError:
            self.store.save_advisory(item)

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

        enabled_sources = [s for s in self.config.sources if s.enabled]
        sources_checked = len(enabled_sources)
        for source in enabled_sources:
            source_ctx_flags[source.name] = bool(source.extra.get("require_crypto_context", False))

        # Collect all sources concurrently to cut 54-source fetch time from ~90s to ~6-10s
        if enabled_sources:
            max_workers = min(10, len(enabled_sources))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures = [pool.submit(self._collect_single_source, s) for s in enabled_sources]
                for fut in as_completed(futures):
                    _, items, err = fut.result()
                    if err:
                        errors.append(err)
                    else:
                        collected.extend(items)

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

        # Bulk-load existing fingerprints ONCE to eliminate N+1 Firestore round-trips
        existing_advisory_fps = self.store.list_advisory_fingerprints()
        existing_brief_fps = {b["fingerprint"] for b in self.store.list_briefs(limit=2000)}

        # Persist all newly discovered wallet PRs/Releases concurrently so the
        # Wallet PR Watchlist shows every firsthand security PR immediately.
        new_pr_items = [
            item
            for item in relevant_items
            if item.source_kind in ("github_prs", "github_releases")
            and item.fingerprint not in existing_advisory_fps
        ]
        if new_pr_items:
            with ThreadPoolExecutor(max_workers=min(8, len(new_pr_items))) as pool:
                pr_futs = [
                    pool.submit(self._save_advisory_fast, item, known_new=True)
                    for item in new_pr_items
                ]
                for fut in as_completed(pr_futs):
                    try:
                        fut.result()
                    except Exception as exc:  # noqa: BLE001
                        logger.error("Failed persisting wallet PR: %s", exc)
            existing_advisory_fps.update(item.fingerprint for item in new_pr_items)

        # Rank unanalyzed items by security impact tier first, then newest date
        relevant_items.sort(key=_analysis_priority_key, reverse=True)

        new_items: list[RawAdvisory] = []
        for item in relevant_items:
            already_done = (
                item.fingerprint in existing_brief_fps
                if item.source_kind in ("github_prs", "github_releases")
                else (item.fingerprint in existing_brief_fps or item.fingerprint in existing_advisory_fps)
            )
            if force_reanalyze or not already_done:
                new_items.append(item)

        if limit_new is not None and limit_new >= 0:
            new_items = new_items[:limit_new]

        def _process_one(item: RawAdvisory) -> tuple[str | None, str | None]:
            try:
                is_brand_new = item.fingerprint not in existing_advisory_fps
                if is_brand_new or force_reanalyze:
                    self._save_advisory_fast(item, known_new=is_brand_new)
                brief = self.analyzer.analyze(item)
                report_path = self.publisher.publish_brief(brief)
                self.store.save_brief(brief, str(report_path))
                return (str(report_path), None)
            except Exception as exc:  # noqa: BLE001
                msg = f"[{item.title}] analysis/publish failed: {exc}"
                logger.error(msg)
                return (None, msg)

        reports_generated: list[str] = []
        if new_items:
            llm_workers = 4 if self.config.llm.is_configured else 1
            with ThreadPoolExecutor(max_workers=min(llm_workers, len(new_items))) as pool:
                futs = [pool.submit(_process_one, item) for item in new_items]
                for fut in as_completed(futs):
                    rep, err = fut.result()
                    if err:
                        errors.append(err)
                    elif rep:
                        reports_generated.append(rep)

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
