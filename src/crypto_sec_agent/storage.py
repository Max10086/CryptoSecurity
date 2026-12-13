"""SQLite storage for deduplication, historical briefs, and run auditing."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any

from .models import AgentRunSummary, RawAdvisory, SecurityBrief, utc_now_iso


class StateStore:
    """Lightweight SQLite persistence layer."""

    backend_name = "sqlite"

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def description(self) -> str:
        return f"本地 SQLite ({self.db_path})"

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS advisories (
                    fingerprint TEXT PRIMARY KEY,
                    source_name TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    title TEXT NOT NULL,
                    url TEXT NOT NULL,
                    published_at TEXT NOT NULL,
                    first_seen_at TEXT NOT NULL,
                    raw_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS briefs (
                    fingerprint TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    incident_date TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    report_path TEXT NOT NULL,
                    analyzed_at TEXT NOT NULL,
                    brief_json TEXT NOT NULL,
                    FOREIGN KEY (fingerprint) REFERENCES advisories(fingerprint)
                );

                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    finished_at TEXT NOT NULL,
                    sources_checked INTEGER NOT NULL,
                    items_collected INTEGER NOT NULL,
                    items_relevant INTEGER NOT NULL,
                    items_new INTEGER NOT NULL,
                    reports_json TEXT NOT NULL,
                    errors_json TEXT NOT NULL
                );
                """
            )

    def has_advisory(self, fingerprint: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM advisories WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            return row is not None

    def list_advisory_fingerprints(self) -> set[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT fingerprint FROM advisories").fetchall()
        return {str(r["fingerprint"]) for r in rows}

    def get_advisory(self, fingerprint: str) -> RawAdvisory | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT raw_json FROM advisories WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
        if row is None:
            return None
        data = json.loads(row["raw_json"])
        return RawAdvisory(
            source_name=data["source_name"],
            source_kind=data["source_kind"],
            title=data["title"],
            url=data["url"],
            published_at=data["published_at"],
            summary=data.get("summary", ""),
            content=data.get("content", ""),
            tags=list(data.get("tags") or []),
            external_id=data.get("external_id", ""),
            raw_severity=data.get("raw_severity", ""),
        )

    def save_advisory(self, advisory: RawAdvisory) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO advisories (
                    fingerprint, source_name, source_kind, title, url,
                    published_at, first_seen_at, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    title = excluded.title,
                    published_at = excluded.published_at,
                    raw_json = excluded.raw_json
                """,
                (
                    advisory.fingerprint,
                    advisory.source_name,
                    advisory.source_kind,
                    advisory.title,
                    advisory.url,
                    advisory.published_at,
                    utc_now_iso(),
                    json.dumps(advisory.to_dict(), ensure_ascii=False),
                ),
            )

    def save_brief(self, brief: SecurityBrief, report_path: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO briefs (
                    fingerprint, title, incident_date, severity, category,
                    report_path, analyzed_at, brief_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    brief.fingerprint,
                    brief.title,
                    brief.incident_date,
                    brief.severity,
                    brief.category,
                    report_path,
                    brief.analyzed_at,
                    json.dumps(brief.to_dict(), ensure_ascii=False),
                ),
            )

    def save_run(self, summary: AgentRunSummary) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (
                    run_id, started_at, finished_at, sources_checked,
                    items_collected, items_relevant, items_new,
                    reports_json, errors_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    summary.run_id,
                    summary.started_at,
                    summary.finished_at,
                    summary.sources_checked,
                    summary.items_collected,
                    summary.items_relevant,
                    summary.items_new,
                    json.dumps(summary.reports_generated, ensure_ascii=False),
                    json.dumps(summary.errors, ensure_ascii=False),
                ),
            )

    def list_advisories(
        self,
        source_kinds: tuple[str, ...] | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if source_kinds:
                placeholders = ",".join("?" for _ in source_kinds)
                rows = conn.execute(
                    f"""
                    SELECT a.fingerprint, a.source_name, a.source_kind, a.title,
                           a.url, a.published_at, a.first_seen_at, a.raw_json,
                           CASE WHEN b.fingerprint IS NOT NULL THEN 1 ELSE 0 END AS has_brief
                    FROM advisories a
                    LEFT JOIN briefs b ON a.fingerprint = b.fingerprint
                    WHERE a.source_kind IN ({placeholders})
                    ORDER BY a.published_at DESC, a.first_seen_at DESC
                    LIMIT ?
                    """,
                    (*source_kinds, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT a.fingerprint, a.source_name, a.source_kind, a.title,
                           a.url, a.published_at, a.first_seen_at, a.raw_json,
                           CASE WHEN b.fingerprint IS NOT NULL THEN 1 ELSE 0 END AS has_brief
                    FROM advisories a
                    LEFT JOIN briefs b ON a.fingerprint = b.fingerprint
                    ORDER BY a.published_at DESC, a.first_seen_at DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["raw"] = json.loads(item.pop("raw_json"))
            item["has_brief"] = bool(item["has_brief"])
            results.append(item)
        return results

    def list_briefs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT fingerprint, title, incident_date, severity, category,
                       report_path, analyzed_at, brief_json
                FROM briefs
                ORDER BY incident_date DESC, analyzed_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["brief"] = json.loads(item.pop("brief_json"))
            results.append(item)
        return results

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, started_at, finished_at, sources_checked,
                       items_collected, items_relevant, items_new,
                       reports_json, errors_json
                FROM runs
                ORDER BY started_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["reports_generated"] = json.loads(item.pop("reports_json"))
            item["errors"] = json.loads(item.pop("errors_json"))
            results.append(item)
        return results


def create_storage_backends(config: Any) -> tuple[Any, Any]:
    """Instantiate (state_store, knowledge_memory) for sqlite or Google Cloud Firestore."""
    from .memory import KnowledgeMemory

    if getattr(config, "storage_backend", "sqlite") == "firestore":
        from .firestore_store import (
            FirestoreKnowledgeMemory,
            FirestoreRestClient,
            FirestoreStateStore,
        )

        client = FirestoreRestClient(
            project_id=getattr(config, "firestore_project_id", ""),
            database_id=getattr(config, "firestore_database_id", "(default)"),
            access_token=getattr(config, "firestore_access_token", ""),
            timeout=getattr(config, "http_timeout_seconds", 20),
        )
        prefix = getattr(config, "firestore_collection_prefix", "crypto_sec_")
        store = FirestoreStateStore(client=client, collection_prefix=prefix)
        memory = FirestoreKnowledgeMemory(
            client=client,
            knowledge_dir=config.knowledge_dir,
            collection_prefix=prefix,
        )
        return store, memory

    store = StateStore(config.db_path)
    memory = KnowledgeMemory(config.db_path, knowledge_dir=config.knowledge_dir)
    return store, memory
