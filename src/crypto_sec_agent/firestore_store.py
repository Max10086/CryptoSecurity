"""Zero-dependency Google Cloud Firestore REST API v1 storage backend.

Works seamlessly on Google Cloud Run using the built-in Metadata Server OAuth2
token (no extra pip dependencies or JSON key files required), and also supports
local testing via `FIRESTORE_ACCESS_TOKEN` or the Firestore Emulator
(`FIRESTORE_EMULATOR_HOST`).
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .memory import KnowledgeRecord, _extract_tokens
from .models import AgentRunSummary, RawAdvisory, SecurityBrief, utc_now_iso

logger = logging.getLogger(__name__)

METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/"
    "instance/service-accounts/default/token"
)
METADATA_PROJECT_URL = (
    "http://metadata.google.internal/computeMetadata/v1/project/project-id"
)
USER_AGENT = "CryptoSecIntelAgent/0.1 (+firestore-rest-v1)"


# ---------------------------------------------------------------------------
# Firestore typed-value codec
# ---------------------------------------------------------------------------

def to_firestore_value(value: Any) -> dict[str, Any]:
    """Encode a Python value into a Firestore REST API v1 Value object."""
    if value is None:
        return {"nullValue": None}
    if isinstance(value, bool):
        return {"booleanValue": value}
    if isinstance(value, int):
        return {"integerValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, (list, tuple)):
        return {"arrayValue": {"values": [to_firestore_value(v) for v in value]}}
    if isinstance(value, dict):
        return {
            "mapValue": {
                "fields": {str(k): to_firestore_value(v) for k, v in value.items()}
            }
        }
    return {"stringValue": str(value)}


def from_firestore_value(fs_val: dict[str, Any]) -> Any:
    """Decode a Firestore REST API v1 Value object into a plain Python value."""
    if not isinstance(fs_val, dict):
        return None
    if "nullValue" in fs_val:
        return None
    if "booleanValue" in fs_val:
        return bool(fs_val["booleanValue"])
    if "integerValue" in fs_val:
        return int(fs_val["integerValue"])
    if "doubleValue" in fs_val:
        return float(fs_val["doubleValue"])
    if "stringValue" in fs_val:
        return str(fs_val["stringValue"])
    if "timestampValue" in fs_val:
        return str(fs_val["timestampValue"])
    if "arrayValue" in fs_val:
        arr = fs_val["arrayValue"] or {}
        return [from_firestore_value(v) for v in (arr.get("values") or [])]
    if "mapValue" in fs_val:
        mp = fs_val["mapValue"] or {}
        fields = mp.get("fields") or {}
        return {k: from_firestore_value(v) for k, v in fields.items()}
    return None


def encode_fields(doc: dict[str, Any]) -> dict[str, Any]:
    return {"fields": {str(k): to_firestore_value(v) for k, v in doc.items()}}


def decode_document(raw_doc: dict[str, Any]) -> dict[str, Any]:
    fields = raw_doc.get("fields") or {}
    return {k: from_firestore_value(v) for k, v in fields.items()}


def _safe_doc_id(raw_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_\-.]", "_", raw_id.strip())
    return cleaned[:200] or "doc"


# ---------------------------------------------------------------------------
# Minimal Firestore REST v1 Client
# ---------------------------------------------------------------------------

class FirestoreRestClient:
    """Lightweight stdlib HTTP client for Firestore REST API v1."""

    def __init__(
        self,
        project_id: str = "",
        database_id: str = "(default)",
        access_token: str = "",
        emulator_host: str = "",
        timeout: int = 20,
    ) -> None:
        self.database_id = (database_id or "(default)").strip()
        self.emulator_host = (emulator_host or os.getenv("FIRESTORE_EMULATOR_HOST", "")).strip()
        self.timeout = timeout
        self._static_token = access_token.strip()
        self._cached_token = ""
        self._token_expires_at = 0.0
        self.project_id = project_id.strip() or self._discover_project_id()

    @property
    def base_documents_url(self) -> str:
        if not self.project_id:
            self.project_id = self._discover_project_id()
        if not self.project_id:
            raise ValueError(
                "Firestore project_id is required. Set FIRESTORE_PROJECT_ID or GOOGLE_CLOUD_PROJECT."
            )
        db_encoded = urllib.parse.quote(self.database_id, safe="()")
        if self.emulator_host:
            scheme = "http" if not self.emulator_host.startswith(("http://", "https://")) else ""
            host = f"{scheme}://{self.emulator_host}" if scheme else self.emulator_host
            return f"{host.rstrip('/')}/v1/projects/{self.project_id}/databases/{db_encoded}/documents"
        return (
            f"https://firestore.googleapis.com/v1/projects/{self.project_id}"
            f"/databases/{db_encoded}/documents"
        )

    def _discover_project_id(self) -> str:
        env_proj = os.getenv("FIRESTORE_PROJECT_ID") or os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCP_PROJECT")
        if env_proj:
            return env_proj.strip()
        try:
            req = urllib.request.Request(
                METADATA_PROJECT_URL,
                headers={"Metadata-Flavor": "Google", "User-Agent": USER_AGENT},
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.read().decode("utf-8").strip()
        except Exception:  # noqa: BLE001
            return ""

    def _get_access_token(self) -> str:
        if self.emulator_host:
            return "owner"
        if self._static_token:
            return self._static_token
        now = time.time()
        if self._cached_token and now < self._token_expires_at:
            return self._cached_token
        req = urllib.request.Request(
            METADATA_TOKEN_URL,
            headers={"Metadata-Flavor": "Google", "User-Agent": USER_AGENT},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        token = str(data.get("access_token") or "")
        expires_in = int(data.get("expires_in") or 300)
        if not token:
            raise RuntimeError("Metadata server did not return an access_token for Firestore.")
        self._cached_token = token
        self._token_expires_at = now + max(30, expires_in - 60)
        return token

    def _request_json(
        self,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        headers = {
            "Authorization": f"Bearer {self._get_access_token()}",
            "User-Agent": USER_AGENT,
        }
        data_bytes = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            if err.code == 404 and method == "GET":
                return None
            detail = err.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"Firestore HTTP {err.code} on {method} {url}: {detail}") from err

    def get_doc(self, collection: str, doc_id: str) -> dict[str, Any] | None:
        col = urllib.parse.quote(collection, safe="")
        did = urllib.parse.quote(_safe_doc_id(doc_id), safe="")
        raw = self._request_json("GET", f"{self.base_documents_url}/{col}/{did}")
        return decode_document(raw) if raw is not None else None

    def set_doc(self, collection: str, doc_id: str, doc: dict[str, Any]) -> None:
        col = urllib.parse.quote(collection, safe="")
        did = urllib.parse.quote(_safe_doc_id(doc_id), safe="")
        self._request_json(
            "PATCH",
            f"{self.base_documents_url}/{col}/{did}",
            payload=encode_fields(doc),
        )

    def list_docs(self, collection: str, max_docs: int = 500) -> list[dict[str, Any]]:
        col = urllib.parse.quote(collection, safe="")
        results: list[dict[str, Any]] = []
        page_token = ""
        while len(results) < max_docs:
            page_size = min(300, max_docs - len(results))
            qs = f"pageSize={page_size}"
            if page_token:
                qs += f"&pageToken={urllib.parse.quote(page_token, safe='')}"
            resp = self._request_json("GET", f"{self.base_documents_url}/{col}?{qs}")
            if not resp:
                break
            docs = resp.get("documents") or []
            for raw_doc in docs:
                results.append(decode_document(raw_doc))
            page_token = str(resp.get("nextPageToken") or "")
            if not page_token or not docs:
                break
        return results


# ---------------------------------------------------------------------------
# Firestore StateStore (drop-in replacement for SQLite StateStore)
# ---------------------------------------------------------------------------

class FirestoreStateStore:
    """Drop-in Firestore persistence backend implementing the StateStore interface."""

    backend_name = "firestore"

    def __init__(
        self,
        client: FirestoreRestClient,
        collection_prefix: str = "crypto_sec_",
    ) -> None:
        self.client = client
        self.prefix = collection_prefix
        self.advisories_col = f"{self.prefix}advisories"
        self.briefs_col = f"{self.prefix}briefs"
        self.runs_col = f"{self.prefix}runs"

    @property
    def description(self) -> str:
        return f"Google Cloud Firestore ({self.client.project_id}/{self.client.database_id})"

    def has_advisory(self, fingerprint: str) -> bool:
        return self.client.get_doc(self.advisories_col, fingerprint) is not None

    def list_advisory_fingerprints(self) -> set[str]:
        docs = self.client.list_docs(self.advisories_col, max_docs=2000)
        return {str(d.get("fingerprint") or "") for d in docs if d.get("fingerprint")}

    def get_advisory(self, fingerprint: str) -> RawAdvisory | None:
        doc = self.client.get_doc(self.advisories_col, fingerprint)
        if not doc:
            return None
        raw = json.loads(doc["raw_json"]) if isinstance(doc.get("raw_json"), str) else (doc.get("raw") or doc)
        return RawAdvisory(
            source_name=raw["source_name"],
            source_kind=raw["source_kind"],
            title=raw["title"],
            url=raw["url"],
            published_at=raw["published_at"],
            summary=raw.get("summary", ""),
            content=raw.get("content", ""),
            tags=list(raw.get("tags") or []),
            external_id=raw.get("external_id", ""),
            raw_severity=raw.get("raw_severity", ""),
        )

    def save_advisory(self, advisory: RawAdvisory, *, known_new: bool = False) -> None:
        if known_new:
            first_seen = utc_now_iso()
        else:
            existing = self.client.get_doc(self.advisories_col, advisory.fingerprint)
            first_seen = (existing or {}).get("first_seen_at") or utc_now_iso()
        self.client.set_doc(
            self.advisories_col,
            advisory.fingerprint,
            {
                "fingerprint": advisory.fingerprint,
                "source_name": advisory.source_name,
                "source_kind": advisory.source_kind,
                "title": advisory.title,
                "url": advisory.url,
                "published_at": advisory.published_at,
                "first_seen_at": first_seen,
                "raw_json": json.dumps(advisory.to_dict(), ensure_ascii=False),
            },
        )

    def save_brief(self, brief: SecurityBrief, report_path: str) -> None:
        self.client.set_doc(
            self.briefs_col,
            brief.fingerprint,
            {
                "fingerprint": brief.fingerprint,
                "title": brief.title,
                "incident_date": brief.incident_date,
                "severity": brief.severity,
                "category": brief.category,
                "report_path": report_path,
                "analyzed_at": brief.analyzed_at,
                "brief_json": json.dumps(brief.to_dict(), ensure_ascii=False),
            },
        )

    def save_run(self, summary: AgentRunSummary) -> None:
        self.client.set_doc(
            self.runs_col,
            summary.run_id,
            {
                "run_id": summary.run_id,
                "started_at": summary.started_at,
                "finished_at": summary.finished_at,
                "sources_checked": summary.sources_checked,
                "items_collected": summary.items_collected,
                "items_relevant": summary.items_relevant,
                "items_new": summary.items_new,
                "reports_json": json.dumps(summary.reports_generated, ensure_ascii=False),
                "errors_json": json.dumps(summary.errors, ensure_ascii=False),
            },
        )

    def list_advisories(
        self,
        source_kinds: tuple[str, ...] | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        docs = self.client.list_docs(self.advisories_col, max_docs=max(500, limit * 2))
        brief_fps = {
            str(d.get("fingerprint") or "")
            for d in self.client.list_docs(self.briefs_col, max_docs=500)
        }
        kind_set = set(source_kinds) if source_kinds else None
        filtered: list[dict[str, Any]] = []
        for doc in docs:
            if kind_set and doc.get("source_kind") not in kind_set:
                continue
            raw_json = doc.get("raw_json")
            raw_obj = json.loads(raw_json) if isinstance(raw_json, str) else {}
            fp = str(doc.get("fingerprint") or "")
            filtered.append(
                {
                    "fingerprint": fp,
                    "source_name": str(doc.get("source_name") or ""),
                    "source_kind": str(doc.get("source_kind") or ""),
                    "title": str(doc.get("title") or ""),
                    "url": str(doc.get("url") or ""),
                    "published_at": str(doc.get("published_at") or ""),
                    "first_seen_at": str(doc.get("first_seen_at") or ""),
                    "raw": raw_obj,
                    "has_brief": fp in brief_fps,
                }
            )
        filtered.sort(
            key=lambda x: (x["published_at"], x["first_seen_at"]),
            reverse=True,
        )
        return filtered[:limit]

    def list_briefs(self, limit: int = 50) -> list[dict[str, Any]]:
        docs = self.client.list_docs(self.briefs_col, max_docs=max(500, limit * 2))
        results: list[dict[str, Any]] = []
        for doc in docs:
            brief_json = doc.get("brief_json")
            brief_obj = json.loads(brief_json) if isinstance(brief_json, str) else {}
            results.append(
                {
                    "fingerprint": str(doc.get("fingerprint") or ""),
                    "title": str(doc.get("title") or ""),
                    "incident_date": str(doc.get("incident_date") or ""),
                    "severity": str(doc.get("severity") or "MEDIUM"),
                    "category": str(doc.get("category") or ""),
                    "report_path": str(doc.get("report_path") or ""),
                    "analyzed_at": str(doc.get("analyzed_at") or ""),
                    "brief": brief_obj,
                }
            )
        results.sort(
            key=lambda x: (x["incident_date"], x["analyzed_at"]),
            reverse=True,
        )
        return results[:limit]

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        docs = self.client.list_docs(self.runs_col, max_docs=max(100, limit * 2))
        results: list[dict[str, Any]] = []
        for doc in docs:
            reports_json = doc.get("reports_json")
            errors_json = doc.get("errors_json")
            results.append(
                {
                    "run_id": str(doc.get("run_id") or ""),
                    "started_at": str(doc.get("started_at") or ""),
                    "finished_at": str(doc.get("finished_at") or ""),
                    "sources_checked": int(doc.get("sources_checked") or 0),
                    "items_collected": int(doc.get("items_collected") or 0),
                    "items_relevant": int(doc.get("items_relevant") or 0),
                    "items_new": int(doc.get("items_new") or 0),
                    "reports_generated": json.loads(reports_json) if isinstance(reports_json, str) else [],
                    "errors": json.loads(errors_json) if isinstance(errors_json, str) else [],
                }
            )
        results.sort(key=lambda x: x["started_at"], reverse=True)
        return results[:limit]


# ---------------------------------------------------------------------------
# Firestore KnowledgeMemory (drop-in replacement for SQLite KnowledgeMemory)
# ---------------------------------------------------------------------------

class FirestoreKnowledgeMemory:
    """Long-term security knowledge memory backed by Google Cloud Firestore."""

    def __init__(
        self,
        client: FirestoreRestClient,
        knowledge_dir: Path = Path("knowledge/cases"),
        collection_prefix: str = "crypto_sec_",
    ) -> None:
        self.client = client
        self.knowledge_dir = knowledge_dir
        self.memories_col = f"{collection_prefix}memories"
        self._seeded_from_dir = False

    def upsert(self, record: KnowledgeRecord, write_file: bool = False) -> KnowledgeRecord:
        record.updated_at = utc_now_iso()
        self.client.set_doc(
            self.memories_col,
            record.memory_id,
            {
                "memory_id": record.memory_id,
                "title": record.title,
                "incident_date": record.incident_date,
                "category": record.category,
                "severity": record.severity,
                "tags_json": json.dumps(record.tags, ensure_ascii=False),
                "summary": record.summary,
                "root_cause_pattern": record.root_cause_pattern,
                "risk_boundaries": record.risk_boundaries,
                "engineering_defense": record.engineering_defense,
                "reusable_lessons_json": json.dumps(record.reusable_lessons, ensure_ascii=False),
                "official_sources_json": json.dumps(record.official_sources, ensure_ascii=False),
                "updated_at": record.updated_at,
            },
        )
        if write_file:
            self.knowledge_dir.mkdir(parents=True, exist_ok=True)
            safe_id = re.sub(r"[^a-zA-Z0-9_\-]+", "_", record.memory_id).strip("_") or "case"
            target = (self.knowledge_dir / f"{safe_id}.json").resolve()
            if self.knowledge_dir.resolve() not in target.parents:
                raise ValueError(f"Unsafe memory file path: {target}")
            target.write_text(
                json.dumps(record.to_dict(), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        return record

    def sync_from_directory(self, force: bool = False) -> int:
        """Seed bundled knowledge/cases/*.json into Firestore (skips redundant writes once synced)."""
        if self._seeded_from_dir and not force:
            return 0
        if not self.knowledge_dir.exists():
            self._seeded_from_dir = True
            return 0
        existing_ids = {rec.memory_id for rec in self.list_all()} if not force else set()
        count = 0
        for file_path in sorted(self.knowledge_dir.glob("*.json")):
            data = json.loads(file_path.read_text(encoding="utf-8"))
            record = KnowledgeRecord.from_dict(data)
            if force or record.memory_id not in existing_ids:
                self.upsert(record, write_file=False)
                count += 1
        self._seeded_from_dir = True
        return count

    @staticmethod
    def _doc_to_record(doc: dict[str, Any]) -> KnowledgeRecord:
        return KnowledgeRecord(
            memory_id=str(doc["memory_id"]),
            title=str(doc.get("title") or ""),
            incident_date=str(doc.get("incident_date") or ""),
            category=str(doc.get("category") or "基础设施"),
            severity=str(doc.get("severity") or "HIGH"),
            tags=json.loads(doc["tags_json"]) if isinstance(doc.get("tags_json"), str) else list(doc.get("tags") or []),
            summary=str(doc.get("summary") or ""),
            root_cause_pattern=str(doc.get("root_cause_pattern") or ""),
            risk_boundaries=str(doc.get("risk_boundaries") or ""),
            engineering_defense=str(doc.get("engineering_defense") or ""),
            reusable_lessons=(
                json.loads(doc["reusable_lessons_json"])
                if isinstance(doc.get("reusable_lessons_json"), str)
                else list(doc.get("reusable_lessons") or [])
            ),
            official_sources=(
                json.loads(doc["official_sources_json"])
                if isinstance(doc.get("official_sources_json"), str)
                else list(doc.get("official_sources") or [])
            ),
            updated_at=str(doc.get("updated_at") or utc_now_iso()),
        )

    def list_all(self) -> list[KnowledgeRecord]:
        docs = self.client.list_docs(self.memories_col, max_docs=300)
        records = [self._doc_to_record(d) for d in docs if d.get("memory_id")]
        records.sort(key=lambda r: (r.incident_date, r.updated_at), reverse=True)
        return records

    def get(self, memory_id: str) -> KnowledgeRecord | None:
        doc = self.client.get_doc(self.memories_col, memory_id)
        return self._doc_to_record(doc) if doc and doc.get("memory_id") else None

    def search(self, query: str, top_k: int = 5) -> list[tuple[KnowledgeRecord, float]]:
        q_tokens = _extract_tokens(query)
        records = self.list_all()
        if not q_tokens:
            return [(rec, 1.0) for rec in records[:top_k]]

        scored: list[tuple[KnowledgeRecord, float]] = []
        for rec in records:
            tag_tokens = _extract_tokens(" ".join(rec.tags) + " " + rec.category + " " + rec.title)
            body_tokens = _extract_tokens(
                " ".join(
                    [
                        rec.summary,
                        rec.root_cause_pattern,
                        rec.risk_boundaries,
                        rec.engineering_defense,
                        " ".join(rec.reusable_lessons),
                    ]
                )
            )
            score = len(q_tokens & tag_tokens) * 2.5 + len(q_tokens & body_tokens) * 1.0
            if score >= 3.0:
                scored.append((rec, score))

        scored.sort(key=lambda pair: (pair[1], pair[0].incident_date), reverse=True)
        return scored[:top_k]

    def recall_for_advisory(self, advisory: RawAdvisory, top_k: int = 3) -> list[KnowledgeRecord]:
        query = " ".join(
            [
                advisory.title,
                advisory.summary,
                advisory.content[:1200],
                " ".join(advisory.tags),
            ]
        )
        return [rec for rec, _ in self.search(query, top_k=top_k)]
