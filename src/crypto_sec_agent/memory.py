"""Long-term defensive security knowledge memory & recall engine.

Stores curated post-mortems, cryptographic failure patterns, quantitative risk
boundaries, and incident-response engineering playbooks in both versioned JSON
files (`knowledge/cases/*.json`) and SQLite (`knowledge_memory` table), and
automatically recalls relevant precedents during new advisory analysis.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

from .models import RawAdvisory, utc_now_iso


@dataclass
class KnowledgeRecord:
    """A durable defensive security case / lesson stored in long-term agent memory."""

    memory_id: str
    title: str
    incident_date: str
    category: str
    severity: str
    tags: list[str]
    summary: str
    root_cause_pattern: str
    risk_boundaries: str
    engineering_defense: str
    reusable_lessons: list[str]
    official_sources: list[str] = field(default_factory=list)
    updated_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "KnowledgeRecord":
        return cls(
            memory_id=str(data["memory_id"]),
            title=str(data["title"]),
            incident_date=str(data.get("incident_date") or ""),
            category=str(data.get("category") or "基础设施"),
            severity=str(data.get("severity") or "HIGH").upper(),
            tags=[str(t) for t in data.get("tags", [])],
            summary=str(data.get("summary") or ""),
            root_cause_pattern=str(data.get("root_cause_pattern") or ""),
            risk_boundaries=str(data.get("risk_boundaries") or ""),
            engineering_defense=str(data.get("engineering_defense") or ""),
            reusable_lessons=[str(x) for x in data.get("reusable_lessons", [])],
            official_sources=[str(u) for u in data.get("official_sources", [])],
            updated_at=str(data.get("updated_at") or utc_now_iso()),
        )

    def format_for_prompt(self) -> str:
        """Compact defensive summary injected into analyzer prompt as historical memory."""
        lessons_txt = "\n".join(f"  - {item}" for item in self.reusable_lessons[:5])
        return (
            f"[记忆案例 {self.memory_id}] {self.title} ({self.incident_date}, {self.severity}, {self.category})\n"
            f"- 核心概要: {self.summary}\n"
            f"- 根因模式: {self.root_cause_pattern[:500]}\n"
            f"- 关键安全边界: {self.risk_boundaries[:500]}\n"
            f"- 可复用防御经验:\n{lessons_txt}"
        )


_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_\-]{1,30}|[\u4e00-\u9fff]{2,6}")

# Curated bilingual security concept clusters to strengthen recall between CN/EN advisories
_CONCEPT_CLUSTERS: tuple[tuple[str, ...], ...] = (
    ("nonce", "entropy", "prng", "csprng", "trng", "rng", "随机数", "伪随机数", "熵源", "熵源枯竭", "回退", "fallback"),
    ("bias", "truncation", "zero", "padding", "偏差", "截断", "清零", "范围转换"),
    ("reuse", "duplicate", "static", "rfc 6979", "rfc6979", "deterministic", "复用", "重复", "确定性签名"),
    ("mt19937", "mersenne", "yasmarang", "securerandom", "dual_ec_drbg", "backdoor", "梅森旋转", "后门"),
    ("schnorr", "taproot", "secp256k1", "signature", "签名", "ecdsa", "私钥", "private key"),
    ("ledger", "trezor", "coldcard", "hardware wallet", "硬件钱包", "firmware", "固件", "dice", "passphrase"),
    ("seed", "mnemonic", "vanity", "profanity", "milk sad", "libbitcoin", "助记词", "靓号", "种子"),
    ("freeze", "pause", "halt", "hard fork", "deny-list", "冻结", "暂停", "硬分叉", "迁移"),
    ("infostealer", "stealc", "lumma", "redline", "vidar", "fake captcha", "clickfix", "窃密木马", "假验证码"),
    ("blind signing", "drainer", "approval", "revoke", "盲签", "恶意授权"),
    ("supply chain", "frontend", "multisig", "vite", "teamcity", "供应链", "前端", "多签"),
    ("iis", "asp.net", "nemesiis", "artex", "machinekey", "rce", "cisa", "kev", "webshell", "后渗透", "机器密钥", "远程代码执行"),
    ("oracle", "reentrancy", "flash loan", "预言机", "重入", "闪电贷"),
)


def _extract_tokens(text: str) -> set[str]:
    lowered = text.lower()
    tokens = set(_TOKEN_RE.findall(lowered))
    # Expand matched bilingual security concept clusters
    expanded = set(tokens)
    for cluster in _CONCEPT_CLUSTERS:
        if any(term in lowered for term in cluster):
            expanded.update(cluster)
    return expanded


class KnowledgeMemory:
    """SQLite + filesystem backed long-term security knowledge memory."""

    def __init__(self, db_path: Path, knowledge_dir: Path = Path("knowledge/cases")) -> None:
        self.db_path = db_path
        self.knowledge_dir = knowledge_dir
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS knowledge_memory (
                    memory_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    incident_date TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    root_cause_pattern TEXT NOT NULL,
                    risk_boundaries TEXT NOT NULL,
                    engineering_defense TEXT NOT NULL,
                    reusable_lessons_json TEXT NOT NULL,
                    official_sources_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    def upsert(self, record: KnowledgeRecord, write_file: bool = False) -> KnowledgeRecord:
        """Persist a KnowledgeRecord to SQLite and optionally to knowledge/cases/*.json."""
        record.updated_at = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO knowledge_memory (
                    memory_id, title, incident_date, category, severity,
                    tags_json, summary, root_cause_pattern, risk_boundaries,
                    engineering_defense, reusable_lessons_json,
                    official_sources_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.memory_id,
                    record.title,
                    record.incident_date,
                    record.category,
                    record.severity,
                    json.dumps(record.tags, ensure_ascii=False),
                    record.summary,
                    record.root_cause_pattern,
                    record.risk_boundaries,
                    record.engineering_defense,
                    json.dumps(record.reusable_lessons, ensure_ascii=False),
                    json.dumps(record.official_sources, ensure_ascii=False),
                    record.updated_at,
                ),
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

    def sync_from_directory(self) -> int:
        """Load all `*.json` knowledge cases from `knowledge_dir` into SQLite."""
        if not self.knowledge_dir.exists():
            return 0
        count = 0
        for file_path in sorted(self.knowledge_dir.glob("*.json")):
            data = json.loads(file_path.read_text(encoding="utf-8"))
            record = KnowledgeRecord.from_dict(data)
            self.upsert(record, write_file=False)
            count += 1
        return count

    def _row_to_record(self, row: sqlite3.Row) -> KnowledgeRecord:
        return KnowledgeRecord(
            memory_id=row["memory_id"],
            title=row["title"],
            incident_date=row["incident_date"],
            category=row["category"],
            severity=row["severity"],
            tags=json.loads(row["tags_json"]),
            summary=row["summary"],
            root_cause_pattern=row["root_cause_pattern"],
            risk_boundaries=row["risk_boundaries"],
            engineering_defense=row["engineering_defense"],
            reusable_lessons=json.loads(row["reusable_lessons_json"]),
            official_sources=json.loads(row["official_sources_json"]),
            updated_at=row["updated_at"],
        )

    def list_all(self) -> list[KnowledgeRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM knowledge_memory
                ORDER BY incident_date DESC, updated_at DESC
                """
            ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def get(self, memory_id: str) -> KnowledgeRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM knowledge_memory WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()
        return self._row_to_record(row) if row else None

    def search(self, query: str, top_k: int = 5) -> list[tuple[KnowledgeRecord, float]]:
        """Rank stored knowledge memories against a free-text query."""
        q_tokens = _extract_tokens(query)
        if not q_tokens:
            return [(rec, 1.0) for rec in self.list_all()[:top_k]]

        scored: list[tuple[KnowledgeRecord, float]] = []
        for rec in self.list_all():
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
            tag_hits = len(q_tokens & tag_tokens)
            body_hits = len(q_tokens & body_tokens)
            score = tag_hits * 2.5 + body_hits * 1.0
            if score >= 3.0:
                scored.append((rec, score))

        scored.sort(key=lambda pair: (pair[1], pair[0].incident_date), reverse=True)
        return scored[:top_k]

    def recall_for_advisory(self, advisory: RawAdvisory, top_k: int = 3) -> list[KnowledgeRecord]:
        """Recall the top relevant long-term memory records for an incoming advisory."""
        query = " ".join(
            [
                advisory.title,
                advisory.summary,
                advisory.content[:1200],
                " ".join(advisory.tags),
            ]
        )
        return [rec for rec, _ in self.search(query, top_k=top_k)]
