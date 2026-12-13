"""Configuration loading and validation."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
from typing import Any

from .models import FeedSource


@dataclass
class LLMConfig:
    """OpenAI-compatible Chat Completions configuration."""

    api_key: str = ""
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    timeout_seconds: int = 45
    temperature: float = 0.2

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key.strip())


@dataclass
class AgentConfig:
    """Top-level configuration for the Crypto Security Intelligence Agent."""

    sources: list[FeedSource] = field(default_factory=list)
    db_path: Path = Path("data/state.db")
    reports_dir: Path = Path("reports")
    knowledge_dir: Path = Path("knowledge/cases")
    storage_backend: str = "sqlite"  # "sqlite" or "firestore"
    firestore_project_id: str = ""
    firestore_database_id: str = "(default)"
    firestore_collection_prefix: str = "crypto_sec_"
    firestore_access_token: str = ""
    http_timeout_seconds: int = 20
    max_items_per_source: int = 20
    github_token: str = ""
    x_bearer_token: str = ""
    rsshub_base_url: str = ""
    llm: LLMConfig = field(default_factory=LLMConfig)
    keywords: tuple[str, ...] = (
        "vulnerability",
        "vulnerabilities",
        "exploit",
        "advisory",
        "cve-",
        "ghsa-",
        "security",
        "attack",
        "hack",
        "drained",
        "drain",
        "drainer",
        "stolen",
        "theft",
        "private key",
        "seed phrase",
        "mnemonic",
        "entropy",
        "nonce",
        "reentrancy",
        "flash loan",
        "oracle manipulation",
        "access control",
        "privilege escalation",
        "patch",
        "patching",
        "hotfix",
        "post-mortem",
        "postmortem",
        "disclosure",
        "bug bounty",
        "critical bug",
        "unpatched",
        # 2026 high-frequency non-contract threats: infostealers, social engineering, supply chain, blind signing
        "infostealer",
        "stealc",
        "lumma",
        "redline",
        "vidar",
        "malware",
        "trojan",
        "fake captcha",
        "clickfix",
        "phishing",
        "blind signing",
        "token approval",
        "permit",
        "supply chain",
        "frontend",
        "multisig",
        "sim swap",
        "deepfake",
        "quantum",
        "post-quantum",
        "漏洞",
        "私钥",
        "助记词",
        "被盗",
        "安全公告",
        "补丁",
        "攻击",
        "紧急修复",
        "窃密木马",
        "假验证码",
        "盲签",
        "恶意授权",
        "供应链",
        "钓鱼",
        "SIM卡劫持",
        "深度伪造",
        "多签",
        "量子",
    )


def load_sources(path: Path) -> list[FeedSource]:
    """Load FeedSource definitions from a JSON file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_sources: list[dict[str, Any]] = data.get("sources", data if isinstance(data, list) else [])
    sources: list[FeedSource] = []
    for item in raw_sources:
        sources.append(
            FeedSource(
                name=str(item["name"]),
                kind=str(item["kind"]),
                url=str(item["url"]),
                enabled=bool(item.get("enabled", True)),
                tags=tuple(str(t) for t in item.get("tags", [])),
                extra=dict(item.get("extra", {})),
            )
        )
    return sources


def load_dotenv(env_path: Path = Path(".env"), override: bool = False) -> bool:
    """Load KEY=VALUE pairs from a local .env file into os.environ (stdlib-only)."""
    if not env_path.exists() or not env_path.is_file():
        return False

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue

        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        else:
            # Strip inline comments preceded by whitespace for unquoted values
            for idx, ch in enumerate(value):
                if ch == "#" and idx > 0 and value[idx - 1].isspace():
                    value = value[:idx].rstrip()
                    break

        if override or key not in os.environ:
            os.environ[key] = value
    return True


def build_config(
    sources_path: Path | None = None,
    db_path: Path | None = None,
    reports_dir: Path | None = None,
    offline: bool = False,
    env_path: Path | None = Path(".env"),
) -> AgentConfig:
    """Build AgentConfig combining .env, environment variables, and file settings."""
    if env_path is not None:
        load_dotenv(env_path, override=False)

    sources = load_sources(sources_path) if sources_path and sources_path.exists() else []
    llm = LLMConfig(
        api_key="" if offline else os.getenv("LLM_API_KEY", os.getenv("OPENAI_API_KEY", "")),
        base_url=os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/"),
        model=os.getenv("LLM_MODEL", "gpt-4o-mini"),
        timeout_seconds=int(os.getenv("LLM_TIMEOUT_SECONDS", "45")),
    )
    firestore_project_id = os.getenv(
        "FIRESTORE_PROJECT_ID",
        os.getenv("GOOGLE_CLOUD_PROJECT", ""),
    ).strip()
    raw_backend = os.getenv("STORAGE_BACKEND", "").strip().lower()
    if raw_backend in ("firestore", "sqlite"):
        storage_backend = raw_backend
    elif firestore_project_id and not db_path:
        storage_backend = "firestore"
    else:
        storage_backend = "sqlite"

    return AgentConfig(
        sources=sources,
        db_path=db_path or Path(os.getenv("CRYPTO_SEC_DB_PATH", "data/state.db")),
        reports_dir=reports_dir or Path(os.getenv("CRYPTO_SEC_REPORTS_DIR", "reports")),
        knowledge_dir=Path(os.getenv("CRYPTO_SEC_KNOWLEDGE_DIR", "knowledge/cases")),
        storage_backend=storage_backend,
        firestore_project_id=firestore_project_id,
        firestore_database_id=os.getenv("FIRESTORE_DATABASE_ID", "(default)").strip() or "(default)",
        firestore_collection_prefix=os.getenv("FIRESTORE_COLLECTION_PREFIX", "crypto_sec_").strip() or "crypto_sec_",
        firestore_access_token=os.getenv("FIRESTORE_ACCESS_TOKEN", "").strip(),
        http_timeout_seconds=int(os.getenv("CRYPTO_SEC_HTTP_TIMEOUT", "20")),
        max_items_per_source=int(os.getenv("CRYPTO_SEC_MAX_ITEMS", "20")),
        github_token=os.getenv("GITHUB_TOKEN", ""),
        x_bearer_token=os.getenv("X_BEARER_TOKEN", ""),
        rsshub_base_url=os.getenv("RSSHUB_BASE_URL", ""),
        llm=llm,
    )
