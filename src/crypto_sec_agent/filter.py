"""Relevance filtering and deduplication for crypto security advisories."""

from __future__ import annotations

from .models import RawAdvisory


CRYPTO_CONTEXT_KEYWORDS: tuple[str, ...] = (
    "crypto",
    "cryptocurrency",
    "bitcoin",
    "btc",
    "ethereum",
    "eth",
    "solana",
    "web3",
    "defi",
    "blockchain",
    "smart contract",
    "wallet",
    "metamask",
    "ledger",
    "trezor",
    "coldcard",
    "phantom",
    "rabby",
    "seed phrase",
    "mnemonic",
    "private key",
    "token approval",
    "blind signing",
    "wallet drainer",
    "drainer",
    "stealc",
    "lumma",
    "redline",
    "vidar",
    "infostealer",
    "fake captcha",
    "clickfix",
    "sim swap",
    "binance",
    "coinbase",
    "bybit",
    "okx",
    "multisig",
    "taproot",
    "cisa kev",
    "actively exploited",
    "unauthenticated rce",
    "pre-auth rce",
    "nemesiis",
    "artex",
    "supply chain",
    "npm package",
    "钱包",
    "助记词",
    "私钥",
    "加密",
    "盲签",
    "窃密木马",
    "假验证码",
    "恶意授权",
    "交易所",
)


def is_crypto_security_relevant(
    advisory: RawAdvisory,
    keywords: tuple[str, ...],
    require_crypto_context: bool = False,
) -> bool:
    """Determine if a raw advisory is relevant to crypto security intelligence."""
    # Dedicated security advisory / wallet PR / release databases are pre-filtered by their collectors.
    if advisory.source_kind in (
        "github_advisories",
        "github_prs",
        "github_releases",
        "defillama_hacks",
        "cisa_kev",
        "local_json",
    ):
        return bool(advisory.title.strip())

    text_haystack = " ".join(
        [
            advisory.title,
            advisory.summary,
            advisory.content[:1500],
        ]
    ).lower()
    full_haystack = f"{text_haystack} {' '.join(advisory.tags).lower()}"

    has_security_signal = any(kw.lower() in full_haystack for kw in keywords)
    if not has_security_signal:
        return False
    if require_crypto_context:
        # Match crypto/infostealer context strictly against article content, not static source tags
        return any(ctx.lower() in text_haystack for ctx in CRYPTO_CONTEXT_KEYWORDS)
    return True


def deduplicate_advisories(advisories: list[RawAdvisory]) -> list[RawAdvisory]:
    """Deduplicate raw advisories in-memory preserving first occurrence order."""
    seen: set[str] = set()
    unique: list[RawAdvisory] = []
    for item in advisories:
        fp = item.fingerprint
        if fp in seen:
            continue
        seen.add(fp)
        unique.append(item)
    return unique
