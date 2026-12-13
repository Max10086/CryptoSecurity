"""Unit and integration tests for the Defensive Crypto Security Intelligence Agent."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from crypto_sec_agent.analyzer import DefensiveAnalyzer, sanitize_defensive_text
from crypto_sec_agent.cli import main as cli_main
from crypto_sec_agent.collectors.base import validate_http_url
from crypto_sec_agent.collectors.cisa_kev import (
    extract_ghsa_api_url,
    format_ghsa_enrichment,
    parse_cisa_kev_json,
)
from crypto_sec_agent.collectors.defillama_hacks import parse_defillama_hacks_json
from crypto_sec_agent.collectors.github_advisories import parse_github_advisories_json
from crypto_sec_agent.collectors.github_prs import parse_github_prs_json
from crypto_sec_agent.collectors.rss import parse_feed_xml
from crypto_sec_agent.collectors.x_timeline import parse_x_api_tweets_json
from crypto_sec_agent.config import AgentConfig, LLMConfig, build_config, load_dotenv
from crypto_sec_agent.filter import deduplicate_advisories, is_crypto_security_relevant
from crypto_sec_agent.memory import KnowledgeMemory
from crypto_sec_agent.models import FeedSource, RawAdvisory
from crypto_sec_agent.pipeline import CryptoSecurityAgent
from crypto_sec_agent.storage import StateStore
from crypto_sec_agent.web import DashboardApp


SAMPLE_RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Crypto Security Feed</title>
    <item>
      <title>Critical Hardware Wallet Taproot Signing Advisory</title>
      <link>https://example.org/advisories/taproot-signing</link>
      <pubDate>Thu, 11 Dec 2026 09:00:00 GMT</pubDate>
      <description>&lt;p&gt;Users on Bitcoin App &amp;lt; 2.6.0 should upgrade immediately.&lt;/p&gt;</description>
      <category>bitcoin</category>
    </item>
    <item>
      <title>Community Meetup Photos</title>
      <link>https://example.org/blog/meetup</link>
      <pubDate>Wed, 10 Dec 2026 09:00:00 GMT</pubDate>
      <description>Great coffee and community discussions.</description>
    </item>
  </channel>
</rss>
"""

SAMPLE_ATOM = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Protocol Security</title>
  <entry>
    <id>tag:example.org,2026:1</id>
    <title>Bridge Validator Signature Check Hotfix</title>
    <link href="https://example.org/atom/bridge-hotfix" rel="alternate" />
    <updated>2026-12-12T08:00:00Z</updated>
    <summary>Patched signature validation edge case in v1.4.2.</summary>
  </entry>
</feed>
"""

SAMPLE_GHSA = json.dumps(
    [
        {
            "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
            "cve_id": "CVE-2026-99999",
            "summary": "Wallet signing entropy issue prior to v2.6.0",
            "description": "Upgrade to v2.6.0 or later and migrate reused addresses.",
            "html_url": "https://github.com/example/wallet/security/advisories/GHSA-xxxx-yyyy-zzzz",
            "published_at": "2026-12-11T12:00:00Z",
            "severity": "critical",
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "c", "name": "bitcoin-app"},
                    "vulnerable_version_range": "< 2.6.0",
                    "first_patched_version": "2.6.0",
                }
            ],
        }
    ]
)


class CollectorAndFilterTests(unittest.TestCase):
    def test_validate_http_url_rejects_non_http(self) -> None:
        self.assertEqual(validate_http_url("https://example.org/feed.xml"), "https://example.org/feed.xml")
        with self.assertRaises(ValueError):
            validate_http_url("file:///etc/passwd")
        with self.assertRaises(ValueError):
            validate_http_url("javascript:alert(1)")

    def test_parse_rss_and_relevance_filter(self) -> None:
        source = FeedSource(name="TestRSS", kind="rss", url="https://example.org/rss")
        items = parse_feed_xml(SAMPLE_RSS, source=source)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].published_at, "2026-12-11")

        cfg = AgentConfig()
        relevant = [i for i in items if is_crypto_security_relevant(i, cfg.keywords)]
        self.assertEqual(len(relevant), 1)
        self.assertIn("Taproot", relevant[0].title)

    def test_parse_atom(self) -> None:
        source = FeedSource(name="TestAtom", kind="rss", url="https://example.org/atom")
        items = parse_feed_xml(SAMPLE_ATOM, source=source)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].url, "https://example.org/atom/bridge-hotfix")
        self.assertEqual(items[0].published_at, "2026-12-12")

    def test_parse_github_advisories(self) -> None:
        source = FeedSource(
            name="GitHub Test",
            kind="github_advisories",
            url="https://api.github.com/repos/example/wallet/security-advisories",
            tags=("wallet",),
        )
        items = parse_github_advisories_json(SAMPLE_GHSA, source=source)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].raw_severity, "CRITICAL")
        self.assertIn("CVE-2026-99999", items[0].title)
        self.assertIn("Patched: 2.6.0", items[0].content)

    def test_deduplication(self) -> None:
        a1 = RawAdvisory("S1", "rss", "Same", "https://example.org/a", "2026-12-11", "sum")
        a2 = RawAdvisory("S2", "rss", "Same Copy", "https://example.org/a", "2026-12-11", "sum")
        self.assertEqual(len(deduplicate_advisories([a1, a2])), 1)

    def test_parse_defillama_hacks_and_crypto_context_filter(self) -> None:
        payload = json.dumps(
            [
                {
                    "date": 1796688000,
                    "name": "ExampleSwap",
                    "classification": "Oracle Manipulation",
                    "technique": "Spot Price Manipulation",
                    "amount": 1250000,
                    "chain": ["Ethereum"],
                    "bridgeHack": False,
                    "targetType": "DeFi Protocol",
                    "source": "https://example.org/postmortem",
                    "description": "Oracle misconfiguration caused losses.",
                }
            ]
        )
        source = FeedSource(
            name="DeFiLlama Hacks",
            kind="defillama_hacks",
            url="https://api.llama.fi/hacks",
            tags=("defi",),
        )
        items = parse_defillama_hacks_json(payload, source=source)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].raw_severity, "HIGH")
        self.assertIn("$1.25M", items[0].title)
        self.assertEqual(items[0].published_at, "2026-12-08")

        cfg = AgentConfig()
        # General IT security news without crypto/infostealer context should be rejected,
        # even if the feed carries static crypto/infostealer source tags.
        unrelated = RawAdvisory(
            "BleepingComputer",
            "rss",
            "Windows Printer Spooler Vulnerability Patched",
            "https://example.org/win",
            "2026-12-12",
            "Microsoft patched a printer spooler bug in Windows 11.",
            tags=["infostealer", "fake-captcha"],
        )
        self.assertFalse(
            is_crypto_security_relevant(unrelated, cfg.keywords, require_crypto_context=True)
        )
        # Infostealer / Fake Captcha targeting crypto wallets should pass
        infostealer = RawAdvisory(
            "BleepingComputer",
            "rss",
            "Fake Captcha campaign deploys Lumma infostealer targeting MetaMask wallets",
            "https://example.org/lumma",
            "2026-12-12",
            "Attackers trick users into pasting PowerShell commands.",
        )
        self.assertTrue(
            is_crypto_security_relevant(infostealer, cfg.keywords, require_crypto_context=True)
        )

    def test_parse_github_prs_security_filtering_and_x_tweets(self) -> None:
        prs_payload = json.dumps(
            [
                {
                    "number": 421,
                    "title": "Fix Taproot Schnorr nonce zero-padding buffer copy",
                    "state": "closed",
                    "merged_at": "2026-12-10T14:00:00Z",
                    "updated_at": "2026-12-10T14:00:00Z",
                    "html_url": "https://github.com/LedgerHQ/app-bitcoin-new/pull/421",
                    "user": {"login": "sec-engineer"},
                    "labels": [{"name": "security"}],
                    "base": {"ref": "master"},
                    "head": {"ref": "fix/taproot-nonce"},
                    "body": "Restores full 256-bit entropy when copying nonce into signing buffer.",
                },
                {
                    "number": 422,
                    "title": "chore(deps): bump actions/checkout from 4 to 5",
                    "state": "closed",
                    "merged_at": "2026-12-11T10:00:00Z",
                    "updated_at": "2026-12-11T10:00:00Z",
                    "html_url": "https://github.com/LedgerHQ/app-bitcoin-new/pull/422",
                    "user": {"login": "dependabot[bot]"},
                    "labels": [{"name": "dependencies"}],
                    "body": "Bumps GitHub Actions checkout.",
                },
            ]
        )
        source = FeedSource(
            name="Ledger Bitcoin App — Security PRs",
            kind="github_prs",
            url="https://api.github.com/repos/LedgerHQ/app-bitcoin-new/pulls",
            tags=("ledger",),
            extra={"repo": "LedgerHQ/app-bitcoin-new", "security_only": True},
        )
        prs = parse_github_prs_json(prs_payload, source=source)
        self.assertEqual(len(prs), 1)
        self.assertIn("PR #421", prs[0].title)
        self.assertIn("MERGED", prs[0].title)
        self.assertEqual(prs[0].raw_severity, "HIGH")

        x_payload = json.dumps(
            {
                "data": [
                    {
                        "id": "1899999999",
                        "text": "Security Notice: Please upgrade Bitcoin App to v2.6.0 immediately.",
                        "created_at": "2026-12-11T08:30:00Z",
                    }
                ]
            }
        )
        x_source = FeedSource(
            name="X Official - @Ledger",
            kind="x_timeline",
            url="https://x.com/Ledger",
            tags=("ledger",),
            extra={"handle": "Ledger"},
        )
        tweets = parse_x_api_tweets_json(x_payload, handle="Ledger", source=x_source)
        self.assertEqual(len(tweets), 1)
        self.assertEqual(tweets[0].url, "https://x.com/Ledger/status/1899999999")

    def test_parse_cisa_kev_json(self) -> None:
        kev_payload = json.dumps(
            {
                "catalogVersion": "2026.12.11",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2026-142748",
                        "vendorProject": "Microsoft",
                        "product": ".NET Framework / IIS",
                        "vulnerabilityName": "Microsoft Classic ASP.NET Code Injection Vulnerability",
                        "dateAdded": "2026-12-09",
                        "dueDate": "2026-12-12",
                        "shortDescription": "Unauthenticated remote code execution via crafted HTTP request.",
                        "requiredAction": "Apply vendor updates immediately.",
                        "knownRansomwareCampaignUse": "Known",
                        "forensicTriage": "Yes",
                        "notes": "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748 ; https://nvd.nist.gov/vuln/detail/CVE-2026-142748",
                        "cwes": ["CWE-94"],
                    }
                ],
            }
        )
        source = FeedSource(
            name="CISA KEV",
            kind="cisa_kev",
            url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            tags=("cisa-kev",),
        )
        items = parse_cisa_kev_json(kev_payload, source=source)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].raw_severity, "CRITICAL")
        self.assertIn("CVE-2026-142748", items[0].title)
        self.assertEqual(
            items[0].url,
            "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
        )

        ghsa_ref = extract_ghsa_api_url(
            "See https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7 ; NVD"
        )
        self.assertEqual(
            ghsa_ref,
            (
                "GHSA-p4f5-76q4-ffq7",
                "https://api.github.com/repos/vitejs/vite/security-advisories/GHSA-p4f5-76q4-ffq7",
            ),
        )
        enriched = format_ghsa_enrichment(
            "GHSA-p4f5-76q4-ffq7",
            {
                "summary": "Vite dev server RCE",
                "severity": "critical",
                "vulnerabilities": [
                    {
                        "package": {"ecosystem": "npm", "name": "vite"},
                        "vulnerable_version_range": ">= 4.0.0, <= 6.4.5",
                        "patched_versions": "6.4.6",
                    }
                ],
                "description": "### Impact\nOnly exposed dev servers.\n\n### PoC\n```sh\necho attack\n```",
            },
        )
        self.assertIn("修复版本: 6.4.6", enriched)
        self.assertIn("Only exposed dev servers.", enriched)
        self.assertNotIn("echo attack", enriched)


class DefensiveAnalyzerTests(unittest.TestCase):
    def test_sanitize_defensive_text_strips_code_blocks(self) -> None:
        text = "成因说明\n```python\nprint('poc')\n```\n请升级至安全版本。"
        cleaned = sanitize_defensive_text(text)
        self.assertNotIn("print('poc')", cleaned)
        self.assertIn("已按防御规范略去", cleaned)
        self.assertIn("请升级至安全版本", cleaned)

    def test_heuristic_analysis_hardware_wallet(self) -> None:
        advisory = RawAdvisory(
            source_name="Official Advisory",
            source_kind="local_json",
            title="Ledger Bitcoin App < 2.6.0 Taproot Entropy Defect",
            url="https://example.org/ledger",
            published_at="2026-12-11",
            summary="12 月 10 日社区披露，12 月 11 日官方确认 Bitcoin App < 2.6.0 存在 Taproot 签名熵源缺陷。",
            content="涉及 bc1p... Taproot 地址，建议升级至 2.6.0 以上并迁移资产。",
            raw_severity="CRITICAL",
        )
        analyzer = DefensiveAnalyzer(LLMConfig(api_key=""))
        brief = analyzer.analyze(advisory)
        self.assertEqual(brief.severity, "CRITICAL")
        self.assertEqual(brief.category, "硬件钱包")
        self.assertEqual(brief.analyzer_mode, "heuristic")
        self.assertTrue(any("Taproot" in s for s in brief.affected_scope))
        self.assertGreaterEqual(len(brief.self_check_steps), 2)
        self.assertGreaterEqual(len(brief.remediation_steps), 2)


class EndToEndPipelineTests(unittest.TestCase):
    def test_pipeline_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            sample_path = Path("data/sample_incidents.json").resolve()
            db_path = tmp_dir / "state.db"
            reports_dir = tmp_dir / "reports"

            cfg = AgentConfig(
                sources=[
                    FeedSource(
                        name="Sample Local",
                        kind="local_json",
                        url=str(sample_path),
                        enabled=True,
                    )
                ],
                db_path=db_path,
                reports_dir=reports_dir,
                llm=LLMConfig(api_key=""),
            )
            agent = CryptoSecurityAgent(cfg)

            run1 = agent.run_once()
            self.assertEqual(run1.items_collected, 2)
            self.assertEqual(run1.items_new, 2)
            self.assertEqual(len(run1.reports_generated), 2)
            self.assertTrue((reports_dir / "INDEX.md").exists())
            for report_file in run1.reports_generated:
                content = Path(report_file).read_text(encoding="utf-8")
                self.assertIn("用户自查清单", content)
                self.assertIn("不包含任何漏洞利用", content)

            # Second run should deduplicate and produce 0 new items
            run2 = agent.run_once()
            self.assertEqual(run2.items_collected, 2)
            self.assertEqual(run2.items_new, 0)
            self.assertEqual(len(run2.reports_generated), 0)

            store = StateStore(db_path)
            self.assertEqual(len(store.list_briefs()), 2)

    def test_cli_demo_and_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            db_path = tmp_dir / "cli_demo.db"
            reports_dir = tmp_dir / "reports"
            digest_path = tmp_dir / "digest.md"

            rc_demo = cli_main(
                [
                    "demo",
                    "--offline",
                    "--db",
                    str(db_path),
                    "--reports-dir",
                    str(reports_dir),
                ]
            )
            self.assertEqual(rc_demo, 0)

            rc_digest = cli_main(
                [
                    "digest",
                    "--db",
                    str(db_path),
                    "--reports-dir",
                    str(reports_dir),
                    "-o",
                    str(digest_path),
                ]
            )
            self.assertEqual(rc_digest, 0)
            digest_text = digest_path.read_text(encoding="utf-8")
            self.assertIn("Crypto 安全情报社区汇总", digest_text)
            self.assertIn("Ledger", digest_text)


class DotEnvConfigTests(unittest.TestCase):
    def test_load_dotenv_and_build_config(self) -> None:
        keys = ("LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL", "GITHUB_TOKEN")
        backup = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                env_file = Path(tmp) / ".env"
                env_file.write_text(
                    "\n".join(
                        [
                            "# comment line",
                            'LLM_API_KEY="sk-test-12345"',
                            "export LLM_BASE_URL=https://api.deepseek.com/v1  # inline comment",
                            "LLM_MODEL='deepseek-chat'",
                            "GITHUB_TOKEN=ghp_demo_token",
                        ]
                    ),
                    encoding="utf-8",
                )
                self.assertTrue(load_dotenv(env_file))
                cfg = build_config(env_path=env_file)
                self.assertTrue(cfg.llm.is_configured)
                self.assertEqual(cfg.llm.api_key, "sk-test-12345")
                self.assertEqual(cfg.llm.base_url, "https://api.deepseek.com/v1")
                self.assertEqual(cfg.llm.model, "deepseek-chat")
                self.assertEqual(cfg.github_token, "ghp_demo_token")

                # Existing shell env var should not be overwritten by default
                os.environ["LLM_MODEL"] = "override-model"
                load_dotenv(env_file, override=False)
                self.assertEqual(os.environ["LLM_MODEL"], "override-model")
        finally:
            for k, val in backup.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val


class WebDashboardTests(unittest.TestCase):
    def test_web_app_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            sample_path = Path("data/sample_incidents.json").resolve()
            cfg = AgentConfig(
                sources=[
                    FeedSource(name="Sample", kind="local_json", url=str(sample_path), enabled=True)
                ],
                db_path=tmp_dir / "state.db",
                reports_dir=tmp_dir / "reports",
                llm=LLMConfig(api_key=""),
            )
            app = DashboardApp(cfg, refresh_limit_new=5)

            # POST /api/refresh triggers collection
            status, _, body, _ = app.handle_post("/api/refresh")
            self.assertEqual(status, 200)
            refresh_data = json.loads(body.decode("utf-8"))
            self.assertEqual(refresh_data["items_new"], 2)

            status, _, body, _ = app.handle_get("/")
            self.assertEqual(status, 200)
            html = body.decode("utf-8")
            self.assertIn("Crypto Security Intelligence", html)
            self.assertEqual(html.count("const recalledHtml ="), 1)

            status, _, body, _ = app.handle_get("/api/briefs")
            self.assertEqual(status, 200)
            data = json.loads(body.decode("utf-8"))
            self.assertEqual(len(data["briefs"]), 2)
            fp = data["briefs"][0]["fingerprint"]

            status, _, body, headers = app.handle_get(f"/api/briefs/{fp}/markdown?download=1")
            self.assertEqual(status, 200)
            self.assertIn("用户自查清单", body.decode("utf-8"))
            self.assertIn("attachment;", headers["Content-Disposition"])

            status, _, body, _ = app.handle_get("/api/digest")
            self.assertEqual(status, 200)
            self.assertIn("Crypto 安全情报社区汇总", body.decode("utf-8"))

            status, _, body, _ = app.handle_get("/api/memories")
            self.assertEqual(status, 200)
            mem_data = json.loads(body.decode("utf-8"))
            self.assertGreaterEqual(len(mem_data["memories"]), 1)
            self.assertTrue(
                any("zilliqa" in m["memory_id"] for m in mem_data["memories"])
            )

            status, _, body, _ = app.handle_get("/api/wallet-watch")
            self.assertEqual(status, 200)
            wallet_data = json.loads(body.decode("utf-8"))
            self.assertIn("prs", wallet_data)
            self.assertIn("sources", wallet_data)


class KnowledgeMemoryTests(unittest.TestCase):
    def test_zilliqa_memory_sync_and_recall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "mem.db"
            memory = KnowledgeMemory(db_path, knowledge_dir=Path("knowledge/cases"))
            count = memory.sync_from_directory()
            self.assertGreaterEqual(count, 10)

            expected_ids = (
                "2026-08-20_zilliqa_legacy_schnorr_nonce_bias",
                "2026-08-01_coldcard_rng_fallback_entropy_starvation",
                "2023-08-08_libbitcoin_bx_milk_sad_cve_2023_39910",
                "2022-09-15_profanity_vanity_32bit_seed_vulnerability",
                "2013-08-11_android_securerandom_ecdsa_nonce_reuse",
                "2008-05-13_debian_openssl_cve_2008_0166_pid_entropy",
                "2010-12-29_sony_ps3_ecdsa_static_nonce_27c3",
                "2013-09-10_dual_ec_drbg_algorithmic_backdoor",
                "2026-12-13_prng_three_catastrophic_failure_modes_framework",
                "2026-12-08_cve_2026_142748_nemesiis_ai_era_rce",
            )
            for mid in expected_ids:
                self.assertIsNotNone(memory.get(mid), f"Missing memory case: {mid}")

            rec = memory.get("2026-08-20_zilliqa_legacy_schnorr_nonce_bias")
            self.assertIsNotNone(rec)
            assert rec is not None
            self.assertIn("846,723", rec.risk_boundaries)
            self.assertIn("683,130,969.66", rec.summary)

            # Entropy starvation query should recall Coldcard / Milk Sad / 3-mode framework
            starvation_hits = [r.memory_id for r, _ in memory.search("Coldcard Yasmarang TRNG 回退 熵源枯竭", top_k=4)]
            self.assertIn("2026-08-01_coldcard_rng_fallback_entropy_starvation", starvation_hits)

            # New Ledger Taproot / Schnorr nonce advisory should automatically recall Zilliqa precedent
            incoming = RawAdvisory(
                source_name="Security Alert",
                source_kind="rss",
                title="Ledger Bitcoin Taproot Schnorr nonce entropy flaw",
                url="https://example.org/ledger-taproot",
                published_at="2026-12-11",
                summary="Hardware wallet signature nonce bias puts reused Taproot addresses at risk.",
            )
            recalled = memory.recall_for_advisory(incoming, top_k=3)
            self.assertTrue(any(r.memory_id == rec.memory_id for r in recalled))

            analyzer = DefensiveAnalyzer(LLMConfig(api_key=""), memory=memory)
            brief = analyzer.analyze(incoming)
            self.assertTrue(any("2026-08-20_zilliqa_legacy_schnorr_nonce_bias" in m for m in brief.recalled_memories))
            self.assertTrue(any("参考历史安全记忆" in step for step in brief.remediation_steps))


if __name__ == "__main__":
    unittest.main()
