"""Command-line interface for the Defensive Crypto Security Intelligence Agent."""

from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
import shutil
import sys

from .config import AgentConfig, build_config
from .memory import KnowledgeMemory
from .models import FeedSource
from .pipeline import CryptoSecurityAgent
from .publisher import CommunityPublisher
from .storage import StateStore, create_storage_backends
from .web import create_server


DEFAULT_SOURCES_PATH = Path("config/sources.json")
EXAMPLE_SOURCES_PATH = Path("config/sources.example.json")
DEFAULT_ENV_PATH = Path(".env")
EXAMPLE_ENV_PATH = Path(".env.example")
SAMPLE_INCIDENTS_PATH = Path("data/sample_incidents.json")


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def cmd_init_config(args: argparse.Namespace) -> int:
    target = Path(args.output)
    if target.exists() and not args.force:
        print(f"Config already exists: {target} (use --force to overwrite)")
    else:
        if not EXAMPLE_SOURCES_PATH.exists():
            print(f"Missing template: {EXAMPLE_SOURCES_PATH}", file=sys.stderr)
            return 1
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(EXAMPLE_SOURCES_PATH, target)
        print(f"Initialized feed configuration at {target}")

    env_target = Path(args.env_output)
    if EXAMPLE_ENV_PATH.exists():
        if env_target.exists() and not args.force:
            print(f"Env file already exists: {env_target} (kept untouched)")
        else:
            shutil.copyfile(EXAMPLE_ENV_PATH, env_target)
            print(f"Initialized local env template at {env_target}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    sources_path = Path(args.sources)
    if not sources_path.exists():
        print(
            f"Sources file not found: {sources_path}. "
            "Run 'crypto-sec-agent init-config' or pass --sources.",
            file=sys.stderr,
        )
        return 1
    config = build_config(
        sources_path=sources_path,
        db_path=Path(args.db) if args.db else None,
        reports_dir=Path(args.reports_dir) if args.reports_dir else None,
        offline=args.offline,
        env_path=Path(args.env_file) if args.env_file else None,
    )
    if args.max_items is not None:
        config.max_items_per_source = args.max_items
    agent = CryptoSecurityAgent(config)
    summary = agent.run_once(
        force_reanalyze=args.force,
        limit_new=args.limit_new,
    )
    _print_summary(summary)
    return 0 if not summary.errors else 2


def cmd_demo(args: argparse.Namespace) -> int:
    sample_path = Path(args.sample_file)
    if not sample_path.exists():
        print(f"Sample file not found: {sample_path}", file=sys.stderr)
        return 1
    config = build_config(
        db_path=Path(args.db) if args.db else Path("data/demo_state.db"),
        reports_dir=Path(args.reports_dir) if args.reports_dir else Path("reports"),
        offline=args.offline,
        env_path=Path(args.env_file) if args.env_file else None,
    )
    config.sources = [
        FeedSource(
            name="Curated Public Disclosures (Demo)",
            kind="local_json",
            url=str(sample_path),
            enabled=True,
            tags=("demo", "crypto-security"),
        )
    ]
    agent = CryptoSecurityAgent(config)
    summary = agent.run_once(force_reanalyze=args.force)
    _print_summary(summary)
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    cfg = build_config(db_path=Path(args.db) if args.db else None)
    store, _ = create_storage_backends(cfg)
    briefs = store.list_briefs(limit=args.limit)
    if args.json:
        print(json.dumps(briefs, ensure_ascii=False, indent=2))
        return 0
    if not briefs:
        print("No security briefs recorded yet.")
        return 0
    for row in briefs:
        print(
            f"[{row['incident_date']}] [{row['severity']:8}] ({row['category']}) "
            f"{row['title']} -> {row['report_path']}"
        )
    return 0


def cmd_digest(args: argparse.Namespace) -> int:
    cfg = build_config(
        db_path=Path(args.db) if args.db else None,
        reports_dir=Path(args.reports_dir),
    )
    store, _ = create_storage_backends(cfg)
    briefs = store.list_briefs(limit=args.limit)
    publisher = CommunityPublisher(Path(args.reports_dir))
    digest_md = publisher.render_digest(briefs, limit=args.limit)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(digest_md, encoding="utf-8")
        print(f"Digest written to {out_path}")
    else:
        print(digest_md)
    return 0


def cmd_memory(args: argparse.Namespace) -> int:
    cfg = build_config(db_path=Path(args.db) if args.db else None)
    cfg.knowledge_dir = Path(args.knowledge_dir)
    _, memory = create_storage_backends(cfg)
    synced = memory.sync_from_directory()

    if args.mem_action == "sync":
        print(f"Synced {synced} knowledge memory record(s) from {args.knowledge_dir} into {args.db}")
        return 0

    if args.mem_action == "list":
        records = memory.list_all()
        if not records:
            print("No long-term security memories stored yet.")
            return 0
        for rec in records:
            print(
                f"[{rec.incident_date}] [{rec.severity:8}] ({rec.category}) "
                f"{rec.memory_id} — {rec.title}"
            )
        return 0

    if args.mem_action == "search":
        hits = memory.search(args.query, top_k=args.top_k)
        if not hits:
            print(f"No memories matched query: {args.query}")
            return 0
        for rec, score in hits:
            print(f"[score={score:.1f}] {rec.memory_id} — {rec.title}")
            print(f"  Summary: {rec.summary[:160]}")
        return 0

    if args.mem_action == "show":
        rec = memory.get(args.memory_id)
        if rec is None:
            print(f"Memory not found: {args.memory_id}", file=sys.stderr)
            return 1
        print(json.dumps(rec.to_dict(), ensure_ascii=False, indent=2))
        return 0

    return 1


def cmd_serve(args: argparse.Namespace) -> int:
    sources_path = Path(args.sources)
    config = build_config(
        sources_path=sources_path if sources_path.exists() else None,
        db_path=Path(args.db) if args.db else None,
        reports_dir=Path(args.reports_dir) if args.reports_dir else None,
        offline=args.offline,
        env_path=Path(args.env_file) if args.env_file else None,
    )
    if args.max_items is not None:
        config.max_items_per_source = args.max_items
    server = create_server(
        config=config,
        host=args.host,
        port=args.port,
        refresh_limit_new=args.limit_new,
    )
    print(f"Crypto Security Dashboard running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard server.")
    finally:
        server.server_close()
    return 0


def _print_summary(summary) -> None:
    print(f"Run ID:            {summary.run_id}")
    print(f"Sources checked:   {summary.sources_checked}")
    print(f"Items collected:   {summary.items_collected}")
    print(f"Relevant items:    {summary.items_relevant}")
    print(f"New items:         {summary.items_new}")
    print(f"Reports generated: {len(summary.reports_generated)}")
    for path in summary.reports_generated:
        print(f"  - {path}")
    if summary.errors:
        print("Errors:")
        for err in summary.errors:
            print(f"  ! {err}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crypto-sec-agent",
        description="Defensive Crypto Security Intelligence & Community Briefing Agent",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-config", help="Create config/sources.json and .env from templates")
    p_init.add_argument("-o", "--output", default=str(DEFAULT_SOURCES_PATH))
    p_init.add_argument("--env-output", default=str(DEFAULT_ENV_PATH))
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config and .env")
    p_init.set_defaults(func=cmd_init_config)

    p_run = sub.add_parser("run", help="Run one collection, analysis, and report cycle")
    p_run.add_argument("--sources", default=str(DEFAULT_SOURCES_PATH))
    p_run.add_argument("--env-file", default=str(DEFAULT_ENV_PATH), help="Path to local .env file")
    p_run.add_argument("--db", default="")
    p_run.add_argument("--reports-dir", default="")
    p_run.add_argument("--offline", action="store_true", help="Force heuristic analyzer (no LLM API call)")
    p_run.add_argument("--force", action="store_true", help="Re-analyze already seen advisories")
    p_run.add_argument("--max-items", type=int, default=None, help="Override max items fetched per source")
    p_run.add_argument("--limit-new", type=int, default=None, help="Cap new items analyzed in a single run")
    p_run.set_defaults(func=cmd_run)

    p_demo = sub.add_parser("demo", help="Run an offline end-to-end demo using sample public advisories")
    p_demo.add_argument("--sample-file", default=str(SAMPLE_INCIDENTS_PATH))
    p_demo.add_argument("--env-file", default=str(DEFAULT_ENV_PATH), help="Path to local .env file")
    p_demo.add_argument("--db", default="data/demo_state.db")
    p_demo.add_argument("--reports-dir", default="reports")
    p_demo.add_argument("--offline", action="store_true", help="Force heuristic analyzer")
    p_demo.add_argument("--force", action="store_true", help="Re-generate demo reports")
    p_demo.set_defaults(func=cmd_demo)

    p_list = sub.add_parser("list", help="List tracked security briefs from SQLite state")
    p_list.add_argument("--db", default="data/state.db")
    p_list.add_argument("--limit", type=int, default=20)
    p_list.add_argument("--json", action="store_true")
    p_list.set_defaults(func=cmd_list)

    p_digest = sub.add_parser("digest", help="Generate a multi-incident community digest")
    p_digest.add_argument("--db", default="data/state.db")
    p_digest.add_argument("--reports-dir", default="reports")
    p_digest.add_argument("--limit", type=int, default=10)
    p_digest.add_argument("-o", "--output", default="")
    p_digest.set_defaults(func=cmd_digest)

    p_serve = sub.add_parser("serve", help="Launch the local web dashboard for browsing and sharing briefs")
    p_serve.add_argument("--host", default=os.getenv("HOST", "127.0.0.1"))
    p_serve.add_argument("--port", type=int, default=int(os.getenv("PORT", "8765")))
    p_serve.add_argument("--sources", default=str(DEFAULT_SOURCES_PATH))
    p_serve.add_argument("--env-file", default=str(DEFAULT_ENV_PATH))
    p_serve.add_argument("--db", default="")
    p_serve.add_argument("--reports-dir", default="")
    p_serve.add_argument("--offline", action="store_true")
    p_serve.add_argument("--max-items", type=int, default=int(os.getenv("CRYPTO_SEC_MAX_ITEMS", "8")))
    p_serve.add_argument("--limit-new", type=int, default=int(os.getenv("CRYPTO_SEC_REFRESH_LIMIT_NEW", "15")))
    p_serve.set_defaults(func=cmd_serve)

    p_mem = sub.add_parser("memory", help="Manage and query the agent's long-term security knowledge memory")
    p_mem.add_argument("--db", default="data/state.db")
    p_mem.add_argument("--knowledge-dir", default="knowledge/cases")
    mem_common = argparse.ArgumentParser(add_help=False)
    mem_common.add_argument("--db", default=argparse.SUPPRESS)
    mem_common.add_argument("--knowledge-dir", default=argparse.SUPPRESS)
    mem_sub = p_mem.add_subparsers(dest="mem_action", required=True)
    mem_sub.add_parser("sync", parents=[mem_common], help="Sync knowledge/cases/*.json into SQLite memory")
    mem_sub.add_parser("list", parents=[mem_common], help="List all stored long-term security knowledge cases")
    p_mem_search = mem_sub.add_parser("search", parents=[mem_common], help="Search long-term memory with bilingual recall")
    p_mem_search.add_argument("query", help="Search terms (e.g. 'Schnorr 8字节清零' or 'Ledger freeze')")
    p_mem_search.add_argument("--top-k", type=int, default=5)
    p_mem_show = mem_sub.add_parser("show", parents=[mem_common], help="Show full JSON of a stored memory case")
    p_mem_show.add_argument("memory_id")
    p_mem.set_defaults(func=cmd_memory)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
