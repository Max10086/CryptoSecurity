"""Local web portal for browsing, filtering, and sharing defensive crypto security briefs."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from pathlib import Path
import threading
import urllib.parse
from typing import Any

from .analyzer import DefensiveAnalyzer
from .config import AgentConfig
from .models import SecurityBrief
from .pipeline import CryptoSecurityAgent
from .publisher import CommunityPublisher, render_brief_markdown
from .storage import create_storage_backends

logger = logging.getLogger(__name__)


def _brief_from_row(row: dict[str, Any]) -> SecurityBrief:
    data = dict(row["brief"])
    return SecurityBrief(
        fingerprint=data["fingerprint"],
        title=data["title"],
        incident_date=data["incident_date"],
        severity=data["severity"],
        category=data["category"],
        affected_scope=list(data.get("affected_scope") or []),
        patch_status=data.get("patch_status", ""),
        timeline=list(data.get("timeline") or []),
        root_cause_summary=data.get("root_cause_summary", ""),
        impact_summary=data.get("impact_summary", ""),
        self_check_steps=list(data.get("self_check_steps") or []),
        remediation_steps=list(data.get("remediation_steps") or []),
        official_references=list(data.get("official_references") or []),
        community_tldr=data.get("community_tldr", ""),
        source_name=data.get("source_name", ""),
        analyzed_at=data.get("analyzed_at", ""),
        analyzer_mode=data.get("analyzer_mode", "heuristic"),
        recalled_memories=list(data.get("recalled_memories") or []),
    )


DASHBOARD_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Crypto Security Intelligence — 防御向安全情报台</title>
  <style>
    :root {
      --bg-canvas: #ffffff;
      --bg-rail: #f6f7f8;
      --bg-subtle: #eff1f4;
      --bg-hover: #eaedf1;
      --bg-selected: #e7eefb;
      --border: #dfe3e8;
      --border-strong: #c8cfd8;
      --ink-primary: #14171c;
      --ink-secondary: #4b5563;
      --ink-muted: #667085;
      --accent: #1d4ed8;
      --accent-hover: #1e40af;
      --accent-soft: #eff6ff;
      --crit-ink: #b91c1c;
      --crit-bg: #fef2f2;
      --crit-border: #fecaca;
      --high-ink: #c2410c;
      --high-bg: #fff7ed;
      --high-border: #fed7aa;
      --med-ink: #a16207;
      --med-bg: #fefce8;
      --med-border: #fde68a;
      --low-ink: #1d4ed8;
      --low-bg: #eff6ff;
      --low-border: #bfdbfe;
      --info-ink: #475569;
      --info-bg: #f1f5f9;
      --info-border: #cbd5e1;
      --ok-ink: #15803d;
      --ok-bg: #f0fdf4;
      --radius-sm: 6px;
      --radius-md: 8px;
      --shadow-sm: 0 1px 2px rgba(16, 24, 40, 0.06);
      --font-sans: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Inter", "Segoe UI", sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }

    * { box-sizing: border-box; }
    ::selection { background: #dbeafe; color: #1e3a8a; }
    :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

    html, body {
      margin: 0;
      padding: 0;
      height: 100%;
      background: var(--bg-canvas);
      color: var(--ink-primary);
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.6;
      -webkit-font-smoothing: antialiased;
    }

    .app-shell {
      display: grid;
      grid-template-rows: auto 1fr;
      height: 100vh;
      overflow: hidden;
    }

    /* Top utility bar */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding: 12px 20px;
      background: var(--bg-canvas);
      border-bottom: 1px solid var(--border);
      min-height: 56px;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }

    .brand-icon {
      width: 28px;
      height: 28px;
      border-radius: 6px;
      background: var(--ink-primary);
      color: #ffffff;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .brand-title {
      margin: 0;
      font-size: 15px;
      font-weight: 650;
      letter-spacing: -0.01em;
      white-space: nowrap;
    }

    .brand-tag {
      font-size: 12px;
      color: var(--ink-secondary);
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--bg-subtle);
      border: 1px solid var(--border);
      white-space: nowrap;
    }

    .topbar-tabs {
      display: inline-flex;
      align-items: center;
      background: var(--bg-rail);
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      padding: 2px;
      gap: 2px;
    }

    .tab-btn {
      height: 28px;
      padding: 0 11px;
      border-radius: 5px;
      border: none;
      background: transparent;
      color: var(--ink-secondary);
      font-family: inherit;
      font-size: 12.5px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 150ms ease, color 150ms ease;
    }

    .tab-btn:hover { color: var(--ink-primary); }

    .tab-btn[aria-selected="true"] {
      background: var(--bg-canvas);
      color: var(--ink-primary);
      font-weight: 600;
      box-shadow: var(--shadow-sm);
    }

    .md-table {
      width: 100%;
      border-collapse: collapse;
      margin: 12px 0;
      font-size: 13px;
      font-variant-numeric: tabular-nums;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      overflow: hidden;
    }

    .md-table th, .md-table td {
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }

    .md-table th {
      background: var(--bg-rail);
      color: var(--ink-secondary);
      font-weight: 600;
      font-size: 12px;
    }

    .md-table tr:last-child td { border-bottom: none; }

    .memory-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: var(--radius-sm);
      border: 1px solid #bfdbfe;
      background: var(--accent-soft);
      color: var(--accent);
      font-size: 12.5px;
      font-weight: 500;
      cursor: pointer;
      font-family: inherit;
    }

    .memory-pill:hover { background: #dbeafe; }

    .pr-badge {
      display: inline-flex;
      align-items: center;
      padding: 1px 7px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.02em;
      border: 1px solid transparent;
      line-height: 1.6;
    }
    .pr-MERGED { color: #6d28d9; background: #f5f3ff; border-color: #ddd6fe; }
    .pr-OPEN   { color: #15803d; background: #f0fdf4; border-color: #bbf7d0; }
    .pr-CLOSED { color: #475569; background: #f1f5f9; border-color: #cbd5e1; }
    .src-link {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 7px;
      margin: 2px 4px 2px 0;
      border-radius: 5px;
      border: 1px solid var(--border);
      background: var(--bg-canvas);
      color: var(--accent);
      font-size: 12px;
      text-decoration: none;
    }
    .src-link:hover { background: var(--accent-soft); border-color: #bfdbfe; }
    .src-tag-kind {
      font-family: var(--font-mono);
      font-size: 10.5px;
      color: var(--ink-muted);
    }

    .topbar-actions {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .meta-strip {
      display: flex;
      align-items: center;
      gap: 14px;
      font-size: 12px;
      color: var(--ink-secondary);
      font-variant-numeric: tabular-nums;
    }

    .meta-strip strong {
      color: var(--ink-primary);
      font-weight: 600;
    }

    .btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      height: 34px;
      padding: 0 12px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--bg-canvas);
      color: var(--ink-primary);
      font-family: inherit;
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 150ms ease, border-color 150ms ease, color 150ms ease;
      text-decoration: none;
      white-space: nowrap;
    }

    .btn:hover:not(:disabled) {
      background: var(--bg-rail);
      border-color: #aeb7c4;
    }

    .btn:active:not(:disabled) {
      background: var(--bg-subtle);
    }

    .btn:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }

    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
      border-color: var(--accent-hover);
    }

    /* Main workspace */
    .workspace {
      display: grid;
      grid-template-columns: 380px 1fr;
      min-height: 0;
      overflow: hidden;
    }

    /* Left list rail */
    .rail {
      display: flex;
      flex-direction: column;
      background: var(--bg-rail);
      border-right: 1px solid var(--border);
      min-height: 0;
    }

    .rail-controls {
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 10px;
      background: var(--bg-rail);
    }

    .search-box {
      position: relative;
      display: flex;
      align-items: center;
    }

    .search-box svg {
      position: absolute;
      left: 10px;
      color: var(--ink-muted);
      pointer-events: none;
    }

    .search-input {
      width: 100%;
      height: 34px;
      padding: 0 10px 0 32px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--bg-canvas);
      color: var(--ink-primary);
      font-family: inherit;
      font-size: 13px;
    }

    .search-input::placeholder { color: var(--ink-muted); }

    .filter-row {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }

    .chip {
      height: 26px;
      padding: 0 9px;
      border-radius: 999px;
      border: 1px solid var(--border-strong);
      background: var(--bg-canvas);
      color: var(--ink-secondary);
      font-family: inherit;
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 150ms ease, color 150ms ease, border-color 150ms ease;
    }

    .chip:hover { background: var(--bg-hover); color: var(--ink-primary); }

    .chip[aria-pressed="true"] {
      background: var(--ink-primary);
      border-color: var(--ink-primary);
      color: #ffffff;
    }

    .cat-select {
      margin-left: auto;
      height: 26px;
      padding: 0 8px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--bg-canvas);
      color: var(--ink-primary);
      font-family: inherit;
      font-size: 12px;
    }

    .brief-list {
      flex: 1;
      overflow-y: auto;
      padding: 8px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .brief-item {
      width: 100%;
      text-align: left;
      padding: 12px 12px;
      border-radius: var(--radius-md);
      border: 1px solid transparent;
      background: transparent;
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 6px;
      transition: background-color 150ms ease, border-color 150ms ease;
      font-family: inherit;
    }

    .brief-item:hover {
      background: var(--bg-hover);
    }

    .brief-item.selected {
      background: var(--bg-canvas);
      border-color: var(--border-strong);
      box-shadow: var(--shadow-sm);
    }

    .item-meta {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 12px;
      color: var(--ink-muted);
      font-variant-numeric: tabular-nums;
    }

    .item-meta-left {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .item-title {
      margin: 0;
      font-size: 13.5px;
      font-weight: 600;
      line-height: 1.45;
      color: var(--ink-primary);
      display: -webkit-box;
      -webkit-line-clamp: 2;
      -webkit-box-orient: vertical;
      overflow: hidden;
    }

    .item-source {
      font-size: 12px;
      color: var(--ink-secondary);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    /* Severity badge */
    .sev {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 1px 7px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.02em;
      border: 1px solid transparent;
      line-height: 1.6;
    }

    .sev-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: currentColor;
    }

    .sev-CRITICAL { color: var(--crit-ink); background: var(--crit-bg); border-color: var(--crit-border); }
    .sev-HIGH     { color: var(--high-ink); background: var(--high-bg); border-color: var(--high-border); }
    .sev-MEDIUM   { color: var(--med-ink);  background: var(--med-bg);  border-color: var(--med-border); }
    .sev-LOW      { color: var(--low-ink);  background: var(--low-bg);  border-color: var(--low-border); }
    .sev-INFO     { color: var(--info-ink); background: var(--info-bg); border-color: var(--info-border); }

    /* Right reading pane */
    .reader {
      overflow-y: auto;
      background: var(--bg-canvas);
      padding: 28px 40px 56px;
    }

    .reader-inner {
      max-width: 74ch;
      margin: 0 auto;
    }

    .status-banner {
      display: none;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 10px 14px;
      margin-bottom: 18px;
      border-radius: var(--radius-md);
      font-size: 13px;
      border: 1px solid var(--border);
      background: var(--bg-rail);
      color: var(--ink-primary);
    }

    .status-banner.visible { display: flex; }
    .status-banner.ok { background: var(--ok-bg); border-color: #bbf7d0; color: var(--ok-ink); }
    .status-banner.err { background: var(--crit-bg); border-color: var(--crit-border); color: var(--crit-ink); }

    .doc-header {
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
    }

    .doc-badges {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 10px;
    }

    .cat-pill {
      font-size: 12px;
      color: var(--ink-secondary);
      padding: 1px 8px;
      border-radius: 999px;
      background: var(--bg-subtle);
      border: 1px solid var(--border);
    }

    .doc-title {
      margin: 0 0 12px;
      font-size: 22px;
      font-weight: 700;
      line-height: 1.35;
      letter-spacing: -0.02em;
      color: var(--ink-primary);
    }

    .doc-meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 10px 18px;
      padding: 12px 14px;
      border-radius: var(--radius-md);
      background: var(--bg-rail);
      border: 1px solid var(--border);
      font-size: 12.5px;
    }

    .meta-cell-label {
      color: var(--ink-muted);
      font-size: 11.5px;
      margin-bottom: 2px;
    }

    .meta-cell-val {
      color: var(--ink-primary);
      font-weight: 500;
      font-variant-numeric: tabular-nums;
      word-break: break-word;
    }

    .doc-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      margin-top: 14px;
    }

    .tldr-box {
      margin-top: 22px;
      padding: 14px 16px;
      border-radius: var(--radius-md);
      background: var(--accent-soft);
      border: 1px solid #bfdbfe;
      color: #1e3a8a;
      font-size: 14px;
      line-height: 1.65;
    }

    .tldr-label {
      font-size: 12px;
      font-weight: 650;
      margin-bottom: 4px;
      color: var(--accent);
    }

    .section {
      margin-top: 28px;
    }

    .section h2 {
      margin: 0 0 10px;
      font-size: 15.5px;
      font-weight: 650;
      color: var(--ink-primary);
      letter-spacing: -0.01em;
    }

    .prose {
      margin: 0;
      color: #24292f;
      white-space: pre-line;
      line-height: 1.75;
    }

    .bullet-list {
      margin: 0;
      padding-left: 20px;
      display: flex;
      flex-direction: column;
      gap: 6px;
      color: #24292f;
    }

    .checklist {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .checklist li {
      display: flex;
      align-items: flex-start;
      gap: 10px;
      padding: 10px 12px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--bg-canvas);
      transition: background-color 150ms ease;
    }

    .checklist li.checked {
      background: var(--bg-rail);
      color: var(--ink-muted);
      text-decoration: line-through;
    }

    .checklist input[type="checkbox"] {
      margin-top: 3px;
      width: 15px;
      height: 15px;
      accent-color: var(--accent);
      cursor: pointer;
      flex-shrink: 0;
    }

    .checklist label {
      cursor: pointer;
      flex: 1;
    }

    .social-box {
      border: 1px solid var(--border-strong);
      border-radius: var(--radius-md);
      background: var(--bg-rail);
      overflow: hidden;
    }

    .social-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 8px 12px;
      border-bottom: 1px solid var(--border);
      font-size: 12px;
      color: var(--ink-secondary);
      font-weight: 500;
    }

    .social-text {
      margin: 0;
      padding: 12px 14px;
      font-family: var(--font-sans);
      font-size: 13.5px;
      line-height: 1.65;
      white-space: pre-wrap;
      color: var(--ink-primary);
    }

    .ref-list {
      list-style: none;
      margin: 0;
      padding: 0;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .ref-list a {
      color: var(--accent);
      text-decoration: underline;
      text-underline-offset: 3px;
      word-break: break-all;
    }

    .disclaimer {
      margin-top: 32px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      font-size: 12px;
      color: var(--ink-muted);
    }

    .empty-state {
      padding: 48px 24px;
      text-align: center;
      color: var(--ink-secondary);
    }

    .empty-state h3 {
      margin: 0 0 8px;
      font-size: 16px;
      color: var(--ink-primary);
    }

    .empty-state p {
      margin: 0 0 16px;
      font-size: 13.5px;
    }

    .mono { font-family: var(--font-mono); font-size: 12px; }

    /* Digest inline panel */
    .digest-panel {
      margin-top: 16px;
      border: 1px solid var(--border-strong);
      border-radius: var(--radius-md);
      background: var(--bg-rail);
      display: none;
    }

    .digest-panel.open { display: block; }

    .digest-pre {
      margin: 0;
      padding: 14px 16px;
      max-height: 360px;
      overflow: auto;
      font-family: var(--font-mono);
      font-size: 12px;
      line-height: 1.6;
      white-space: pre-wrap;
      color: var(--ink-primary);
    }

    @media (max-width: 900px) {
      .workspace {
        grid-template-columns: 1fr;
        grid-template-rows: 42vh 1fr;
      }
      .rail { border-right: none; border-bottom: 1px solid var(--border); }
      .reader { padding: 20px 18px 40px; }
      .meta-strip { display: none; }
    }
  </style>
</head>
<body>
  <div class="app-shell">
    <header class="topbar">
      <div class="brand">
        <span class="brand-icon" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="m9 12 2 2 4-4"/>
          </svg>
        </span>
        <h1 class="brand-title">Crypto Security Intelligence</h1>
        <div class="topbar-tabs" role="tablist" aria-label="视图切换">
          <button class="tab-btn" id="tabBriefs" role="tab" aria-selected="true" type="button">实时安全情报</button>
          <button class="tab-btn" id="tabWallets" role="tab" aria-selected="false" type="button">钱包 PR &amp; 情报源 (<span id="prCount">0</span>)</button>
          <button class="tab-btn" id="tabMemories" role="tab" aria-selected="false" type="button">长期安全记忆库 (<span id="memCount">0</span>)</button>
        </div>
      </div>

      <div class="topbar-actions">
        <div class="meta-strip" id="metaStrip">
          <span>已归档 <strong id="totalCount">0</strong> 条</span>
          <span>极高/高危 <strong id="highCount">0</strong> 条</span>
          <span id="lastRunLabel">上次同步：—</span>
        </div>
        <button class="btn" id="digestBtn" type="button">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>
          社区周报汇总
        </button>
        <button class="btn btn-primary" id="refreshBtn" type="button">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
          抓取最新线上情报
        </button>
      </div>
    </header>

    <div class="workspace">
      <aside class="rail" aria-label="安全情报列表">
        <div class="rail-controls">
          <div class="search-box">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
            <input id="searchInput" class="search-input" type="search" placeholder="搜索漏洞标题、组件、地址或来源…" aria-label="搜索情报" />
          </div>
          <div class="filter-row">
            <button class="chip" data-sev="ALL" aria-pressed="true" type="button">全部</button>
            <button class="chip" data-sev="CRITICAL" aria-pressed="false" type="button">CRITICAL</button>
            <button class="chip" data-sev="HIGH" aria-pressed="false" type="button">HIGH</button>
            <button class="chip" data-sev="MEDIUM" aria-pressed="false" type="button">MEDIUM</button>
            <select id="categorySelect" class="cat-select" aria-label="按分类筛选">
              <option value="ALL">全部分类</option>
            </select>
          </div>
        </div>
        <div class="brief-list" id="briefList" role="listbox" aria-label="情报简报列表"></div>
      </aside>

      <main class="reader" id="readerPane">
        <div class="reader-inner">
          <div id="statusBanner" class="status-banner" role="status">
            <span id="statusText"></span>
            <button class="btn" id="closeBannerBtn" type="button" style="height:26px;font-size:12px;">关闭</button>
          </div>

          <section id="digestPanel" class="digest-panel" aria-label="社区汇总预览">
            <div class="social-header">
              <span>多事件社区汇总（Markdown，可直接复制到公众号 / Notion / 论坛）</span>
              <div style="display:flex;gap:6px;">
                <button class="btn" id="copyDigestBtn" type="button" style="height:26px;font-size:12px;">复制汇总</button>
                <button class="btn" id="closeDigestBtn" type="button" style="height:26px;font-size:12px;">收起</button>
              </div>
            </div>
            <pre id="digestContent" class="digest-pre"></pre>
          </section>

          <article id="detailView"></article>
        </div>
      </main>
    </div>
  </div>

  <script>
    const state = {
      view: "briefs", // "briefs" | "wallets" | "memories"
      briefs: [],
      walletPrs: [],
      sources: [],
      xLiveEnabled: false,
      githubTokenConfigured: false,
      storageBackend: "本地 SQLite",
      memories: [],
      runs: [],
      selectedId: null,
      selectedPrId: "__OVERVIEW__",
      selectedMemoryId: null,
      severity: "ALL",
      category: "ALL",
      query: ""
    };

    const SEV_LABELS = {
      CRITICAL: "CRITICAL · 极高危",
      HIGH: "HIGH · 高危",
      MEDIUM: "MEDIUM · 中危",
      LOW: "LOW · 低危",
      INFO: "INFO · 提示"
    };

    function escapeHtml(str) {
      return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    function renderStructuredBlock(text) {
      const lines = String(text ?? "").split("\\n");
      let html = "";
      let i = 0;
      while (i < lines.length) {
        const line = lines[i].trim();
        if (line.startsWith("|") && line.endsWith("|") && i + 1 < lines.length && /^\\|[\\s:\\-|]+\\|$/.test(lines[i + 1].trim())) {
          const headerCells = line.slice(1, -1).split("|").map((c) => c.trim());
          i += 2;
          const rows = [];
          while (i < lines.length && lines[i].trim().startsWith("|") && lines[i].trim().endsWith("|")) {
            rows.push(lines[i].trim().slice(1, -1).split("|").map((c) => c.trim()));
            i += 1;
          }
          html += '<table class="md-table"><thead><tr>' +
            headerCells.map((h) => `<th>${escapeHtml(h)}</th>`).join("") +
            "</tr></thead><tbody>" +
            rows.map((r) => "<tr>" + r.map((c) => `<td>${escapeHtml(c)}</td>`).join("") + "</tr>").join("") +
            "</tbody></table>";
          continue;
        }
        if (line) {
          html += `<p class="prose" style="margin-bottom:8px;">${escapeHtml(lines[i])}</p>`;
        }
        i += 1;
      }
      return html;
    }

    function showBanner(message, kind = "") {
      const banner = document.getElementById("statusBanner");
      const text = document.getElementById("statusText");
      banner.className = "status-banner visible " + kind;
      text.textContent = message;
    }

    function hideBanner() {
      document.getElementById("statusBanner").className = "status-banner";
    }

    function getCheckState(fp, idx) {
      return localStorage.getItem(`sec_check_${fp}_${idx}`) === "1";
    }

    function setCheckState(fp, idx, checked) {
      localStorage.setItem(`sec_check_${fp}_${idx}`, checked ? "1" : "0");
    }

    function filteredBriefs() {
      const q = state.query.trim().toLowerCase();
      return state.briefs.filter((row) => {
        if (state.severity !== "ALL" && row.severity !== state.severity) return false;
        if (state.category !== "ALL" && row.category !== state.category) return false;
        if (!q) return true;
        const b = row.brief || {};
        const hay = [
          row.title,
          row.category,
          row.severity,
          b.source_name,
          b.root_cause_summary,
          b.community_tldr,
          ...(b.affected_scope || [])
        ].join(" ").toLowerCase();
        return hay.includes(q);
      });
    }

    function populateCategories() {
      const select = document.getElementById("categorySelect");
      const current = state.category;
      const cats = Array.from(new Set(state.briefs.map((r) => r.category).filter(Boolean))).sort();
      select.innerHTML = '<option value="ALL">全部分类</option>' +
        cats.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join("");
      select.value = cats.includes(current) ? current : "ALL";
      state.category = select.value;
    }

    function updateMetaStrip() {
      document.getElementById("totalCount").textContent = String(state.briefs.length);
      document.getElementById("prCount").textContent = String(state.walletPrs.length);
      document.getElementById("memCount").textContent = String(state.memories.length);
      const high = state.briefs.filter((r) => r.severity === "CRITICAL" || r.severity === "HIGH").length;
      document.getElementById("highCount").textContent = String(high);
      const lastRun = state.runs[0];
      const label = document.getElementById("lastRunLabel");
      if (lastRun && lastRun.finished_at) {
        label.textContent = "上次同步：" + lastRun.finished_at.replace("T", " ").replace("+00:00", " UTC");
      } else {
        label.textContent = "上次同步：—";
      }
    }

    function switchView(view, targetId = null) {
      state.view = view;
      if (view === "memories" && targetId) state.selectedMemoryId = targetId;
      if (view === "wallets" && targetId) state.selectedPrId = targetId;
      if (view === "briefs" && targetId) state.selectedId = targetId;
      document.getElementById("tabBriefs").setAttribute("aria-selected", String(view === "briefs"));
      document.getElementById("tabWallets").setAttribute("aria-selected", String(view === "wallets"));
      document.getElementById("tabMemories").setAttribute("aria-selected", String(view === "memories"));
      renderList();
    }

    function prStateFromRow(row) {
      const title = String(row.title || "");
      if (title.includes("MERGED")) return "MERGED";
      if (title.includes("CLOSED")) return "CLOSED";
      return "OPEN";
    }

    function filteredWalletPrs() {
      const q = state.query.trim().toLowerCase();
      return state.walletPrs.filter((row) => {
        if (!q) return true;
        const raw = row.raw || {};
        const hay = [
          row.title, row.source_name, row.published_at,
          raw.summary, raw.content, ...(raw.tags || [])
        ].join(" ").toLowerCase();
        return hay.includes(q);
      });
    }

    function renderWalletSourcesOverview() {
      const el = document.getElementById("detailView");
      const vendorMap = new Map();
      const generalSources = [];

      state.sources.forEach((s) => {
        const vendor = s.extra && s.extra.vendor;
        if (vendor) {
          if (!vendorMap.has(vendor)) {
            vendorMap.set(vendor, {
              name: vendor,
              type: (s.extra && s.extra.vendor_type) || "钱包/安全机构",
              prs: [],
              advisories: [],
              blogs: [],
              x: []
            });
          }
          const g = vendorMap.get(vendor);
          if (s.kind === "github_prs" || s.kind === "github_releases") g.prs.push(s);
          else if (s.kind === "github_advisories") g.advisories.push(s);
          else if (s.kind === "x_timeline") g.x.push(s);
          else g.blogs.push(s);
        } else {
          generalSources.push(s);
        }
      });

      const ghRepoLink = (s) => {
        const repo = (s.extra && s.extra.repo) || s.name;
        const href = s.kind === "github_prs"
          ? `https://github.com/${repo}/pulls`
          : `https://github.com/${repo}/security/advisories`;
        const tag = s.kind === "github_prs" ? "PR" : "GHSA";
        return `<a class="src-link" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer"><span class="src-tag-kind">${tag}</span>${escapeHtml(repo)}</a>`;
      };

      const vendorRows = Array.from(vendorMap.values()).map((v) => {
        const ghLinks = [...v.prs.map(ghRepoLink), ...v.advisories.map(ghRepoLink)].join("");
        const mediaLinks = [
          ...v.blogs.map((b) => `<a class="src-link" href="${escapeHtml(b.url)}" target="_blank" rel="noopener noreferrer"><span class="src-tag-kind">RSS</span>${escapeHtml(b.name)}</a>`),
          ...v.x.map((x) => {
            const h = (x.extra && x.extra.handle) || x.name;
            return `<a class="src-link" href="${escapeHtml(x.url)}" target="_blank" rel="noopener noreferrer"><span class="src-tag-kind">X</span>@${escapeHtml(h)}</a>`;
          })
        ].join("");
        return `
          <tr>
            <td><strong>${escapeHtml(v.name)}</strong><div style="font-size:11.5px;color:var(--ink-muted);">${escapeHtml(v.type)}</div></td>
            <td>${ghLinks || '<span style="color:var(--ink-muted);">—</span>'}</td>
            <td>${mediaLinks || '<span style="color:var(--ink-muted);">—</span>'}</td>
          </tr>`;
      }).join("");

      const generalRows = generalSources.map((s) => `
        <tr>
          <td><strong>${escapeHtml(s.name)}</strong></td>
          <td class="mono">${escapeHtml(s.kind)}</td>
          <td><a class="src-link" href="${escapeHtml(s.url)}" target="_blank" rel="noopener noreferrer">访问源地址</a></td>
        </tr>`).join("");

      const ghStatus = state.githubTokenConfigured ? "GitHub Token 已配置（5,000 次/小时）" : "未配置 GITHUB_TOKEN（建议配置以防限流）";
      const xStatus = state.xLiveEnabled ? "X/Twitter 自动抓取已启用" : "X 账号已收录直达链接（在 .env 填入 X_BEARER_TOKEN 或 RSSHUB_BASE_URL 即可自动抓取推文）";

      el.innerHTML = `
        <header class="doc-header">
          <div class="doc-badges">
            <span class="cat-pill">已接入 ${state.sources.length} 个监控源</span>
            <span class="cat-pill">已捕获 ${state.walletPrs.length} 条安全相关 PR</span>
          </div>
          <h1 class="doc-title">各大钱包厂商 GitHub PR 与官方媒体监控矩阵</h1>
          <div class="doc-meta-grid">
            <div>
              <div class="meta-cell-label">数据存储后端</div>
              <div class="meta-cell-val">${escapeHtml(state.storageBackend)}</div>
            </div>
            <div>
              <div class="meta-cell-label">GitHub PR / Advisory 状态</div>
              <div class="meta-cell-val">${escapeHtml(ghStatus)}</div>
            </div>
            <div>
              <div class="meta-cell-label">官方 X (Twitter) 渠道状态</div>
              <div class="meta-cell-val">${escapeHtml(xStatus)}</div>
            </div>
          </div>
        </header>

        <section class="section">
          <h2>主流硬件钱包 / 软件钱包 / 多签与实时预警渠道</h2>
          <table class="md-table">
            <thead>
              <tr>
                <th style="width:150px;">厂商 / 机构</th>
                <th>GitHub 一手仓库（Security PRs &amp; Advisories）</th>
                <th>官方博客 &amp; X (Twitter) 渠道</th>
              </tr>
            </thead>
            <tbody>${vendorRows}</tbody>
          </table>
        </section>

        <section class="section">
          <h2>其他底层协议、事件复盘与窃密木马情报源（${generalSources.length} 个）</h2>
          <table class="md-table">
            <thead>
              <tr>
                <th>情报源名称</th>
                <th style="width:150px;">采集器类型</th>
                <th style="width:120px;">入口</th>
              </tr>
            </thead>
            <tbody>${generalRows}</tbody>
          </table>
        </section>
      `;
    }

    function renderWalletPrDetail(row) {
      if (!row) {
        renderWalletSourcesOverview();
        return;
      }
      const el = document.getElementById("detailView");
      const raw = row.raw || {};
      const prState = prStateFromRow(row);
      const tagsHtml = (raw.tags || []).map((t) => `<span class="cat-pill">${escapeHtml(t)}</span>`).join("");
      const jumpBtn = row.has_brief
        ? `<button class="btn btn-primary" id="jumpBriefBtn" type="button">查看 AI 生成的中文安全简报</button>`
        : `<span class="cat-pill">已入库监测（点击右上角抓取可按配额触发 AI 深度分析）</span>`;

      el.innerHTML = `
        <header class="doc-header">
          <div class="doc-badges">
            <span class="pr-badge pr-${prState}">${prState}</span>
            <span class="cat-pill mono">${escapeHtml(row.source_kind)}</span>
            <span class="cat-pill">${escapeHtml(row.source_name)}</span>
          </div>
          <h1 class="doc-title">${escapeHtml(row.title)}</h1>
          <div class="doc-meta-grid">
            <div>
              <div class="meta-cell-label">更新 / 合并日期</div>
              <div class="meta-cell-val">${escapeHtml(row.published_at)}</div>
            </div>
            <div>
              <div class="meta-cell-label">来源仓库</div>
              <div class="meta-cell-val">${escapeHtml(row.source_name)}</div>
            </div>
            <div>
              <div class="meta-cell-label">AI 简报状态</div>
              <div class="meta-cell-val">${row.has_brief ? "已生成中文社区简报" : "已记录一手 PR 动态"}</div>
            </div>
          </div>
          <div class="doc-actions">
            <a class="btn btn-primary" href="${escapeHtml(row.url)}" target="_blank" rel="noopener noreferrer">在 GitHub 查看原始 PR</a>
            ${row.has_brief ? jumpBtn : ""}
          </div>
          <div class="doc-badges" style="margin-top:12px;margin-bottom:0;">${tagsHtml}</div>
        </header>

        <div class="tldr-box">
          <div class="tldr-label">一手 PR 安全信号摘要</div>
          <div>${escapeHtml(raw.summary || "")}</div>
        </div>

        <section class="section">
          <h2>PR 详细信息与描述</h2>
          <p class="prose">${escapeHtml(raw.content || "")}</p>
        </section>
      `;

      const jb = document.getElementById("jumpBriefBtn");
      if (jb) {
        jb.addEventListener("click", () => switchView("briefs", row.fingerprint));
      }
    }

    function filteredMemories() {
      const q = state.query.trim().toLowerCase();
      return state.memories.filter((m) => {
        if (state.severity !== "ALL" && m.severity !== state.severity) return false;
        if (!q) return true;
        const hay = [
          m.memory_id, m.title, m.category, m.summary,
          m.root_cause_pattern, m.risk_boundaries, m.engineering_defense,
          ...(m.tags || []), ...(m.reusable_lessons || [])
        ].join(" ").toLowerCase();
        return hay.includes(q);
      });
    }

    function renderMemoryDetail(m) {
      const el = document.getElementById("detailView");
      if (!m) {
        el.innerHTML = `
          <div class="empty-state">
            <h3>长期安全记忆库为空或无匹配记录</h3>
            <p>可将重要官方 Post-mortem 存入 knowledge/cases/ 目录并同步。</p>
          </div>`;
        return;
      }
      const tagsHtml = (m.tags || []).map((t) => `<span class="cat-pill">${escapeHtml(t)}</span>`).join("");
      const lessonsHtml = (m.reusable_lessons || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("");
      const refsHtml = (m.official_references || m.official_sources || [])
        .map((u) => `<li><a href="${escapeHtml(u)}" target="_blank" rel="noopener noreferrer">${escapeHtml(u)}</a></li>`)
        .join("");

      el.innerHTML = `
        <header class="doc-header">
          <div class="doc-badges">
            <span class="sev sev-${escapeHtml(m.severity)}">
              <span class="sev-dot"></span>${escapeHtml(SEV_LABELS[m.severity] || m.severity)}
            </span>
            <span class="cat-pill">${escapeHtml(m.category)}</span>
            <span class="cat-pill mono">LONG-TERM MEMORY</span>
          </div>
          <h1 class="doc-title">${escapeHtml(m.title)}</h1>
          <div class="doc-meta-grid">
            <div>
              <div class="meta-cell-label">报告发布日期</div>
              <div class="meta-cell-val">${escapeHtml(m.incident_date)}</div>
            </div>
            <div>
              <div class="meta-cell-label">记忆 ID</div>
              <div class="meta-cell-val mono">${escapeHtml(m.memory_id)}</div>
            </div>
            <div>
              <div class="meta-cell-label">召回机制</div>
              <div class="meta-cell-val">新情报分析时自动检索注入</div>
            </div>
          </div>
          <div class="doc-badges" style="margin-top:12px;margin-bottom:0;">${tagsHtml}</div>
        </header>

        <div class="tldr-box">
          <div class="tldr-label">案例核心概要</div>
          <div>${escapeHtml(m.summary)}</div>
        </div>

        <section class="section">
          <h2>根因模式与结构性盲区（防御视角）</h2>
          ${renderStructuredBlock(m.root_cause_pattern)}
        </section>

        <section class="section">
          <h2>量化风险与安全边界统计</h2>
          ${renderStructuredBlock(m.risk_boundaries)}
        </section>

        <section class="section">
          <h2>链上应急冻结与恢复工程思路</h2>
          ${renderStructuredBlock(m.engineering_defense)}
        </section>

        <section class="section">
          <h2>Agent 可复用长期防御经验（Reusable Lessons）</h2>
          <ol class="bullet-list">${lessonsHtml}</ol>
        </section>

        <section class="section">
          <h2>官方权威参考源</h2>
          <ul class="ref-list">${refsHtml}</ul>
        </section>
      `;
    }

    function renderList() {
      const listEl = document.getElementById("briefList");
      if (state.view === "wallets") {
        const prs = filteredWalletPrs();
        const overviewSelected = state.selectedPrId === "__OVERVIEW__";
        const overviewItem = `
          <button class="brief-item ${overviewSelected ? "selected" : ""}" type="button" role="option" aria-selected="${overviewSelected}" data-prid="__OVERVIEW__">
            <div class="item-meta">
              <div class="item-meta-left">
                <span class="cat-pill">总览矩阵</span>
                <span>${state.sources.length} 个监控源</span>
              </div>
              <span>GitHub + X + RSS</span>
            </div>
            <h3 class="item-title">各大钱包厂商监控矩阵与官方渠道目录</h3>
            <div class="item-source">Ledger · Trezor · OneKey · Keystone · Coldcard · BitBox · MetaMask · Rabby · Safe</div>
          </button>`;

        const prItems = prs.map((row) => {
          const selected = row.fingerprint === state.selectedPrId;
          const prState = prStateFromRow(row);
          return `
            <button class="brief-item ${selected ? "selected" : ""}" type="button" role="option" aria-selected="${selected}" data-prid="${escapeHtml(row.fingerprint)}">
              <div class="item-meta">
                <div class="item-meta-left">
                  <span class="pr-badge pr-${prState}">${prState}</span>
                  ${row.has_brief ? '<span class="cat-pill">已分析</span>' : ''}
                </div>
                <span>${escapeHtml(row.published_at)}</span>
              </div>
              <h3 class="item-title">${escapeHtml(row.title)}</h3>
              <div class="item-source">${escapeHtml(row.source_name)}</div>
            </button>`;
        }).join("");

        listEl.innerHTML = overviewItem + (prItems || `<div class="empty-state" style="padding:24px 12px;"><p>暂未捕获钱包 PR，请点击右上角「抓取最新线上情报」。</p></div>`);
        listEl.querySelectorAll(".brief-item").forEach((btn) => {
          btn.addEventListener("click", () => {
            state.selectedPrId = btn.dataset.prid;
            renderList();
          });
        });

        if (state.selectedPrId === "__OVERVIEW__") {
          renderWalletSourcesOverview();
        } else {
          const found = prs.find((p) => p.fingerprint === state.selectedPrId);
          renderWalletPrDetail(found || null);
        }
        return;
      }

      if (state.view === "memories") {
        const mems = filteredMemories();
        if (!mems.length) {
          listEl.innerHTML = `<div class="empty-state"><h3>没有匹配的记忆案例</h3><p>清空搜索关键词查看全部长期记忆。</p></div>`;
          renderMemoryDetail(null);
          return;
        }
        if (!mems.some((m) => m.memory_id === state.selectedMemoryId)) {
          state.selectedMemoryId = mems[0].memory_id;
        }
        listEl.innerHTML = mems.map((m) => {
          const selected = m.memory_id === state.selectedMemoryId;
          return `
            <button class="brief-item ${selected ? "selected" : ""}" type="button" role="option" aria-selected="${selected}" data-mid="${escapeHtml(m.memory_id)}">
              <div class="item-meta">
                <div class="item-meta-left">
                  <span class="sev sev-${escapeHtml(m.severity)}"><span class="sev-dot"></span>${escapeHtml(m.severity)}</span>
                  <span>${escapeHtml(m.category)}</span>
                </div>
                <span>${escapeHtml(m.incident_date)}</span>
              </div>
              <h3 class="item-title">${escapeHtml(m.title)}</h3>
              <div class="item-source mono">${escapeHtml(m.memory_id)}</div>
            </button>`;
        }).join("");
        listEl.querySelectorAll(".brief-item").forEach((btn) => {
          btn.addEventListener("click", () => {
            state.selectedMemoryId = btn.dataset.mid;
            renderList();
          });
        });
        renderMemoryDetail(mems.find((m) => m.memory_id === state.selectedMemoryId) || null);
        return;
      }

      const items = filteredBriefs();
      if (!items.length) {
        listEl.innerHTML = `
          <div class="empty-state">
            <h3>没有匹配的安全简报</h3>
            <p>尝试切换筛选条件，或点击右上角抓取最新线上公开情报。</p>
          </div>`;
        renderDetail(null);
        return;
      }

      if (!items.some((r) => r.fingerprint === state.selectedId)) {
        state.selectedId = items[0].fingerprint;
      }

      listEl.innerHTML = items.map((row) => {
        const selected = row.fingerprint === state.selectedId;
        const b = row.brief || {};
        return `
          <button
            class="brief-item ${selected ? "selected" : ""}"
            type="button"
            role="option"
            aria-selected="${selected}"
            data-fp="${escapeHtml(row.fingerprint)}"
          >
            <div class="item-meta">
              <div class="item-meta-left">
                <span class="sev sev-${escapeHtml(row.severity)}">
                  <span class="sev-dot"></span>${escapeHtml(row.severity)}
                </span>
                <span>${escapeHtml(row.category)}</span>
              </div>
              <span>${escapeHtml(row.incident_date)}</span>
            </div>
            <h3 class="item-title">${escapeHtml(row.title)}</h3>
            <div class="item-source">${escapeHtml(b.source_name || "")}</div>
          </button>`;
      }).join("");

      listEl.querySelectorAll(".brief-item").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.selectedId = btn.dataset.fp;
          renderList();
        });
      });

      const selectedRow = items.find((r) => r.fingerprint === state.selectedId);
      renderDetail(selectedRow || null);
    }

    function buildSocialDraft(b) {
      const sevLabel = SEV_LABELS[b.severity] || b.severity;
      const firstRem = (b.remediation_steps && b.remediation_steps[0]) || "请立即按官方公告升级修复";
      return [
        `Crypto 安全预警 | ${b.title}`,
        `风险等级：${sevLabel}`,
        `事件要点：${b.community_tldr}`,
        `核心防护：${firstRem}`,
        `完整防御自查指南已归档。DYOR & Stay SAFU #CryptoSecurity`
      ].join("\\n");
    }

    function renderDetail(row) {
      const el = document.getElementById("detailView");
      if (!row) {
        el.innerHTML = `
          <div class="empty-state">
            <h3>暂无已归档的实时安全简报</h3>
            <p>点击右上角「抓取最新线上情报」立即从 54 个权威源拉取并生成中文简报，或切换顶部「长期安全记忆库」查看已预装的 10 份经典复盘案例。</p>
          </div>`;
        return;
      }

      const b = row.brief;
      const fp = row.fingerprint;
      const socialDraft = buildSocialDraft(b);

      const timelineHtml = (b.timeline || []).map((t) => `<li>${escapeHtml(t)}</li>`).join("");
      const scopeHtml = (b.affected_scope || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("");
      const remediationHtml = (b.remediation_steps || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("");
      const checklistHtml = (b.self_check_steps || []).map((step, idx) => {
        const checked = getCheckState(fp, idx);
        const cid = `chk_${fp}_${idx}`;
        return `
          <li class="${checked ? "checked" : ""}">
            <input type="checkbox" id="${cid}" data-idx="${idx}" ${checked ? "checked" : ""} />
            <label for="${cid}">${escapeHtml(step)}</label>
          </li>`;
      }).join("");
      const refsHtml = (b.official_references || []).length
        ? b.official_references.map((u) => `<li><a href="${escapeHtml(u)}" target="_blank" rel="noopener noreferrer">${escapeHtml(u)}</a></li>`).join("")
        : `<li>请查阅相关项目官方安全公告渠道</li>`;

      const recalledHtml = (b.recalled_memories || []).length
        ? `<section class="section">
            <h2>关联历史安全记忆（Agent Memory Recall）</h2>
            <div style="display:flex;flex-wrap:wrap;gap:8px;">
              ${b.recalled_memories.map((entry) => {
                const mid = String(entry).split("|")[0].trim();
                return `<button class="memory-pill" type="button" data-jump-mid="${escapeHtml(mid)}">${escapeHtml(entry)}</button>`;
              }).join("")}
            </div>
          </section>`
        : "";

      el.innerHTML = `
        <header class="doc-header">
          <div class="doc-badges">
            <span class="sev sev-${escapeHtml(b.severity)}">
              <span class="sev-dot"></span>${escapeHtml(SEV_LABELS[b.severity] || b.severity)}
            </span>
            <span class="cat-pill">${escapeHtml(b.category)}</span>
            <span class="cat-pill mono">${escapeHtml(b.analyzer_mode || "heuristic")}</span>
          </div>
          <h1 class="doc-title">${escapeHtml(b.title)}</h1>
          <div class="doc-meta-grid">
            <div>
              <div class="meta-cell-label">事件日期</div>
              <div class="meta-cell-val">${escapeHtml(b.incident_date)}</div>
            </div>
            <div>
              <div class="meta-cell-label">情报来源</div>
              <div class="meta-cell-val">${escapeHtml(b.source_name)}</div>
            </div>
            <div>
              <div class="meta-cell-label">修复状态</div>
              <div class="meta-cell-val">${escapeHtml(b.patch_status)}</div>
            </div>
            <div>
              <div class="meta-cell-label">记录指纹</div>
              <div class="meta-cell-val mono">${escapeHtml(fp.slice(0, 12))}</div>
            </div>
          </div>
          <div class="doc-actions">
            <button class="btn" id="copyMdBtn" type="button">复制完整 Markdown</button>
            <a class="btn" href="/api/briefs/${encodeURIComponent(fp)}/markdown?download=1">下载 .md 文档</a>
            <button class="btn" id="copySocialTopBtn" type="button">复制社区短文案</button>
            <button class="btn" id="reanalyzeBtn" type="button">结合最新记忆重新分析</button>
          </div>
        </header>

        <div class="tldr-box">
          <div class="tldr-label">一句话速览（TL;DR）</div>
          <div>${escapeHtml(b.community_tldr)}</div>
        </div>

        <section class="section">
          <h2>事件时间线</h2>
          <ul class="bullet-list">${timelineHtml}</ul>
        </section>

        <section class="section">
          <h2>技术成因简析（防御视角）</h2>
          <p class="prose">${escapeHtml(b.root_cause_summary)}</p>
        </section>

        <section class="section">
          <h2>影响范围与风险评估</h2>
          <ul class="bullet-list" style="margin-bottom:10px;">${scopeHtml}</ul>
          <p class="prose">${escapeHtml(b.impact_summary)}</p>
        </section>

        <section class="section">
          <h2>用户自查清单（勾选状态保存在本地浏览器）</h2>
          <ul class="checklist" id="selfCheckList">${checklistHtml}</ul>
        </section>

        <section class="section">
          <h2>官方修复与防护建议</h2>
          <ol class="bullet-list">${remediationHtml}</ol>
        </section>

        ${recalledHtml}

        <section class="section">
          <h2>社区分享短文案（X / Telegram 适用）</h2>
          <div class="social-box">
            <div class="social-header">
              <span>可直接发布的风险提示文案</span>
              <button class="btn" id="copySocialBtn" type="button" style="height:26px;font-size:12px;">一键复制</button>
            </div>
            <pre class="social-text" id="socialDraftPre">${escapeHtml(socialDraft)}</pre>
          </div>
        </section>

        <section class="section">
          <h2>官方参考来源</h2>
          <ul class="ref-list">${refsHtml}</ul>
        </section>

        <footer class="disclaimer">
          本简报由防御向 Crypto 安全情报 Agent 基于公开披露信息整理，仅用于社区风险预警、自查与防护升级，不包含任何漏洞利用（Exploit）或复现代码（PoC）。
        </footer>
      `;

      el.querySelectorAll('#selfCheckList input[type="checkbox"]').forEach((box) => {
        box.addEventListener("change", () => {
          const idx = Number(box.dataset.idx);
          setCheckState(fp, idx, box.checked);
          box.closest("li").classList.toggle("checked", box.checked);
        });
      });

      el.querySelectorAll("[data-jump-mid]").forEach((btn) => {
        btn.addEventListener("click", () => switchView("memories", btn.dataset.jumpMid));
      });

      const copySocial = async () => {
        await navigator.clipboard.writeText(socialDraft);
        showBanner("已复制社区短文案到剪贴板。", "ok");
      };
      document.getElementById("copySocialBtn").addEventListener("click", copySocial);
      document.getElementById("copySocialTopBtn").addEventListener("click", copySocial);

      document.getElementById("copyMdBtn").addEventListener("click", async () => {
        const res = await fetch(`/api/briefs/${encodeURIComponent(fp)}/markdown`);
        const md = await res.text();
        await navigator.clipboard.writeText(md);
        showBanner("已复制完整 Markdown 报告到剪贴板。", "ok");
      });

      document.getElementById("reanalyzeBtn").addEventListener("click", async () => {
        const btn = document.getElementById("reanalyzeBtn");
        btn.disabled = true;
        btn.textContent = "正在结合最新记忆重分析…";
        showBanner("正在结合最新长期安全记忆库重新分析该情报，请稍候…");
        try {
          const res = await fetch(`/api/briefs/${encodeURIComponent(fp)}/reanalyze`, { method: "POST" });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || "重分析失败");
          await loadData();
          showBanner(`重分析完成：当前定级 ${data.severity}，关联记忆 ${data.recalled_count} 条。`, "ok");
        } catch (err) {
          showBanner("重分析失败：" + err.message, "err");
        } finally {
          btn.disabled = false;
          btn.textContent = "结合最新记忆重新分析";
        }
      });
    }

    async function loadData() {
      try {
        const [briefRes, walletRes, memRes] = await Promise.all([
          fetch("/api/briefs"),
          fetch("/api/wallet-watch"),
          fetch("/api/memories")
        ]);
        const data = await briefRes.json();
        const walletData = await walletRes.json();
        const memData = await memRes.json();
        if (!briefRes.ok) {
          showBanner("后端存储读取失败：" + (data.error || briefRes.status), "err");
        } else if (!memRes.ok) {
          showBanner("长期记忆库读取失败：" + (memData.error || memRes.status), "err");
        } else if (walletData.startup_error) {
          showBanner("Firestore 初始化提示：" + walletData.startup_error, "err");
        }
        state.briefs = data.briefs || [];
        state.runs = data.runs || [];
        state.walletPrs = walletData.prs || [];
        state.sources = walletData.sources || [];
        state.xLiveEnabled = Boolean(walletData.x_live_enabled);
        state.githubTokenConfigured = Boolean(walletData.github_token_configured);
        state.storageBackend = walletData.storage_backend || "本地 SQLite";
        state.memories = memData.memories || [];
        populateCategories();
        updateMetaStrip();
        renderList();
      } catch (err) {
        showBanner("加载本地情报库失败：" + err.message, "err");
      }
    }

    document.getElementById("tabBriefs").addEventListener("click", () => switchView("briefs"));
    document.getElementById("tabWallets").addEventListener("click", () => switchView("wallets"));
    document.getElementById("tabMemories").addEventListener("click", () => switchView("memories"));

    document.getElementById("searchInput").addEventListener("input", (e) => {
      state.query = e.target.value;
      renderList();
    });

    document.querySelectorAll(".chip[data-sev]").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.severity = chip.dataset.sev;
        document.querySelectorAll(".chip[data-sev]").forEach((c) => {
          c.setAttribute("aria-pressed", String(c === chip));
        });
        renderList();
      });
    });

    document.getElementById("categorySelect").addEventListener("change", (e) => {
      state.category = e.target.value;
      renderList();
    });

    document.getElementById("closeBannerBtn").addEventListener("click", hideBanner);

    document.getElementById("refreshBtn").addEventListener("click", async () => {
      const btn = document.getElementById("refreshBtn");
      btn.disabled = true;
      const orig = btn.textContent;
      btn.textContent = "正在抓取并分析…";
      showBanner("正在从公开安全源抓取最新通告并进行防御向分析，请稍候…");
      try {
        const res = await fetch("/api/refresh", { method: "POST" });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "刷新失败");
        await loadData();
        const errNote = (data.errors && data.errors.length)
          ? `（部分源异常 ${data.errors.length} 项：${data.errors.slice(0, 2).join("；")}）`
          : "";
        showBanner(
          `同步完成：检查 ${data.sources_checked} 个情报源，抓取 ${data.items_collected} 条，筛选相关 ${data.items_relevant} 条，本次新增中文简报 ${data.items_new} 条${errNote}。`,
          data.errors && data.errors.length ? "" : "ok"
        );
      } catch (err) {
        showBanner("抓取失败：" + err.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    document.getElementById("digestBtn").addEventListener("click", async () => {
      const panel = document.getElementById("digestPanel");
      if (panel.classList.contains("open")) {
        panel.classList.remove("open");
        return;
      }
      const res = await fetch("/api/digest");
      const text = await res.text();
      document.getElementById("digestContent").textContent = text;
      panel.classList.add("open");
    });

    document.getElementById("closeDigestBtn").addEventListener("click", () => {
      document.getElementById("digestPanel").classList.remove("open");
    });

    document.getElementById("copyDigestBtn").addEventListener("click", async () => {
      const text = document.getElementById("digestContent").textContent;
      await navigator.clipboard.writeText(text);
      showBanner("已复制社区汇总 Markdown。", "ok");
    });

    loadData();
  </script>
</body>
</html>
"""


class DashboardApp:
    """Testable request router for the defensive crypto security web portal."""

    def __init__(self, config: AgentConfig, refresh_limit_new: int = 15) -> None:
        self.config = config
        self.refresh_limit_new = refresh_limit_new
        self.publisher = CommunityPublisher(config.reports_dir)
        self._refresh_lock = threading.Lock()
        self._startup_error = ""
        self.store, self.memory = create_storage_backends(config)

        # Keep container startup instant for Cloud Run PORT=8080 health checks:
        # for SQLite sync synchronously (instant), for remote Firestore seed asynchronously.
        if getattr(self.store, "backend_name", "sqlite") == "sqlite":
            self.memory.sync_from_directory()
        else:
            threading.Thread(
                target=self._safe_seed_memory,
                name="firestore-memory-seed",
                daemon=True,
            ).start()

    def _safe_seed_memory(self) -> None:
        try:
            synced = self.memory.sync_from_directory()
            logger.info("Background memory sync completed (%d new records).", synced)
        except Exception as exc:  # noqa: BLE001
            self._startup_error = str(exc)
            logger.exception("Background memory sync failed: %s", exc)

    def handle_get(
        self,
        raw_path: str,
    ) -> tuple[int, str, bytes, dict[str, str]]:
        parsed = urllib.parse.urlparse(raw_path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/healthz":
            payload = json.dumps(
                {
                    "status": "ok",
                    "storage_backend": getattr(self.store, "description", self.config.storage_backend),
                    "startup_error": self._startup_error,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            return (HTTPStatus.OK, "application/json; charset=utf-8", payload, {})

        if path in ("/", "/index.html"):
            return (
                HTTPStatus.OK,
                "text/html; charset=utf-8",
                DASHBOARD_HTML.encode("utf-8"),
                {},
            )

        if path == "/api/briefs":
            try:
                briefs = self.store.list_briefs(limit=200)
                runs = self.store.list_runs(limit=10)
                payload = json.dumps({"briefs": briefs, "runs": runs}, ensure_ascii=False).encode("utf-8")
                return (HTTPStatus.OK, "application/json; charset=utf-8", payload, {})
            except Exception as exc:  # noqa: BLE001
                logger.exception("GET /api/briefs failed")
                payload = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                return (HTTPStatus.INTERNAL_SERVER_ERROR, "application/json; charset=utf-8", payload, {})

        if path == "/api/wallet-watch":
            try:
                prs = self.store.list_advisories(
                    source_kinds=("github_prs", "github_releases"),
                    limit=150,
                )
            except Exception as exc:  # noqa: BLE001
                logger.exception("GET /api/wallet-watch failed to list advisories")
                prs = []
                self._startup_error = str(exc)
            sources_payload = [
                {
                    "name": s.name,
                    "kind": s.kind,
                    "url": s.url,
                    "enabled": s.enabled,
                    "tags": list(s.tags),
                    "extra": dict(s.extra),
                }
                for s in self.config.sources
            ]
            payload = json.dumps(
                {
                    "prs": prs,
                    "sources": sources_payload,
                    "x_live_enabled": bool(self.config.x_bearer_token or self.config.rsshub_base_url),
                    "github_token_configured": bool(self.config.github_token),
                    "storage_backend": getattr(self.store, "description", self.config.storage_backend),
                    "startup_error": self._startup_error,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            return (HTTPStatus.OK, "application/json; charset=utf-8", payload, {})

        if path == "/api/memories":
            try:
                self.memory.sync_from_directory()
                memories = [rec.to_dict() for rec in self.memory.list_all()]
                payload = json.dumps({"memories": memories}, ensure_ascii=False).encode("utf-8")
                return (HTTPStatus.OK, "application/json; charset=utf-8", payload, {})
            except Exception as exc:  # noqa: BLE001
                logger.exception("GET /api/memories failed")
                payload = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                return (HTTPStatus.INTERNAL_SERVER_ERROR, "application/json; charset=utf-8", payload, {})

        if path.startswith("/api/memories/"):
            mem_id = urllib.parse.unquote(path[len("/api/memories/") :]).strip("/")
            try:
                rec = self.memory.get(mem_id)
            except Exception as exc:  # noqa: BLE001
                logger.exception("GET /api/memories/%s failed", mem_id)
                payload = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                return (HTTPStatus.INTERNAL_SERVER_ERROR, "application/json; charset=utf-8", payload, {})
            if rec is None:
                payload = json.dumps({"error": "Memory not found"}).encode("utf-8")
                return (HTTPStatus.NOT_FOUND, "application/json; charset=utf-8", payload, {})
            payload = json.dumps(rec.to_dict(), ensure_ascii=False).encode("utf-8")
            return (HTTPStatus.OK, "application/json; charset=utf-8", payload, {})

        if path == "/api/digest":
            briefs = self.store.list_briefs(limit=20)
            digest_md = self.publisher.render_digest(briefs, limit=20)
            return (
                HTTPStatus.OK,
                "text/markdown; charset=utf-8",
                digest_md.encode("utf-8"),
                {},
            )

        if path.startswith("/api/briefs/") and path.endswith("/markdown"):
            fp = urllib.parse.unquote(path[len("/api/briefs/") : -len("/markdown")]).strip("/")
            match = next((r for r in self.store.list_briefs(limit=500) if r["fingerprint"] == fp), None)
            if match is None:
                payload = json.dumps({"error": "Brief not found"}).encode("utf-8")
                return (HTTPStatus.NOT_FOUND, "application/json; charset=utf-8", payload, {})
            report_path = Path(match["report_path"])
            if report_path.exists():
                md_text = report_path.read_text(encoding="utf-8")
                filename = report_path.name
            else:
                md_text = render_brief_markdown(_brief_from_row(match))
                filename = f"{match['incident_date']}_{fp[:8]}.md"
            headers: dict[str, str] = {}
            if query.get("download", ["0"])[0] == "1":
                headers["Content-Disposition"] = f'attachment; filename="{filename}"'
            return (
                HTTPStatus.OK,
                "text/markdown; charset=utf-8",
                md_text.encode("utf-8"),
                headers,
            )

        payload = json.dumps({"error": "Not found"}).encode("utf-8")
        return (HTTPStatus.NOT_FOUND, "application/json; charset=utf-8", payload, {})

    def handle_post(self, raw_path: str) -> tuple[int, str, bytes, dict[str, str]]:
        parsed = urllib.parse.urlparse(raw_path)
        if parsed.path.startswith("/api/briefs/") and parsed.path.endswith("/reanalyze"):
            fp = urllib.parse.unquote(
                parsed.path[len("/api/briefs/") : -len("/reanalyze")]
            ).strip("/")
            advisory = self.store.get_advisory(fp)
            if advisory is None:
                payload = json.dumps({"error": "Advisory not found"}, ensure_ascii=False).encode("utf-8")
                return (HTTPStatus.NOT_FOUND, "application/json; charset=utf-8", payload, {})
            try:
                self.memory.sync_from_directory()
                analyzer = DefensiveAnalyzer(self.config.llm, memory=self.memory)
                brief = analyzer.analyze(advisory)
                report_path = self.publisher.publish_brief(brief)
                self.store.save_brief(brief, str(report_path))
                self.publisher.update_index(self.store.list_briefs(limit=200))
                payload = json.dumps(
                    {
                        "fingerprint": brief.fingerprint,
                        "severity": brief.severity,
                        "title": brief.title,
                        "recalled_count": len(brief.recalled_memories),
                        "report_path": str(report_path),
                    },
                    ensure_ascii=False,
                ).encode("utf-8")
                return (HTTPStatus.OK, "application/json; charset=utf-8", payload, {})
            except Exception as exc:  # noqa: BLE001
                logger.exception("Brief reanalysis failed")
                payload = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                return (HTTPStatus.INTERNAL_SERVER_ERROR, "application/json; charset=utf-8", payload, {})

        if parsed.path != "/api/refresh":
            payload = json.dumps({"error": "Not found"}).encode("utf-8")
            return (HTTPStatus.NOT_FOUND, "application/json; charset=utf-8", payload, {})
        if not self.config.sources:
            payload = json.dumps(
                {"error": "未配置情报源，请先检查 config/sources.json"},
                ensure_ascii=False,
            ).encode("utf-8")
            return (HTTPStatus.BAD_REQUEST, "application/json; charset=utf-8", payload, {})
        if not self._refresh_lock.acquire(blocking=False):
            payload = json.dumps(
                {"error": "已有抓取任务正在执行，请稍候。"},
                ensure_ascii=False,
            ).encode("utf-8")
            return (HTTPStatus.CONFLICT, "application/json; charset=utf-8", payload, {})
        try:
            agent = CryptoSecurityAgent(self.config)
            summary = agent.run_once(limit_new=self.refresh_limit_new)
            payload = json.dumps(
                {
                    "run_id": summary.run_id,
                    "sources_checked": summary.sources_checked,
                    "items_collected": summary.items_collected,
                    "items_relevant": summary.items_relevant,
                    "items_new": summary.items_new,
                    "reports_generated": summary.reports_generated,
                    "errors": summary.errors,
                },
                ensure_ascii=False,
            ).encode("utf-8")
            return (HTTPStatus.OK, "application/json; charset=utf-8", payload, {})
        except Exception as exc:  # noqa: BLE001
            logger.exception("Web refresh failed")
            payload = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
            return (HTTPStatus.INTERNAL_SERVER_ERROR, "application/json; charset=utf-8", payload, {})
        finally:
            self._refresh_lock.release()


def create_server(
    config: AgentConfig,
    host: str = "127.0.0.1",
    port: int = 8765,
    refresh_limit_new: int = 15,
) -> ThreadingHTTPServer:
    """Create a local HTTP server exposing the defensive intelligence dashboard."""
    app = DashboardApp(config=config, refresh_limit_new=refresh_limit_new)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.info("%s - %s", self.address_string(), format % args)

        def _send_response(
            self,
            status: int,
            content_type: str,
            payload: bytes,
            extra_headers: dict[str, str],
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            for k, v in extra_headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            self._send_response(*app.handle_get(self.path))

        def do_POST(self) -> None:  # noqa: N802
            self._send_response(*app.handle_post(self.path))

    return ThreadingHTTPServer((host, port), Handler)
