# Crypto Security Intelligence Agent（纯防御向安全情报与社区播报 Agent）

一个零第三方强制依赖（纯 Python 3.10+ 标准库）的 **Crypto 安全情报自动追踪、防御向风险分析与社区文档生成 Agent**。

> **安全边界声明**：本项目严格限定为**防御与安全科普用途**——只聚合公开安全通告、提炼受影响范围/高层次成因/自查清单与官方修复建议，**不包含**任何漏洞复现、Exploit/PoC 生成或攻击自动化能力。

## 核心架构

```text
公开情报源 (RSS / Atom / GitHub Security Advisories / Local JSON)
        │
        ▼
  [1. Collectors]      抓取并归一化为 RawAdvisory
        │
        ▼
  [2. Filter & Store]  关键词相关性过滤 + SQLite 指纹去重 (data/state.db)
        │
        ▼
  [3. Defensive Analyzer]
      ├── LLM 模式：对接任意 OpenAI 兼容接口（内置严格防御向 System Prompt + 代码块脱敏）
      └── Heuristic 模式：无 API Key 时自动降级为离线规则提取，零成本可运行
        │
        ▼
  [4. Community Publisher]
      ├── 单篇社区深度预警文档 (reports/YYYY-MM-DD_<slug>.md)
      ├── 社媒分享短文案（X / Telegram 直接可发）
      ├── 自动维护归档索引 (reports/INDEX.md)
      └── 多事件周期汇总 (crypto-sec-agent digest)
```

## 快速开始

### 1. 运行离线 Demo（无需联网、无需 API Key）

```bash
PYTHONPATH=src python3 -m crypto_sec_agent demo --offline
```

运行后会基于 `data/sample_incidents.json` 在 `reports/` 目录生成标准社区安全简报与 `reports/INDEX.md`。

### 2. 初始化配置文件与 `.env`

```bash
PYTHONPATH=src python3 -m crypto_sec_agent init-config
```

这会从模板自动生成：
- `config/sources.json`：内置 Bitcoin Optech、Ethereum Foundation、Trail of Bits、OpenZeppelin、Rekt News 以及 Ledger/Bitcoin/Geth/OpenZeppelin 的 GitHub Security Advisories 源。
- `.env`：本地大模型 API 与 Token 配置文件（已写入 `.gitignore`，不会误提交）。

### 3. 在 `.env` 中配置大模型 API（可选，支持任意 OpenAI 兼容接口）

直接编辑项目根目录的 `.env` 文件，程序启动时会自动加载（也支持通过 `--env-file` 指定其他路径）：

```dotenv
LLM_API_KEY=sk-your-api-key
LLM_BASE_URL=https://api.openai.com/v1   # 也可换为 DeepSeek / Gemini / OpenRouter / 本地 Ollama
LLM_MODEL=gpt-4o-mini
GITHUB_TOKEN=ghp_xxx                     # 可选，提高 GitHub API 速率限制
```

`LLM_API_KEY` 留空时会自动使用内置规则引擎生成简报。

### 4. 执行一次抓取与报告生成

```bash
PYTHONPATH=src python3 -m crypto_sec_agent run
```

### 5. 启动本地网页情报台（推荐）

```bash
PYTHONPATH=src python3 -m crypto_sec_agent serve --port 8765
```

打开浏览器访问 `http://127.0.0.1:8765`，支持：
- 按风险等级（CRITICAL / HIGH / MEDIUM）与分类（硬件钱包 / 智能合约 / 协议层等）快速筛选与全文检索
- 交互式用户自查清单（勾选状态保存在本地浏览器）
- 一键复制 X / Telegram 社区短文案、复制或下载完整 Markdown 报告
- 在线点击「抓取最新线上情报」触发实时采集与分析，以及一键生成多事件社区汇总

### 6. 查看历史简报与命令行导出社区周报汇总

```bash
# 查看已归档预警
PYTHONPATH=src python3 -m crypto_sec_agent list --db data/state.db

# 生成多事件汇总文档
PYTHONPATH=src python3 -m crypto_sec_agent digest --db data/state.db -o reports/WEEKLY_DIGEST.md
```

## 云端部署（Google Cloud Run + Firestore 持久化）

本项目零第三方依赖内置了 **Google Cloud Firestore REST API v1** 后端（`src/crypto_sec_agent/firestore_store.py`），在 Cloud Run 上自动通过内置 Metadata Server 认证，无需额外安装 `grpcio` 或上传 JSON 密钥文件：

1. 在 GCP 控制台打开 **Firestore**，创建 **Native 模式** 数据库（默认 `(default)`）。
2. 确保 Cloud Run 运行时服务账号拥有 **Cloud Datastore User（`roles/datastore.user`）** 权限。
3. 在 Cloud Run 服务环境变量中设置：
   - `STORAGE_BACKEND=firestore`
   - `FIRESTORE_PROJECT_ID=<你的 GCP Project ID>`（Cloud Run 上也可自动探测）
   - `LLM_API_KEY`、`LLM_BASE_URL`、`LLM_MODEL`、`GITHUB_TOKEN`（敏感 Key 建议用 Secret Manager 挂载）。
4. 首次启动会自动将仓库中的 10 份长期安全记忆同步进 Firestore `crypto_sec_memories` 集合，所有抓取的简报、钱包 PR 与运行记录将永久持久化。

## 定时自动化运行（cron 示例）

每 2 小时自动检查一次最新公开安全公告并更新社区简报：

```cron
0 */2 * * * cd /Users/puye/Code/AI_Agent/CryptoSecurity && PYTHONPATH=src /usr/bin/python3 -m crypto_sec_agent run >> data/agent.log 2>&1
```

## 运行单元测试

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
