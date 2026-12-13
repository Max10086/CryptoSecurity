# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    HOST=0.0.0.0 \
    PORT=8080 \
    CRYPTO_SEC_DB_PATH=/app/data/state.db \
    CRYPTO_SEC_REPORTS_DIR=/app/reports \
    CRYPTO_SEC_KNOWLEDGE_DIR=/app/knowledge/cases

WORKDIR /app

# Create non-root runtime user
RUN groupadd --system app && useradd --system --gid app --home /app app

COPY pyproject.toml README.md ./
COPY src ./src
COPY config/sources.example.json ./config/sources.json
COPY config/sources.example.json ./config/sources.example.json
COPY knowledge ./knowledge
COPY data/sample_incidents.json ./data/sample_incidents.json

RUN mkdir -p /app/data /app/reports \
    && python3 -m crypto_sec_agent memory sync --db /app/data/state.db --knowledge-dir /app/knowledge/cases \
    && chown -R app:app /app

USER app

EXPOSE 8080

CMD ["python3", "-m", "crypto_sec_agent", "serve", "--host", "0.0.0.0"]
