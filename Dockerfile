# Multi-stage hardened production container for ClauseCheck API
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

WORKDIR /app

RUN pip install --no-cache-dir uv==0.6.14

COPY pyproject.toml uv.lock README.md ./
COPY src ./src

RUN uv sync --frozen --no-dev


FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENVIRONMENT=production \
    PYTHONPATH=/app/src \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 clausecheck \
    && useradd --system --uid 10001 --gid clausecheck --no-create-home clausecheck

COPY --from=builder --chown=clausecheck:clausecheck /app/.venv /app/.venv
COPY --from=builder --chown=clausecheck:clausecheck /app/src /app/src

USER clausecheck

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; port = int(os.environ.get('PORT') or '8000'); assert 1 <= port <= 65535; urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)"]

CMD ["sh", "-c", "exec uvicorn infrastructure.entrypoints.api.app:create_app --factory --host 0.0.0.0 --port \"${PORT:-8000}\""]
