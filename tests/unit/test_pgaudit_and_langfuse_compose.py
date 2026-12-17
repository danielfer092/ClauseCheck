"""Static security tests for PostgreSQL pgaudit, Langfuse profile, and .env.example."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_postgres_pgaudit_dockerfile_conf_and_init_sql() -> None:
    pg_dockerfile = PROJECT_ROOT / "deploy" / "postgres" / "Dockerfile"
    pg_conf = PROJECT_ROOT / "deploy" / "postgres" / "postgresql.audit.conf"
    init_sql = PROJECT_ROOT / "scripts" / "init-db.sql"

    assert pg_dockerfile.exists()
    df_text = pg_dockerfile.read_text(encoding="utf-8")
    assert "FROM pgvector/pgvector:pg16" in df_text
    assert "postgresql-16-pgaudit" in df_text

    assert pg_conf.exists()
    conf_text = pg_conf.read_text(encoding="utf-8")
    assert "listen_addresses = '*'" in conf_text
    assert "shared_preload_libraries = 'pgaudit'" in conf_text
    assert "log_statement = 'ddl'" in conf_text
    assert "log_connections = on" in conf_text
    assert "log_disconnections = on" in conf_text
    assert "pgaudit.log = 'ddl,role,write'" in conf_text
    assert "pgaudit.log_parameter = off" in conf_text

    sql_text = init_sql.read_text(encoding="utf-8")
    assert "CREATE EXTENSION IF NOT EXISTS pgaudit" in sql_text
    assert "undefined_file" in sql_text
    assert "feature_not_supported" in sql_text
    assert "REVOKE ALL ON TABLE normative_chunks FROM PUBLIC" in sql_text
    assert "clausecheck_ingest" in sql_text
    assert "clausecheck_audit_ro" in sql_text


def test_docker_compose_langfuse_profile_and_postgres_audit_hardening() -> None:
    compose_path = PROJECT_ROOT / "docker-compose.yml"
    compose: dict[str, Any] = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services: dict[str, Any] = compose["services"]

    # PostgreSQL keeps loopback port and mounts audit config
    pg = services["postgres"]
    assert "127.0.0.1:5432:5432" in pg["ports"]
    volumes = "\n".join(str(v) for v in pg.get("volumes", []))
    assert "postgresql.audit.conf" in volumes

    # Langfuse services exist strictly under profile "langfuse", bound to 127.0.0.1, with rotation
    assert "langfuse-db" in services
    assert "langfuse-web" in services
    for svc_name in ("langfuse-db", "langfuse-web"):
        svc = services[svc_name]
        assert "langfuse" in svc.get("profiles", [])
        assert "logging" in svc
        assert "healthcheck" in svc
        for port in svc.get("ports", []):
            assert str(port).startswith("127.0.0.1:"), (
                f"Service {svc_name} must bind ports strictly to 127.0.0.1, found: {port}"
            )

    langfuse_env = services["langfuse-web"].get("environment", {})
    raw_env_str = "\n".join(f"{k}={v}" for k, v in langfuse_env.items())
    # Must rely on environment variable substitution without hardcoded real secrets
    assert "${LANGFUSE_NEXTAUTH_SECRET" in raw_env_str
    assert "${LANGFUSE_SALT" in raw_env_str
    assert "langfuse_pgdata" in compose.get("volumes", {})


def test_env_example_documents_sprint6_auth_siem_ratelimit_and_langfuse_vars() -> None:
    env_text = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    for expected_key in (
        "OIDC_ENABLED=",
        "OIDC_ISSUER=",
        "OIDC_AUDIENCE=",
        "OIDC_JWKS_URI=",
        "TRUSTED_PROXY_IPS=",
        "ENABLE_HSTS=",
        "MCP_RATE_LIMIT_REQUESTS=",
        "MCP_PREAUTH_RATE_LIMIT_REQUESTS=",
        "SIEM_WEBHOOK_URL=",
        "SIEM_API_KEY=",
        "LLM_RPM_LIMIT=",
        "EMBEDDING_RPM_LIMIT=",
        "LANGFUSE_NEXTAUTH_SECRET=",
        "LANGFUSE_SALT=",
    ):
        assert expected_key in env_text
