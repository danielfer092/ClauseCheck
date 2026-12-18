"""Infrastructure configuration loaded from environment variables."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import Annotated, Final, Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from domain.entities.audit import validate_tenant_id
from domain.entities.normative_chunk import EMBEDDING_DIMENSION
from domain.exceptions import (
    AuditEngineError,
    DomainError,
    EmbeddingDimensionError,
    LLMProviderError,
    MCPBoundaryError,
    ObservabilityConfigError,
    OidcAuthError,
)

_LOOPBACK_HOSTS: Final[frozenset[str]] = frozenset({"localhost", "127.0.0.1", "::1"})
_CONTROL_CHAR_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")


def validate_http_base_url(
    value: str,
    *,
    setting_name: str = "ollama_base_url",
    error_cls: type[DomainError] = LLMProviderError,
    require_tls_for_non_loopback: bool = False,
) -> str:
    """Validate that a service base URL uses http or https with a non-empty hostname."""
    cleaned = value.strip().rstrip("/")
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise error_cls(f"{setting_name} must use an http or https URL with a valid hostname.")
    if (
        require_tls_for_non_loopback
        and scheme == "http"
        and parsed.hostname.lower() not in _LOOPBACK_HOSTS
    ):
        raise error_cls(
            f"{setting_name} must use https:// for non-loopback endpoints in production."
        )
    return cleaned


class PersistenceSettings(BaseSettings):
    """Typed PostgreSQL + pgvector settings for infrastructure adapters."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    database_url: str = "postgresql+asyncpg://compliance:compliance@localhost:5432/compliance_db"
    embedding_dimension: int = EMBEDDING_DIMENSION

    @field_validator("embedding_dimension")
    @classmethod
    def _validate_embedding_dimension(cls, value: int) -> int:
        if value != EMBEDDING_DIMENSION:
            raise EmbeddingDimensionError(
                f"Configured embedding_dimension must be {EMBEDDING_DIMENSION}, got {value}."
            )
        return value


class EmbeddingSettings(BaseSettings):
    """Typed embedding provider settings enforcing fixed 768-dimensional vectors."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    llm_provider: Literal["gemini", "ollama"] = "gemini"
    google_api_key: SecretStr | None = None
    embedding_model: str = "gemini-embedding-001"
    embedding_dimension: int = EMBEDDING_DIMENSION
    ollama_base_url: str = "http://localhost:11434"
    embedding_batch_size: int = 50
    embedding_max_retries: int = 3
    embedding_rpm_limit: int = Field(default=90, ge=1, le=10_000)
    embedding_burst_capacity: int = Field(default=15, ge=1, le=1_000)
    embedding_backoff_base_seconds: float = Field(default=0.5, gt=0.0, le=30.0)
    embedding_backoff_max_seconds: float = Field(default=8.0, gt=0.0, le=120.0)
    embedding_backoff_jitter_ratio: float = Field(default=0.25, ge=0.0, le=1.0)

    @field_validator("ollama_base_url")
    @classmethod
    def _validate_ollama_url(cls, value: str) -> str:
        return validate_http_base_url(value, setting_name="ollama_base_url")

    @field_validator("embedding_dimension")
    @classmethod
    def _validate_embedding_dimension(cls, value: int) -> int:
        if value != EMBEDDING_DIMENSION:
            raise EmbeddingDimensionError(
                f"Configured embedding_dimension must be {EMBEDDING_DIMENSION}, got {value}."
            )
        return value


class LLMSettings(BaseSettings):
    """Typed auditing LLM provider settings with deterministic defaults and URL validation."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    llm_provider: Literal["gemini", "ollama", "groq"] = "gemini"
    llm_model: str = "gemini-3.5-flash-lite"
    google_api_key: SecretStr | None = None
    groq_api_key: SecretStr | None = None
    ollama_base_url: str = "http://localhost:11434"
    llm_temperature: float = 0.0
    llm_timeout_seconds: float = 30.0
    llm_max_retries: int = 3
    llm_rpm_limit: int = Field(default=60, ge=1, le=10_000)
    llm_burst_capacity: int = Field(default=10, ge=1, le=1_000)
    llm_backoff_base_seconds: float = Field(default=0.5, gt=0.0, le=30.0)
    llm_backoff_max_seconds: float = Field(default=8.0, gt=0.0, le=120.0)
    llm_backoff_jitter_ratio: float = Field(default=0.25, ge=0.0, le=1.0)

    @field_validator("ollama_base_url")
    @classmethod
    def _validate_ollama_url(cls, value: str) -> str:
        return validate_http_base_url(value, setting_name="ollama_base_url")

    @field_validator("llm_temperature")
    @classmethod
    def _validate_temperature(cls, value: float) -> float:
        if value < 0.0 or value > 1.0:
            raise LLMProviderError("llm_temperature must be between 0.0 and 1.0.")
        return value

    @field_validator("llm_timeout_seconds")
    @classmethod
    def _validate_timeout(cls, value: float) -> float:
        if value <= 0.0:
            raise LLMProviderError("llm_timeout_seconds must be > 0.")
        return value

    @field_validator("llm_max_retries")
    @classmethod
    def _validate_retries(cls, value: int) -> int:
        if value < 0:
            raise LLMProviderError("llm_max_retries must be >= 0.")
        return value


class AuditEngineSettings(BaseSettings):
    """Bounded operational limits for LangGraph retrieval, cross-refs, and HTTP payloads."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    audit_max_queries: int = Field(default=5, ge=1, le=20)
    audit_hybrid_search_limit: int = Field(default=8, ge=1, le=50)
    audit_max_retrieved_chunks: int = Field(default=20, ge=1, le=100)
    audit_max_cross_ref_hops: int = Field(default=1, ge=0, le=5)
    audit_max_citation_retries: int = Field(default=2, ge=0, le=5)
    audit_max_inline_files: int = Field(default=50, ge=1, le=500)
    audit_max_inline_file_bytes: int = Field(default=262_144, ge=1024, le=2_097_152)
    audit_max_inline_total_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    audit_max_untrusted_chars: int = Field(default=12_000, ge=500, le=100_000)
    audit_max_code_chars: int = Field(default=12_000, ge=500, le=100_000)


def validate_cors_origin(
    value: str,
    *,
    require_tls_for_non_loopback: bool = False,
) -> str:
    """Validate and canonicalize a pure CORS origin (scheme://host[:port])."""
    if _CONTROL_CHAR_RE.search(value):
        raise AuditEngineError("CORS_ALLOWED_ORIGINS entries cannot contain control characters.")
    cleaned = value.strip().rstrip("/")
    if not cleaned:
        raise AuditEngineError("CORS_ALLOWED_ORIGINS entries must be non-empty origins.")
    if "*" in cleaned:
        raise AuditEngineError("Wildcard '*' is forbidden in CORS_ALLOWED_ORIGINS.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        raise AuditEngineError("CORS_ALLOWED_ORIGINS entry is not a valid URL.") from None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise AuditEngineError(
            "CORS_ALLOWED_ORIGINS entries must use http:// or https:// with a valid hostname."
        )
    if parsed.username is not None or parsed.password is not None:
        raise AuditEngineError("CORS_ALLOWED_ORIGINS entries cannot contain embedded credentials.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise AuditEngineError(
            "CORS_ALLOWED_ORIGINS entries must be pure origins without path, query, or fragment."
        )
    try:
        port = parsed.port
    except ValueError:
        raise AuditEngineError("CORS_ALLOWED_ORIGINS entry contains an invalid port.") from None

    host = parsed.hostname.lower()
    if require_tls_for_non_loopback and scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise AuditEngineError(
            "CORS_ALLOWED_ORIGINS must use https:// for non-loopback origins in production."
        )
    formatted_host = f"[{host}]" if ":" in host else host
    port_suffix = f":{port}" if port is not None else ""
    return f"{scheme}://{formatted_host}{port_suffix}"


class SecuritySettings(BaseSettings):
    """Security-by-default environment separation, API-key auth, and rate-limit settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    environment: Literal["production", "development"] = "production"
    api_keys_json: SecretStr | None = Field(default=None, validation_alias="AUDIT_API_KEYS_JSON")
    allow_dev_unauthenticated: bool = False
    rate_limit_requests: int = Field(default=30, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    trusted_proxy_ips: list[str] = Field(default_factory=list)
    enable_hsts: bool = True
    cors_allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=list,
        validation_alias="CORS_ALLOWED_ORIGINS",
    )

    @field_validator("cors_allowed_origins", mode="before")
    @classmethod
    def _parse_cors_allowed_origins(cls, value: object) -> list[str]:
        if value is None:
            return []
        raw_items: list[object]
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return []
            if stripped.startswith("["):
                try:
                    loaded = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise AuditEngineError(
                        "CORS_ALLOWED_ORIGINS JSON value must be a valid array of origin strings."
                    ) from exc
                if not isinstance(loaded, list):
                    raise AuditEngineError("CORS_ALLOWED_ORIGINS JSON value must be a list.")
                raw_items = loaded
            else:
                raw_items = [part for part in stripped.split(",") if part.strip()]
        elif isinstance(value, list | tuple):
            raw_items = list(value)
        else:
            raise AuditEngineError("CORS_ALLOWED_ORIGINS must be a list or comma-separated string.")

        canonical: list[str] = []
        seen: set[str] = set()
        for item in raw_items:
            if not isinstance(item, str):
                raise AuditEngineError("Each CORS_ALLOWED_ORIGINS entry must be a string.")
            origin = validate_cors_origin(item, require_tls_for_non_loopback=False)
            if origin not in seen:
                seen.add(origin)
                canonical.append(origin)
        return canonical

    @model_validator(mode="after")
    def _validate_cors_for_environment(self) -> SecuritySettings:
        require_tls = self.environment == "production"
        for origin in self.cors_allowed_origins:
            validate_cors_origin(origin, require_tls_for_non_loopback=require_tls)
        return self


_DISALLOWED_JWT_ALGORITHMS: Final[frozenset[str]] = frozenset({"NONE", "HS256", "HS384", "HS512"})
_ALLOWED_ASYMMETRIC_JWT_ALGORITHMS: Final[frozenset[str]] = frozenset(
    {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EDDSA"}
)


class OidcAuthSettings(BaseSettings):
    """Typed OAuth2/OIDC Resource-Server JWT/JWKS settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    oidc_enabled: bool = False
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_uri: str | None = None
    oidc_tenant_claim: str = "tenant_id"
    oidc_required_scopes: list[str] = Field(default_factory=list)
    oidc_allowed_algorithms: list[str] = Field(default_factory=lambda: ["RS256", "ES256", "EdDSA"])
    oidc_clock_skew_seconds: int = Field(default=30, ge=0, le=300)
    oidc_jwks_cache_ttl_seconds: float = Field(default=300.0, gt=0.0, le=3600.0)
    oidc_jwks_timeout_seconds: float = Field(default=3.0, gt=0.1, le=15.0)
    oidc_resource_server_url: str | None = None

    @field_validator(
        "oidc_issuer",
        "oidc_audience",
        "oidc_jwks_uri",
        "oidc_resource_server_url",
        mode="before",
    )
    @classmethod
    def _clean_optional_strings(cls, value: object) -> str | None:
        if value is None:
            return None
        return _clean_optional_str(str(value))

    @field_validator("oidc_allowed_algorithms")
    @classmethod
    def _validate_allowed_algorithms(cls, value: list[str]) -> list[str]:
        if not value:
            raise OidcAuthError("oidc_allowed_algorithms must not be empty.")
        normalized: list[str] = []
        for raw_alg in value:
            cleaned = raw_alg.strip()
            upper = cleaned.upper()
            if (
                upper in _DISALLOWED_JWT_ALGORITHMS
                or upper not in _ALLOWED_ASYMMETRIC_JWT_ALGORITHMS
            ):
                raise OidcAuthError(f"Unsupported or insecure OIDC JWT algorithm: {cleaned!r}.")
            normalized.append("EdDSA" if upper == "EDDSA" else upper)
        return normalized

    @field_validator("oidc_jwks_uri", "oidc_issuer", "oidc_resource_server_url")
    @classmethod
    def _validate_urls(cls, value: str | None, info: object) -> str | None:
        if value is None:
            return None
        field_name = str(getattr(info, "field_name", "oidc_url"))
        return validate_http_base_url(
            value,
            setting_name=field_name,
            error_cls=OidcAuthError,
        )

    def validate_for_environment(self, environment: Literal["production", "development"]) -> None:
        """Enforce required OIDC coordinates and non-loopback HTTPS in production."""
        is_prod = environment == "production"
        if not self.oidc_enabled:
            return
        if not self.oidc_issuer or not self.oidc_audience or not self.oidc_jwks_uri:
            raise OidcAuthError(
                "OIDC_ISSUER, OIDC_AUDIENCE, and OIDC_JWKS_URI are required when OIDC_ENABLED=true."
            )
        for field_name, url in (
            ("oidc_issuer", self.oidc_issuer),
            ("oidc_jwks_uri", self.oidc_jwks_uri),
            ("oidc_resource_server_url", self.oidc_resource_server_url),
        ):
            if url is not None:
                validate_http_base_url(
                    url,
                    setting_name=field_name,
                    error_cls=OidcAuthError,
                    require_tls_for_non_loopback=is_prod,
                )


def _clean_optional_str(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


def _has_secret(secret: SecretStr | None) -> bool:
    return secret is not None and bool(secret.get_secret_value().strip())


class ObservabilitySettings(BaseSettings):
    """Typed ADR-0006 observability, scrubbing, and security audit settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    observability_hash_tenant_id: bool = False
    observability_hmac_key: SecretStr | None = None
    otel_exporter_otlp_endpoint: str | None = None
    otel_service_name: str = "clausecheck"
    otel_export_timeout_seconds: float = Field(default=2.0, gt=0.0, le=10.0)
    observability_metrics_enabled: bool = False
    observability_metrics_token: SecretStr | None = None
    sentry_dsn: SecretStr | None = None
    sentry_traces_sample_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    observability_llm_backend: Literal["none", "langfuse", "langsmith"] = "none"
    langfuse_host: str | None = None
    langfuse_public_key: str | None = None
    langfuse_secret_key: SecretStr | None = None
    langsmith_api_key: SecretStr | None = None
    langsmith_project: str = "clausecheck"
    security_audit_stream: Literal["stderr", "stdout"] = "stderr"
    security_audit_log_file: str | None = None
    siem_webhook_url: str | None = None
    siem_api_key: SecretStr | None = None
    siem_timeout_seconds: float = Field(default=2.0, gt=0.1, le=15.0)
    siem_max_retries: int = Field(default=2, ge=0, le=5)
    siem_backoff_base_seconds: float = Field(default=0.25, gt=0.0, le=5.0)
    siem_queue_maxsize: int = Field(default=256, ge=1, le=10_000)

    @field_validator(
        "otel_exporter_otlp_endpoint",
        "langfuse_host",
        "siem_webhook_url",
        mode="before",
    )
    @classmethod
    def _validate_optional_http_url(cls, value: object, info: object) -> str | None:
        if value is None:
            return None
        cleaned = _clean_optional_str(str(value))
        if cleaned is None:
            return None
        field_name = getattr(info, "field_name", "observability_url")
        return validate_http_base_url(
            cleaned,
            setting_name=str(field_name),
            error_cls=ObservabilityConfigError,
        )

    @field_validator("sentry_dsn")
    @classmethod
    def _validate_sentry_dsn(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        cleaned = value.get_secret_value().strip()
        if not cleaned:
            return None
        validate_http_base_url(
            cleaned,
            setting_name="sentry_dsn",
            error_cls=ObservabilityConfigError,
        )
        return SecretStr(cleaned)

    @field_validator("langfuse_public_key", mode="before")
    @classmethod
    def _normalize_optional_public_key(cls, value: object) -> str | None:
        if value is None:
            return None
        return _clean_optional_str(str(value))

    @field_validator("security_audit_log_file", mode="before")
    @classmethod
    def _validate_audit_log_path(cls, value: object) -> str | None:
        if value is None:
            return None
        raw = str(value).strip()
        if not raw:
            return None
        normalized = raw.replace("\\", "/")
        if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
            raise ObservabilityConfigError(
                "security_audit_log_file must be a relative path under logs/."
            )
        posix = PurePosixPath(normalized)
        if (
            ".." in posix.parts
            or not posix.parts
            or posix.parts[0] != "logs"
            or len(posix.parts) < 2
        ):
            raise ObservabilityConfigError(
                "security_audit_log_file must stay strictly inside the logs/ directory."
            )
        return posix.as_posix()

    def validate_for_environment(self, environment: Literal["production", "development"]) -> None:
        """Enforce fail-closed TLS, HMAC, metrics auth, and LLM backend invariants."""
        is_prod = environment == "production"

        if self.observability_hash_tenant_id and not _has_secret(self.observability_hmac_key):
            raise ObservabilityConfigError(
                "OBSERVABILITY_HMAC_KEY is required when OBSERVABILITY_HASH_TENANT_ID=true."
            )

        if self.otel_exporter_otlp_endpoint is not None:
            validate_http_base_url(
                self.otel_exporter_otlp_endpoint,
                setting_name="otel_exporter_otlp_endpoint",
                error_cls=ObservabilityConfigError,
                require_tls_for_non_loopback=is_prod,
            )

        if self.langfuse_host is not None:
            validate_http_base_url(
                self.langfuse_host,
                setting_name="langfuse_host",
                error_cls=ObservabilityConfigError,
                require_tls_for_non_loopback=is_prod,
            )

        if self.siem_webhook_url is not None:
            validate_http_base_url(
                self.siem_webhook_url,
                setting_name="siem_webhook_url",
                error_cls=ObservabilityConfigError,
                require_tls_for_non_loopback=is_prod,
            )

        if _has_secret(self.sentry_dsn) and self.sentry_dsn is not None:
            validate_http_base_url(
                self.sentry_dsn.get_secret_value(),
                setting_name="sentry_dsn",
                error_cls=ObservabilityConfigError,
                require_tls_for_non_loopback=is_prod,
            )

        if (
            self.observability_metrics_enabled
            and is_prod
            and not _has_secret(self.observability_metrics_token)
        ):
            raise ObservabilityConfigError(
                "OBSERVABILITY_METRICS_TOKEN is required when /metrics is enabled in production."
            )

        if self.observability_llm_backend == "langfuse":
            if (
                not self.langfuse_host
                or not self.langfuse_public_key
                or not _has_secret(self.langfuse_secret_key)
            ):
                raise ObservabilityConfigError(
                    "LANGFUSE_HOST, LANGFUSE_PUBLIC_KEY, and LANGFUSE_SECRET_KEY are required "
                    "when OBSERVABILITY_LLM_BACKEND='langfuse'."
                )
        elif self.observability_llm_backend == "langsmith" and not _has_secret(
            self.langsmith_api_key
        ):
            raise ObservabilityConfigError(
                "LANGSMITH_API_KEY is required when OBSERVABILITY_LLM_BACKEND='langsmith'."
            )


_MCP_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")


class MCPSettings(BaseSettings):
    """Typed configuration for ClauseCheck MCPServer dual-transport and confinement."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    mcp_transport: Literal["stdio", "streamable_http"] = "stdio"
    mcp_allowed_root: str | None = None
    mcp_host: str = "127.0.0.1"
    mcp_port: int = Field(default=8001, ge=1, le=65535)
    mcp_streamable_http_path: str = "/mcp"
    mcp_max_request_body_bytes: int = Field(default=1_048_576, ge=4096, le=4_194_304)
    mcp_allowed_hosts: list[str] = Field(default_factory=lambda: ["127.0.0.1:*", "localhost:*"])
    mcp_allowed_origins: list[str] = Field(default_factory=list)
    mcp_default_tenant_id: str | None = None
    mcp_allow_local_artifact_writes: bool = False
    mcp_max_query_chars: int = Field(default=1000, ge=10, le=4000)
    mcp_rate_limit_requests: int = Field(default=60, ge=1, le=10_000)
    mcp_rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    mcp_preauth_rate_limit_requests: int = Field(default=20, ge=1, le=10_000)

    @field_validator("mcp_allowed_root", mode="before")
    @classmethod
    def _validate_allowed_root(cls, value: object) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise MCPBoundaryError("MCP_ALLOWED_ROOT must be a string path.")
        if _MCP_CONTROL_CHARS_RE.search(value):
            raise MCPBoundaryError("MCP_ALLOWED_ROOT must not contain control characters.")
        cleaned = value.strip()
        return cleaned if cleaned else None

    @field_validator("mcp_default_tenant_id", mode="before")
    @classmethod
    def _validate_default_tenant_id(cls, value: object) -> str | None:
        if value is None:
            return None
        if isinstance(value, str) and not value.strip():
            return None
        return validate_tenant_id(value)

    @field_validator("mcp_streamable_http_path", mode="before")
    @classmethod
    def _validate_http_path(cls, value: object) -> str:
        if not isinstance(value, str):
            raise MCPBoundaryError("mcp_streamable_http_path must be a string.")
        cleaned = value.strip()
        if (
            not cleaned.startswith("/")
            or ".." in PurePosixPath(cleaned).parts
            or _MCP_CONTROL_CHARS_RE.search(cleaned)
        ):
            raise MCPBoundaryError(
                "mcp_streamable_http_path must start with '/' without traversal or control chars."
            )
        return cleaned
