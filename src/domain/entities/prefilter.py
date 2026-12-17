"""Dedicated static pre-filter domain value objects decoupled from AuditFinding."""

from __future__ import annotations

from enum import StrEnum
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SignalCategory(StrEnum):
    """Deterministic risk or capability category detected before LLM evaluation."""

    BIOMETRICS = "BIOMETRICS"
    COMPUTER_VISION = "COMPUTER_VISION"
    ML_SCORING = "ML_SCORING"
    GENAI_LLM = "GENAI_LLM"
    SHADOW_AI = "SHADOW_AI"
    DYNAMIC_IMPORT = "DYNAMIC_IMPORT"


class SignalSource(StrEnum):
    """Static evidence origin within a scanned repository."""

    PYTHON_AST = "PYTHON_AST"
    PYPROJECT_TOML = "PYPROJECT_TOML"
    REQUIREMENTS_TXT = "REQUIREMENTS_TXT"
    PACKAGE_JSON = "PACKAGE_JSON"
    ENV_TEMPLATE = "ENV_TEMPLATE"
    HTTP_ENDPOINT = "HTTP_ENDPOINT"


class ScanWarningCode(StrEnum):
    """Structured warning codes emitted during hardened static repository traversal."""

    SYMLINK_OUTSIDE_ROOT = "SYMLINK_OUTSIDE_ROOT"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    SYNTAX_ERROR = "SYNTAX_ERROR"
    DECODE_ERROR = "DECODE_ERROR"
    MALFORMED_MANIFEST = "MALFORMED_MANIFEST"
    UNSAFE_YAML = "UNSAFE_YAML"
    EXCLUDED_DIR_WITH_CODE = "EXCLUDED_DIR_WITH_CODE"


class ExtractedImport(BaseModel):
    """Python import statement extracted via AST without executing code."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    line_number: int = Field(ge=1)
    module_name: str
    imported_names: list[str] = Field(default_factory=list)


class DynamicImportCall(BaseModel):
    """Dynamic import invocation (__import__ or importlib.import_module) found via AST."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    line_number: int = Field(ge=1)
    call_expression: str
    target_arg: str | None = None


class SdkCallPattern(BaseModel):
    """AI/ML SDK call pattern extracted via Python AST."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    line_number: int = Field(ge=1)
    symbol: str
    evidence: str


class DependencyEntry(BaseModel):
    """Normalized package dependency extracted from pyproject.toml or requirements.txt."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    line_number: int | None = Field(default=None, ge=1)
    package_name: str
    source: SignalSource


class EnvKeyEntry(BaseModel):
    """Environment template variable key name only — values are never stored."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    line_number: int = Field(ge=1)
    key_name: str


class HttpEndpointCall(BaseModel):
    """Sanitized external HTTP endpoint invocation detected via static AST inspection."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    line_number: int = Field(ge=1)
    client_library: str
    host: str
    sanitized_url: str

    @field_validator("host", mode="before")
    @classmethod
    def _normalize_host(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("host must be a non-empty string.")
        return value.strip().lower()

    @field_validator("sanitized_url", mode="before")
    @classmethod
    def _strip_url_secrets(cls, value: object) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("sanitized_url must be a non-empty string.")
        parts = urlsplit(value.strip())
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError("sanitized_url must be an http/https URL with a valid host.")
        netloc = parts.hostname.lower()
        if parts.port is not None:
            netloc = f"{netloc}:{parts.port}"
        path = parts.path or "/"
        return urlunsplit((scheme, netloc, path, "", ""))


class ScanWarning(BaseModel):
    """Non-fatal warning encountered while statically scanning a repository."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: ScanWarningCode
    source_file: str
    message: str
    line_number: int | None = Field(default=None, ge=1)


class AiManifestIntent(BaseModel):
    """Structured intent fields parsed safely from ai-manifest.yaml."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    system_name: str | None = None
    intended_purpose: str | None = None
    domain: str | None = None
    deployment_context: str | None = None
    human_oversight: str | None = None
    data_categories: list[str] = Field(default_factory=list)
    approved_providers: list[str] = Field(default_factory=list)
    target_jurisdiction: str | None = None


class DocstringEntry(BaseModel):
    """Module-level docstring excerpt routed to UntrustedContext."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_file: str
    text: str


class UntrustedContext(BaseModel):
    """Segregated container for untrusted free-text repository documentation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    readme_excerpt: str | None = None
    manifest_free_text: dict[str, str] = Field(default_factory=dict)
    module_docstrings: list[DocstringEntry] = Field(default_factory=list)


class RepositoryScanSnapshot(BaseModel):
    """Complete deterministic output of a static RepositoryScanner run."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_root_name: str
    scanned_python_files: int = Field(ge=0)
    imports: list[ExtractedImport] = Field(default_factory=list)
    dynamic_imports: list[DynamicImportCall] = Field(default_factory=list)
    sdk_calls: list[SdkCallPattern] = Field(default_factory=list)
    dependencies: list[DependencyEntry] = Field(default_factory=list)
    env_keys: list[EnvKeyEntry] = Field(default_factory=list)
    http_endpoints: list[HttpEndpointCall] = Field(default_factory=list)
    manifest_intent: AiManifestIntent | None = None
    warnings: list[ScanWarning] = Field(default_factory=list)
    untrusted_context: UntrustedContext = Field(default_factory=UntrustedContext)


class PrefilterSignal(BaseModel):
    """Deterministic static evidence signal emitted prior to LLM compliance auditing."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    category: SignalCategory
    source: SignalSource
    source_file: str
    line_number: int | None = Field(default=None, ge=1)
    evidence: str
    provider_name: str | None = None
    regulatory_tags: list[str] = Field(default_factory=list)


class PrefilterAssessment(BaseModel):
    """Zero-cost deterministic triage outcome decoupled from NormativeChunk-backed AuditFinding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repository_root_name: str
    scanned_python_files: int = Field(ge=0)
    signals: list[PrefilterSignal] = Field(default_factory=list)
    warnings: list[ScanWarning] = Field(default_factory=list)
    untrusted_context: UntrustedContext = Field(default_factory=UntrustedContext)
    requires_llm_audit: bool
    needs_human_review: bool
    escalation_reasons: list[str] = Field(default_factory=list)
    candidate_regulatory_tags: list[str] = Field(default_factory=list)
