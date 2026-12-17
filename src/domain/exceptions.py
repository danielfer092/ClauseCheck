"""Typed domain exceptions for ClauseCheck."""

from __future__ import annotations


class DomainError(Exception):
    """Base exception for all ClauseCheck domain rule violations."""


class InvalidNormativeChunkError(DomainError):
    """Raised when NormativeChunk fields or hierarchy invariants are invalid."""


class TenantIsolationViolationError(DomainError):
    """Raised on empty or spoofed tenant identifiers and tenant/source mismatches."""


class TemporalValidityError(DomainError):
    """Raised when valid_until precedes valid_from."""


class EmbeddingDimensionError(DomainError):
    """Raised when an embedding is missing, non-finite, or does not match dimension 768."""


class InvalidAuditFindingError(DomainError):
    """Raised when AuditFinding fields fail structural validation."""


class UnverifiedCitationError(DomainError):
    """Raised when citation_verified=True lacks grounding keys or fails verification."""


class InvalidQueryError(DomainError):
    """Raised when repository query parameters violate domain preconditions."""


class LegalDocumentParseError(DomainError):
    """Raised when a structured legal source document is malformed or violates schema rules."""


class EmbeddingProviderError(DomainError):
    """Raised when embedding generation fails due to missing config or upstream provider errors."""


class RepositoryScanError(DomainError):
    """Raised when a target repository root is invalid or inaccessible for scanning."""


class LLMProviderError(DomainError):
    """Raised when auditor LLM configuration is invalid or upstream inference fails."""


class AuditEngineError(DomainError):
    """Raised when audit orchestration preconditions or graph invariants are violated."""


class PromptGuardrailError(DomainError):
    """Raised when prompt-injection encapsulation or nonce invariants are violated."""


class ObservabilityConfigError(DomainError):
    """Raised when observability settings violate TLS, SSRF, HMAC, or auth invariants."""


class ArtifactExportError(DomainError):
    """Raised when compliance artifact serialization or export preconditions fail."""


class MCPBoundaryError(DomainError):
    """Raised when an MCP transport, workspace confinement, or auth boundary is violated."""


class OidcAuthError(DomainError):
    """Raised when OAuth2/OIDC configuration, JWT/JWKS validation, or tenant binding fails."""
