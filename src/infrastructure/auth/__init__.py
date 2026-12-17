"""OAuth2/OIDC authentication adapters for ClauseCheck infrastructure."""

from infrastructure.auth.oidc import OidcJwtVerifier, VerifiedIdentity

__all__ = ["OidcJwtVerifier", "VerifiedIdentity"]
