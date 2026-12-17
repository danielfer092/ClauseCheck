"""OAuth2/OIDC JWT/JWKS authentication verifier for ClauseCheck."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final

import httpx
import jwt
from jwt import InvalidTokenError, PyJWK, PyJWKSet
from mcp.server.auth.provider import AccessToken
from pydantic import BaseModel, ConfigDict, field_validator

from domain.entities.audit import validate_tenant_id
from domain.exceptions import OidcAuthError, TenantIsolationViolationError

_DISALLOWED_ALGS: Final[frozenset[str]] = frozenset({"NONE", "HS256", "HS384", "HS512"})
_ALLOWED_ASYMMETRIC_ALGS: Final[frozenset[str]] = frozenset(
    {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EDDSA"}
)


class VerifiedIdentity(BaseModel):
    """Normalized identity and bound tenant extracted from a verified OIDC JWT."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    subject: str
    tenant_id: str
    client_id: str
    scopes: tuple[str, ...] = ()
    expires_at: int | None = None
    issuer: str
    audience: str

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant(cls, value: str) -> str:
        return validate_tenant_id(value)


def _normalize_algorithms(algorithms: Sequence[str]) -> tuple[str, ...]:
    if not algorithms:
        raise OidcAuthError("allowed_algorithms must not be empty.")
    normalized: list[str] = []
    for alg in algorithms:
        cleaned = alg.strip()
        upper = cleaned.upper()
        if upper in _DISALLOWED_ALGS or upper not in _ALLOWED_ASYMMETRIC_ALGS:
            raise OidcAuthError(f"Unsupported or insecure JWT algorithm: {cleaned!r}.")
        normalized.append("EdDSA" if upper == "EDDSA" else upper)
    return tuple(normalized)


def _extract_scopes(claims: Mapping[str, Any]) -> tuple[str, ...]:
    raw_scope = claims.get("scope")
    if isinstance(raw_scope, str):
        return tuple(part for part in raw_scope.split() if part)
    raw_scp = claims.get("scp")
    if isinstance(raw_scp, str):
        return tuple(part for part in raw_scp.split() if part)
    if isinstance(raw_scp, list):
        return tuple(
            str(item).strip() for item in raw_scp if isinstance(item, str) and item.strip()
        )
    return ()


class OidcJwtVerifier:
    """OAuth2/OIDC JWT/JWKS verifier implementing mcp.server.auth.provider.TokenVerifier."""

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_uri: str | None = None,
        static_jwks: Mapping[str, Any] | None = None,
        tenant_claim: str = "tenant_id",
        allowed_algorithms: Sequence[str] = ("RS256", "ES256", "EdDSA"),
        required_scopes: Sequence[str] = (),
        clock_skew_seconds: int = 30,
        jwks_cache_ttl_seconds: float = 300.0,
        jwks_refresh_cooldown_seconds: float = 10.0,
        jwks_timeout_seconds: float = 3.0,
        resource_server_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._issuer = issuer.strip().rstrip("/")
        self._audience = audience.strip()
        if not self._issuer or not self._audience:
            raise OidcAuthError("OIDC issuer and audience must be non-empty.")
        self._jwks_uri = jwks_uri.strip() if jwks_uri else None
        if self._jwks_uri is None and static_jwks is None:
            raise OidcAuthError("Either jwks_uri or static_jwks must be configured.")
        self._tenant_claim = tenant_claim.strip() or "tenant_id"
        self._allowed_algorithms = _normalize_algorithms(allowed_algorithms)
        self._required_scopes = tuple(s.strip() for s in required_scopes if s.strip())
        self._clock_skew_seconds = max(0, clock_skew_seconds)
        self._cache_ttl = max(1.0, jwks_cache_ttl_seconds)
        self._refresh_cooldown = max(0.0, jwks_refresh_cooldown_seconds)
        self._timeout = httpx.Timeout(
            connect=min(jwks_timeout_seconds, 3.0),
            read=jwks_timeout_seconds,
            write=jwks_timeout_seconds,
            pool=2.0,
        )
        self._resource_server_url = (
            resource_server_url.strip().rstrip("/") if resource_server_url else None
        )
        self._http_client = http_client
        self._clock = clock
        self._lock = asyncio.Lock()
        self._cached_keys: dict[str, PyJWK] = {}
        self._cache_expires_at: float = 0.0
        self._last_refresh_at: float = -1e9

        if static_jwks is not None:
            self._cached_keys = self._parse_jwks_dict(static_jwks)
            self._cache_expires_at = float("inf")

    @staticmethod
    def _parse_jwks_dict(payload: Mapping[str, Any]) -> dict[str, PyJWK]:
        try:
            key_set = PyJWKSet.from_dict(dict(payload))
        except Exception as exc:
            raise OidcAuthError("Invalid JWKS payload received from identity provider.") from exc
        by_kid: dict[str, PyJWK] = {}
        for jwk_obj in key_set.keys:
            if jwk_obj.key_id:
                by_kid[jwk_obj.key_id] = jwk_obj
        if not by_kid:
            raise OidcAuthError("JWKS payload contains no keyed signing entries (kid).")
        return by_kid

    async def _fetch_jwks(self, *, force: bool = False) -> dict[str, PyJWK]:
        if self._jwks_uri is None:
            return self._cached_keys

        async with self._lock:
            now = self._clock()
            if not force and self._cached_keys and now < self._cache_expires_at:
                return self._cached_keys
            if (
                force
                and self._cached_keys
                and (now - self._last_refresh_at) < self._refresh_cooldown
            ):
                return self._cached_keys

            try:
                if self._http_client is not None:
                    response = await self._http_client.get(self._jwks_uri, timeout=self._timeout)
                else:
                    async with httpx.AsyncClient(timeout=self._timeout) as client:
                        response = await client.get(self._jwks_uri)
                response.raise_for_status()
                raw_json = response.json()
            except Exception as exc:
                raise OidcAuthError(
                    f"Failed to retrieve JWKS metadata ({type(exc).__name__})."
                ) from exc

            if not isinstance(raw_json, Mapping):
                raise OidcAuthError("JWKS endpoint returned a non-object JSON payload.")

            parsed = self._parse_jwks_dict(raw_json)
            self._cached_keys = parsed
            self._last_refresh_at = now
            self._cache_expires_at = now + self._cache_ttl
            return parsed

    async def _resolve_signing_key(self, kid: str | None) -> PyJWK:
        if not kid:
            raise OidcAuthError("JWT header is missing required 'kid'.")
        keys = await self._fetch_jwks(force=False)
        if kid in keys:
            return keys[kid]
        refreshed = await self._fetch_jwks(force=True)
        if kid in refreshed:
            return refreshed[kid]
        raise OidcAuthError("JWT signing key identifier ('kid') is not recognized.")

    async def verify_jwt(self, token: str) -> VerifiedIdentity:
        """Verify asymmetric JWT signature, standard claims, scopes, and tenant claim."""
        cleaned_token = token.strip() if isinstance(token, str) else ""
        if not cleaned_token:
            raise OidcAuthError("Missing bearer token.")

        try:
            header = jwt.get_unverified_header(cleaned_token)
        except InvalidTokenError as exc:
            raise OidcAuthError("Malformed bearer JWT header.") from exc

        alg = header.get("alg")
        if not isinstance(alg, str) or alg not in self._allowed_algorithms:
            raise OidcAuthError("Bearer JWT uses a disallowed or missing signing algorithm.")

        jwk_key = await self._resolve_signing_key(
            header.get("kid") if isinstance(header.get("kid"), str) else None
        )

        try:
            decoded = jwt.decode(
                cleaned_token,
                key=jwk_key.key,
                algorithms=list(self._allowed_algorithms),
                audience=self._audience,
                issuer=[self._issuer, f"{self._issuer}/"],
                leeway=self._clock_skew_seconds,
                options={
                    "require": ["exp", "iss", "aud", "sub"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except InvalidTokenError as exc:
            raise OidcAuthError(f"Bearer JWT validation failed ({type(exc).__name__}).") from exc

        if not isinstance(decoded, Mapping):
            raise OidcAuthError("Decoded JWT claims payload is invalid.")
        raw_iss = decoded.get("iss")
        if not isinstance(raw_iss, str) or raw_iss.rstrip("/") != self._issuer:
            raise OidcAuthError("Bearer JWT issuer claim did not match expected canonical issuer.")

        raw_tenant = decoded.get(self._tenant_claim)
        if not isinstance(raw_tenant, str) or not raw_tenant.strip():
            raise OidcAuthError("Bearer JWT is missing a valid tenant identifier claim.")
        try:
            bound_tenant = validate_tenant_id(raw_tenant)
        except TenantIsolationViolationError as exc:
            raise OidcAuthError("Bearer JWT tenant claim failed allowlist validation.") from exc

        scopes = _extract_scopes(decoded)
        if self._required_scopes and not set(self._required_scopes).issubset(set(scopes)):
            raise OidcAuthError("Bearer JWT lacks required authorization scopes.")

        subject = str(decoded.get("sub", "")).strip()
        if not subject:
            raise OidcAuthError("Bearer JWT is missing subject ('sub').")

        raw_client = decoded.get("azp") or decoded.get("client_id") or subject
        client_id = str(raw_client).strip() or subject
        raw_exp = decoded.get("exp")
        expires_at = int(raw_exp) if isinstance(raw_exp, (int, float)) else None

        return VerifiedIdentity(
            subject=subject,
            tenant_id=bound_tenant,
            client_id=client_id,
            scopes=scopes,
            expires_at=expires_at,
            issuer=self._issuer,
            audience=self._audience,
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        """Implement mcp.server.auth.provider.TokenVerifier returning AccessToken or None."""
        try:
            identity = await self.verify_jwt(token)
        except OidcAuthError:
            return None
        return AccessToken(
            token=token.strip(),
            client_id=identity.client_id,
            scopes=list(identity.scopes),
            expires_at=identity.expires_at,
            resource=self._resource_server_url or self._audience,
            subject=identity.subject,
            claims={
                "tenant_id": identity.tenant_id,
                "iss": identity.issuer,
                "aud": identity.audience,
            },
        )
