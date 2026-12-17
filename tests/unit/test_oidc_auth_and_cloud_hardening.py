"""Unit tests for OAuth2/OIDC JWT/JWKS verifier and cloud auth hardening."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from domain.exceptions import OidcAuthError
from infrastructure.auth import OidcJwtVerifier, VerifiedIdentity
from infrastructure.config import MCPSettings, OidcAuthSettings, SecuritySettings


def _generate_rsa_jwk_and_private_key(kid: str = "rsa-key-1") -> tuple[dict[str, Any], Any]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return jwk_dict, private_key


def _generate_ec_jwk_and_private_key(kid: str = "ec-key-1") -> tuple[dict[str, Any], Any]:
    private_key = ec.generate_private_key(ec.SECP256R1())
    jwk_dict = json.loads(ECAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "ES256"
    return jwk_dict, private_key


def _sign_token(
    claims: dict[str, Any],
    private_key: Any,
    *,
    alg: str = "RS256",
    kid: str = "rsa-key-1",
) -> str:
    return jwt.encode(claims, private_key, algorithm=alg, headers={"kid": kid})


def _craft_hs256_token(claims: dict[str, Any], secret: bytes, *, kid: str) -> str:
    def _b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    header_seg = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": kid}).encode("utf-8"))
    payload_seg = _b64(json.dumps(claims).encode("utf-8"))
    signing_input = f"{header_seg}.{payload_seg}".encode("ascii")
    sig_seg = _b64(hmac.new(secret, signing_input, hashlib.sha256).digest())
    return f"{header_seg}.{payload_seg}.{sig_seg}"


def test_oidc_auth_settings_rejects_weak_algorithms_and_production_http() -> None:
    with pytest.raises(OidcAuthError):
        OidcAuthSettings(oidc_allowed_algorithms=["HS256"])

    with pytest.raises(OidcAuthError):
        OidcAuthSettings(oidc_allowed_algorithms=["none"])

    settings = OidcAuthSettings(
        oidc_enabled=True,
        oidc_issuer="http://idp.example.com",
        oidc_audience="https://api.example.com/mcp",
        oidc_jwks_uri="https://idp.example.com/.well-known/jwks.json",
    )
    with pytest.raises(OidcAuthError):
        settings.validate_for_environment("production")

    # Loopback HTTP is permitted in development, HTTPS required in production
    settings.validate_for_environment("development")

    prod_settings = OidcAuthSettings(
        oidc_enabled=True,
        oidc_issuer="https://idp.example.com",
        oidc_audience="https://api.example.com/mcp",
        oidc_jwks_uri="https://idp.example.com/.well-known/jwks.json",
        oidc_resource_server_url="https://api.example.com/mcp",
    )
    prod_settings.validate_for_environment("production")

    sec_settings = SecuritySettings()
    assert sec_settings.enable_hsts is True
    assert sec_settings.trusted_proxy_ips == []

    mcp_settings = MCPSettings()
    assert mcp_settings.mcp_rate_limit_requests >= 1
    assert mcp_settings.mcp_rate_limit_window_seconds >= 1
    assert mcp_settings.mcp_preauth_rate_limit_requests >= 1


@pytest.mark.asyncio
async def test_oidc_jwt_verifier_accepts_valid_rs256_and_es256_tokens() -> None:
    rsa_jwk, rsa_priv = _generate_rsa_jwk_and_private_key()
    ec_jwk, ec_priv = _generate_ec_jwk_and_private_key()
    now = int(time.time())

    fetch_count = 0

    def _handler(_request: httpx.Request) -> httpx.Response:
        nonlocal fetch_count
        fetch_count += 1
        return httpx.Response(200, json={"keys": [rsa_jwk, ec_jwk]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        verifier = OidcJwtVerifier(
            issuer="https://idp.example.com",
            audience="clausecheck-api",
            jwks_uri="https://idp.example.com/.well-known/jwks.json",
            required_scopes=("audit:write",),
            http_client=client,
        )

        rsa_token = _sign_token(
            {
                "iss": "https://idp.example.com",
                "aud": "clausecheck-api",
                "sub": "user-123",
                "azp": "cli-client",
                "tenant_id": "acme_corp",
                "scope": "audit:read audit:write",
                "exp": now + 300,
                "nbf": now - 10,
            },
            rsa_priv,
            alg="RS256",
            kid="rsa-key-1",
        )
        identity = await verifier.verify_jwt(rsa_token)
        assert isinstance(identity, VerifiedIdentity)
        assert identity.tenant_id == "acme_corp"
        assert identity.subject == "user-123"
        assert "audit:write" in identity.scopes

        ec_token = _sign_token(
            {
                "iss": "https://idp.example.com",
                "aud": "clausecheck-api",
                "sub": "svc-456",
                "tenant_id": "beta_org",
                "scp": ["audit:write"],
                "exp": now + 300,
            },
            ec_priv,
            alg="ES256",
            kid="ec-key-1",
        )
        access = await verifier.verify_token(ec_token)
        assert access is not None
        assert access.claims is not None
        assert access.claims["tenant_id"] == "beta_org"
        assert fetch_count == 1  # JWKS cached within TTL

        # Trailing slash equivalence between verifier config and JWT iss claim
        slash_iss_token = _sign_token(
            {
                "iss": "https://idp.example.com/",
                "aud": "clausecheck-api",
                "sub": "user-slash",
                "tenant_id": "acme_corp",
                "scope": "audit:write",
                "exp": now + 300,
            },
            rsa_priv,
            alg="RS256",
            kid="rsa-key-1",
        )
        assert (await verifier.verify_jwt(slash_iss_token)).subject == "user-slash"

        slash_verifier = OidcJwtVerifier(
            issuer="https://idp.example.com/",
            audience="clausecheck-api",
            static_jwks={"keys": [rsa_jwk]},
            required_scopes=("audit:write",),
        )
        assert (await slash_verifier.verify_jwt(rsa_token)).subject == "user-123"
        assert (await slash_verifier.verify_jwt(slash_iss_token)).subject == "user-slash"


@pytest.mark.asyncio
async def test_oidc_jwt_verifier_fails_closed_on_invalid_tokens_and_never_leaks_jwt() -> None:
    rsa_jwk, rsa_priv = _generate_rsa_jwk_and_private_key()
    _, other_priv = _generate_rsa_jwk_and_private_key(kid="rsa-key-1")
    now = int(time.time())

    verifier = OidcJwtVerifier(
        issuer="https://idp.example.com",
        audience="clausecheck-api",
        static_jwks={"keys": [rsa_jwk]},
        required_scopes=("audit:write",),
        clock_skew_seconds=5,
    )

    base_claims = {
        "iss": "https://idp.example.com",
        "aud": "clausecheck-api",
        "sub": "user-123",
        "tenant_id": "acme_corp",
        "scope": "audit:write",
        "exp": now + 300,
        "nbf": now - 5,
    }

    bad_tokens: list[str] = [
        # Expired
        _sign_token({**base_claims, "exp": now - 120}, rsa_priv),
        # Future nbf
        _sign_token({**base_claims, "nbf": now + 120}, rsa_priv),
        # Wrong issuer
        _sign_token({**base_claims, "iss": "https://evil.example.com"}, rsa_priv),
        # Wrong audience
        _sign_token({**base_claims, "aud": "other-api"}, rsa_priv),
        # Missing tenant claim
        _sign_token({k: v for k, v in base_claims.items() if k != "tenant_id"}, rsa_priv),
        # Invalid tenant claim (path traversal)
        _sign_token({**base_claims, "tenant_id": "../admin"}, rsa_priv),
        # Missing required scope
        _sign_token({**base_claims, "scope": "audit:read"}, rsa_priv),
        # Unknown key signature
        _sign_token(base_claims, other_priv),
        # alg=none unsigned token
        jwt.encode(base_claims, None, algorithm="none"),
        # HMAC confusion attempt (crafted raw HS256 token with JWK bytes as secret)
        _craft_hs256_token(base_claims, json.dumps(rsa_jwk).encode("utf-8"), kid="rsa-key-1"),
        # Malformed token
        "not.a.valid-jwt-token",
    ]

    for bad in bad_tokens:
        with pytest.raises(OidcAuthError) as exc_info:
            await verifier.verify_jwt(bad)
        assert bad not in str(exc_info.value)
        assert await verifier.verify_token(bad) is None


@pytest.mark.asyncio
async def test_oidc_jwt_verifier_refreshes_on_unknown_kid_with_cooldown() -> None:
    rsa_jwk_1, rsa_priv_1 = _generate_rsa_jwk_and_private_key(kid="kid-1")
    rsa_jwk_2, rsa_priv_2 = _generate_rsa_jwk_and_private_key(kid="kid-2")
    now = int(time.time())
    fake_now = 100.0
    calls = 0

    def _handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(200, json={"keys": [rsa_jwk_1]})
        return httpx.Response(200, json={"keys": [rsa_jwk_1, rsa_jwk_2]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        verifier = OidcJwtVerifier(
            issuer="https://idp.example.com",
            audience="clausecheck-api",
            jwks_uri="https://idp.example.com/.well-known/jwks.json",
            jwks_refresh_cooldown_seconds=10.0,
            http_client=client,
            clock=lambda: fake_now,
        )
        token_1 = _sign_token(
            {
                "iss": "https://idp.example.com",
                "aud": "clausecheck-api",
                "sub": "user-123",
                "tenant_id": "acme_corp",
                "exp": now + 300,
            },
            rsa_priv_1,
            kid="kid-1",
        )
        assert (await verifier.verify_jwt(token_1)).tenant_id == "acme_corp"
        assert calls == 1

        # Advance past cooldown so rotated kid-2 triggers one JWKS refresh
        fake_now = 115.0
        rotated_token = _sign_token(
            {
                "iss": "https://idp.example.com",
                "aud": "clausecheck-api",
                "sub": "user-123",
                "tenant_id": "acme_corp",
                "exp": now + 300,
            },
            rsa_priv_2,
            kid="kid-2",
        )
        identity = await verifier.verify_jwt(rotated_token)
        assert identity.tenant_id == "acme_corp"
        assert calls == 2

        # Unknown kid within cooldown does not trigger a storm of refreshes
        fake_now = 118.0
        unknown_token = _sign_token(
            {
                "iss": "https://idp.example.com",
                "aud": "clausecheck-api",
                "sub": "user-123",
                "tenant_id": "acme_corp",
                "exp": now + 300,
            },
            rsa_priv_2,
            kid="kid-unknown",
        )
        with pytest.raises(OidcAuthError):
            await verifier.verify_jwt(unknown_token)
        assert calls == 2


def test_resolve_client_ip_ignores_untrusted_xff_and_accepts_trusted_proxy_cidr() -> None:
    from starlette.requests import Request

    from infrastructure.entrypoints.api.security import resolve_client_ip

    def _make_request(peer_ip: str, xff: str | None) -> Request:
        headers = [(b"x-forwarded-for", xff.encode("ascii"))] if xff is not None else []
        scope = {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/audit",
            "headers": headers,
            "client": (peer_ip, 44321),
        }
        return Request(scope)

    # Untrusted peer spoofing X-Forwarded-For -> must return peer IP directly
    untrusted_req = _make_request("198.51.100.10", "203.0.113.99, 10.0.0.5")
    assert resolve_client_ip(untrusted_req, trusted_proxies=("10.0.0.0/8",)) == "198.51.100.10"

    # Trusted proxy peer -> returns rightmost non-trusted hop
    trusted_req = _make_request("10.1.2.3", "192.0.2.55, 203.0.113.99, 10.1.2.4")
    assert resolve_client_ip(trusted_req, trusted_proxies=("10.0.0.0/8",)) == "203.0.113.99"


@pytest.mark.asyncio
async def test_fastapi_dual_mode_oidc_bearer_tenant_binding_and_hsts() -> None:
    from datetime import date

    from domain.entities.audit import AuditReport, GroundingStatus
    from domain.entities.audit_finding import RiskLevel
    from domain.entities.prefilter import PrefilterAssessment
    from domain.ports.telemetry import SecurityAuditEvent, TelemetrySurface
    from infrastructure.entrypoints.api.app import create_app
    from infrastructure.scanners.python_repository_scanner import InMemoryArtifactScanner

    class _StubEngine:
        async def run_audit(
            self,
            *,
            tenant_id: str,
            audit_date: date,
            assessment: PrefilterAssessment,
            code_excerpts: Any = (),
            force_llm_audit: bool = False,
            surface: TelemetrySurface = "api",
        ) -> AuditReport:
            _ = (code_excerpts, force_llm_audit, surface)
            return AuditReport(
                tenant_id=tenant_id,
                audit_date=audit_date,
                repository_name=assessment.repository_root_name,
                short_circuited=True,
                overall_risk_level=RiskLevel.MINIMAL,
                grounding_status=GroundingStatus.SHORT_CIRCUITED,
                needs_human_review=False,
                prefilter_assessment=assessment,
            )

    class _RecordingTelemetry:
        def __init__(self) -> None:
            self.audit_events: list[SecurityAuditEvent] = []
            self.security_events: list[str] = []

        def start_span(self, name: str, *, attributes: Any = None) -> Any:
            from contextlib import nullcontext

            _ = (name, attributes)
            return nullcontext()

        def record_audit_request(self, **kwargs: Any) -> None:
            _ = kwargs

        def record_stage_duration(self, **kwargs: Any) -> None:
            _ = kwargs

        def record_http_error(self, **kwargs: Any) -> None:
            _ = kwargs

        def record_security_event(self, *, event_type: str, amount: int = 1) -> None:
            _ = amount
            self.security_events.append(event_type)

        def emit_security_audit(self, event: SecurityAuditEvent) -> None:
            self.audit_events.append(event)

        def record_llm_usage(self, **kwargs: Any) -> None:
            _ = kwargs

        def capture_exception(self, exc: BaseException, *, context: Any = None) -> None:
            _ = (exc, context)

        def get_llm_callbacks(self) -> tuple[object, ...]:
            return ()

        def flush(self) -> None:
            pass

        def shutdown(self) -> None:
            pass

    rsa_jwk, rsa_priv = _generate_rsa_jwk_and_private_key()
    now = int(time.time())
    verifier = OidcJwtVerifier(
        issuer="https://idp.example.com",
        audience="clausecheck-api",
        static_jwks={"keys": [rsa_jwk]},
    )
    telemetry = _RecordingTelemetry()

    app = create_app(
        audit_engine=_StubEngine(),
        inline_scanner=InMemoryArtifactScanner(),
        security_settings=SecuritySettings(
            _env_file=None,  # type: ignore[call-arg]
            environment="production",
            api_keys_json=None,
            enable_hsts=True,
            trusted_proxy_ips=["127.0.0.1/32"],
        ),
        oidc_verifier=verifier,
        telemetry=telemetry,  # type: ignore[arg-type]
    )

    body = {
        "tenant_id": "acme_corp",
        "audit_date": "2026-08-02",
        "prefilter_assessment": {
            "repository_root_name": "clean-repo",
            "scanned_python_files": 1,
            "requires_llm_audit": False,
            "needs_human_review": False,
        },
    }
    valid_jwt = _sign_token(
        {
            "iss": "https://idp.example.com",
            "aud": "clausecheck-api",
            "sub": "user-1",
            "tenant_id": "acme_corp",
            "exp": now + 300,
        },
        rsa_priv,
    )
    other_tenant_jwt = _sign_token(
        {
            "iss": "https://idp.example.com",
            "aud": "clausecheck-api",
            "sub": "user-2",
            "tenant_id": "beta_org",
            "exp": now + 300,
        },
        rsa_priv,
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="https://testserver",
    ) as client:
        ok_resp = await client.post(
            "/api/v1/audit",
            json=body,
            headers={"Authorization": f"Bearer {valid_jwt}"},
        )
        assert ok_resp.status_code == 200
        assert "Strict-Transport-Security" in ok_resp.headers

        bad_resp = await client.post(
            "/api/v1/audit",
            json=body,
            headers={"Authorization": "Bearer tampered.jwt.value"},
        )
        assert bad_resp.status_code == 401
        assert "tampered.jwt.value" not in bad_resp.text

        mismatch_resp = await client.post(
            "/api/v1/audit",
            json=body,
            headers={"Authorization": f"Bearer {other_tenant_jwt}"},
        )
        assert mismatch_resp.status_code == 403
        assert any(
            ev.event_type == "security.auth.tenant_mismatch" and ev.alert_priority == "P1"
            for ev in telemetry.audit_events
        )
