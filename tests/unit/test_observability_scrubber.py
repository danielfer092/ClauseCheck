"""Unit tests for the unified fail-closed privacy scrubber and HMAC pseudonymizer."""

from __future__ import annotations

from datetime import date
from uuid import uuid4

from pydantic import BaseModel, SecretStr

from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import AuditFinding, RiskLevel
from domain.entities.normative_chunk import HierarchyLevel, NormativeChunk, SourceType
from domain.entities.prefilter import (
    PrefilterAssessment,
    PrefilterSignal,
    SignalCategory,
    SignalSource,
    UntrustedContext,
)
from infrastructure.observability.scrubber import (
    pseudonymize_identifier,
    safe_scrub,
    scrub_mapping,
    scrub_text,
    scrub_value,
)


def test_scrub_text_redacts_env_json_headers_tokens_and_dsns() -> None:
    """scrub_text removes KEY=val, JSON-quoted secrets, Bearer/X-API-Key, tokens, and DSNs."""
    fake_google = "AIza" + ("0" * 16)
    fake_groq = "gsk_" + ("0" * 16)
    fake_lf = "sk-lf-" + ("0" * 16)
    fake_ls = "lsv2_" + ("0" * 16)
    fake_db_pw = "dbpw_" + ("0" * 12)
    fake_sentry_key = "sentrypub_" + ("0" * 12)

    raw = (
        f"GOOGLE_API_KEY={fake_google} "
        f'{{"api_key": "{fake_groq}", "langfuse_secret_key": "{fake_lf}", '
        f'"langsmith_api_key": "{fake_ls}"}} '
        f"Authorization: Bearer tok_00000000 X-API-Key: key_00000000 "
        f"postgresql+asyncpg://compliance:{fake_db_pw}@127.0.0.1:5432/compliance_db "
        f"https://{fake_sentry_key}@o123.ingest.sentry.io/456"
    )
    scrubbed = scrub_text(raw)
    for secret in (fake_google, fake_groq, fake_lf, fake_ls, fake_db_pw, fake_sentry_key):
        assert secret not in scrubbed
    assert "tok_00000000" not in scrubbed
    assert "key_00000000" not in scrubbed
    assert "[REDACTED]" in scrubbed


def test_scrub_text_and_mapping_strip_xml_blocks_code_and_internal_policies() -> None:
    """Untrusted XML nonce blocks, code excerpts, and internal policy bodies are stripped."""
    secret_policy = "CONFIDENTIAL ACME GOVERNANCE RULE: never use unapproved weights."
    secret_code = "def proprietary_model(): return 42"
    payload = {
        "tenant_id": "acme_corp",
        "code_excerpts": [("app.py", secret_code)],
        "normative_content": secret_policy,
        "notes": (
            f"prefix <untrusted_context_abcd1234>{secret_code}</untrusted_context_abcd1234> "
            f"<SCANNED_CODE_9999>import openai</SCANNED_CODE_9999> suffix"
        ),
        "nested": {"x-api-key": "client_" + ("0" * 12), "safe_count": 3},
    }

    cleaned = scrub_mapping(payload)
    serialized = str(cleaned)
    assert secret_policy not in serialized
    assert secret_code not in serialized
    assert "import openai" not in serialized
    assert "client_" + ("0" * 12) not in serialized
    assert cleaned["nested"]["x-api-key"] == "[REDACTED]"
    assert cleaned["nested"]["safe_count"] == 3
    assert cleaned["code_excerpts"]["stripped"] is True
    assert cleaned["code_excerpts"]["payload_bytes"] > 0
    assert len(cleaned["code_excerpts"]["sha256"]) == 16
    assert "[STRIPPED_XML_BLOCK" in cleaned["notes"]


def test_scrub_value_handles_deep_nesting_and_safe_scrub_fails_closed() -> None:
    """scrub_value caps recursion depth and safe_scrub drops payload on scrubber exception."""
    deep: dict[str, object] = {"leaf": "ok"}
    for _ in range(20):
        deep = {"child": deep}
    result = scrub_value(deep)
    assert "TRUNCATED_DEPTH" in str(result)

    dropped_channels: list[str] = []

    def _exploding_scrubber(_payload: object) -> object:
        raise RuntimeError("regex engine failure")

    ok, scrubbed = safe_scrub(
        _exploding_scrubber,
        {"secret": "should_never_leak"},
        channel="otel",
        on_drop=dropped_channels.append,
    )
    assert ok is False
    assert scrubbed is None
    assert dropped_channels == ["otel"]


def test_pseudonymize_identifier_uses_dedicated_hmac_sha256() -> None:
    """HMAC pseudonymization is deterministic, key-dependent, and falls back safely."""
    key_a = SecretStr("hmac_" + ("a" * 32))
    key_b = SecretStr("hmac_" + ("b" * 32))

    digest_a1 = pseudonymize_identifier("acme_corp", hmac_key=key_a, fallback="global")
    digest_a2 = pseudonymize_identifier("acme_corp", hmac_key=key_a, fallback="global")
    digest_b = pseudonymize_identifier("acme_corp", hmac_key=key_b, fallback="global")

    assert digest_a1 == digest_a2
    assert digest_a1 != digest_b
    assert "acme_corp" not in digest_a1
    assert len(digest_a1) == 24
    assert pseudonymize_identifier(None, hmac_key=key_a, fallback="global") == "global"
    assert pseudonymize_identifier("   ", hmac_key=key_a, fallback="local") == "local"
    dev_hash = pseudonymize_identifier("acme_corp", hmac_key=None, fallback="global")
    assert dev_hash.startswith("dev:")
    assert "acme_corp" not in dev_hash


def test_scrub_text_handles_truncated_xml_single_quotes_env_basic_and_cookies() -> None:
    """scrub_text strips unclosed XML blocks, single-quoted secrets, .env, Basic/Digest, Cookies."""
    fake_api_key = "AIza" + ("0" * 16)
    fake_hmac = "hmac_" + ("0" * 16)
    fake_basic = "dXNlcjpwYXNz" + ("0" * 8)
    fake_cookie = "session_00000000"
    fake_set_cookie = "sid_00000000"

    # Unclosed / truncated XML blocks
    truncated_untrusted = "prefix <untrusted_context_deadbeef>leaked repo body without close"
    scrubbed_untrusted = scrub_text(truncated_untrusted)
    assert "leaked repo body" not in scrubbed_untrusted
    assert "[REDACTED_XML_BLOCK]" in scrubbed_untrusted

    truncated_code = "prefix <scanned_code_cafe0000>def secret(): return 1"
    scrubbed_code = scrub_text(truncated_code)
    assert "def secret" not in scrubbed_code
    assert "[REDACTED_XML_BLOCK]" in scrubbed_code

    raw = (
        f"{{'api_key': '{fake_api_key}'}} "
        f'AUDIT_API_KEYS_JSON=\'{{"k": "tenant_a"}}\' '
        f'OBSERVABILITY_HMAC_KEY="{fake_hmac}" '
        f'KEY="secret_val_0000" '
        f"Authorization: Basic {fake_basic}\n"
        f'Authorization: Digest username="alice", response="resp_0000"\n'
        f"Cookie: session={fake_cookie}; theme=dark\n"
        f"Set-Cookie: sid={fake_set_cookie}; HttpOnly; Secure"
    )
    scrubbed = scrub_text(raw)
    for sensitive in (
        fake_api_key,
        "tenant_a",
        fake_hmac,
        "secret_val_0000",
        fake_basic,
        "resp_0000",
        fake_cookie,
        fake_set_cookie,
    ):
        assert sensitive not in scrubbed
    assert "'[REDACTED]'" in scrubbed
    assert '"[REDACTED]"' in scrubbed
    assert "Authorization: Basic [REDACTED]" in scrubbed
    assert "Authorization: Digest [REDACTED]" in scrubbed
    assert "Cookie: [REDACTED]" in scrubbed
    assert "Set-Cookie: [REDACTED]" in scrubbed


def test_scrub_value_strips_pydantic_models_and_rendered_normative_chunks() -> None:
    """scrub_value recursively scrubs BaseModel entities and strips normative chunk blocks."""
    secret_policy = "CONFIDENTIAL INTERNAL POLICY RULE 999"
    secret_evidence = "import secret_biometrics"
    secret_readme = "README secret prose"

    class _CustomSecretModel(BaseModel):
        token: SecretStr
        label: str

    chunk = NormativeChunk(
        tenant_id="acme_corp",
        source_type=SourceType.INTERNAL_POLICY,
        hierarchy_level=HierarchyLevel.INTERNAL_POLICY,
        norm_name="ACME Policy",
        article_ref="POL-1",
        valid_from=date(2026, 1, 1),
        content=secret_policy,
    )
    assessment = PrefilterAssessment(
        repository_root_name="repo",
        scanned_python_files=1,
        signals=[
            PrefilterSignal(
                category=SignalCategory.BIOMETRICS,
                source=SignalSource.PYTHON_AST,
                source_file="app.py",
                line_number=1,
                evidence=secret_evidence,
            )
        ],
        untrusted_context=UntrustedContext(readme_excerpt=secret_readme),
        requires_llm_audit=True,
        needs_human_review=False,
    )
    report = AuditReport(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        repository_name="repo",
        short_circuited=False,
        overall_risk_level=RiskLevel.HIGH,
        grounding_status=GroundingStatus.VERIFIED,
        findings=[
            AuditFinding(
                risk_level=RiskLevel.HIGH,
                source_file="app.py",
                line_number=1,
                evidence=secret_evidence,
                violated_clause_ref="POL-1",
                chunk_id=chunk.id,
                version_date=date(2026, 1, 1),
                explanation="Policy violation.",
                citation_verified=True,
            )
        ],
        needs_human_review=False,
        prefilter_assessment=assessment,
    )

    scrubbed_payload = scrub_value(
        {
            "chunk": chunk,
            "retrieved_chunks": [chunk],
            "assessment": assessment,
            "report": report,
            "custom": _CustomSecretModel(
                token=SecretStr("AIza" + ("0" * 16)),
                label="ok",
            ),
            "system_prompt": "secret system prompt",
            "user_prompt": "secret user prompt",
            "chunk_text": secret_policy,
            "policy_text": secret_policy,
        }
    )
    serialized = str(scrubbed_payload)
    assert secret_policy not in serialized
    assert secret_evidence not in serialized
    assert secret_readme not in serialized
    assert "AIza" + ("0" * 16) not in serialized
    assert "secret system prompt" not in serialized
    assert "secret user prompt" not in serialized
    assert scrubbed_payload["custom"]["token"] == "[REDACTED]"
    assert scrubbed_payload["chunk"]["content"]["stripped"] is True

    prompt_text = (
        "AUDIT CONTEXT:\n- tenant_id: acme_corp\n\n"
        "PROVIDED ACTIVE NORMATIVE CHUNKS (CLOSED ALLOWLIST):\n"
        f"- chunk_id={uuid4()} | norm=ACME | article_ref=POL-1\n"
        f"  content: {secret_policy}\n\n"
        "PASSIVE UNTRUSTED EVIDENCE:\n"
        "<untrusted_context_1234>untrusted</untrusted_context_1234>\n\n"
        f"[Chunk POL-2] {secret_policy}"
    )
    scrubbed_prompt = scrub_text(prompt_text)
    assert secret_policy not in scrubbed_prompt
    assert "[STRIPPED_NORMATIVE_CHUNKS" in scrubbed_prompt
    assert "[STRIPPED_XML_BLOCK" in scrubbed_prompt


def test_scrub_value_preserves_numeric_token_counts_while_redacting_other_tokens() -> None:
    """Numeric LLM token counts stay intact while non-numeric/secret tokens are redacted."""
    scrubbed = scrub_value(
        {
            "input_tokens": 120,
            "output_tokens": 45,
            "prompt_tokens": 120,
            "completion_tokens": 45,
            "total_tokens": 165.0,
            "prompt_tokens_alt": "sk-secret-value",
            "api_token": 5,
            "access_token": "tok_" + ("0" * 12),
        }
    )
    assert scrubbed["input_tokens"] == 120
    assert scrubbed["output_tokens"] == 45
    assert scrubbed["prompt_tokens"] == 120
    assert scrubbed["completion_tokens"] == 45
    assert scrubbed["total_tokens"] == 165.0
    assert scrubbed["prompt_tokens_alt"] == "[REDACTED]"
    assert scrubbed["api_token"] == "[REDACTED]"
    assert scrubbed["access_token"] == "[REDACTED]"

    non_numeric = scrub_value({"prompt_tokens": "sk-secret", "total_tokens": True})
    assert non_numeric["prompt_tokens"] == "[REDACTED]"
    assert non_numeric["total_tokens"] == "[REDACTED]"
