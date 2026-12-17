"""Deterministic zero-sleep unit tests for outbound LLM/Embeddings RPM rate limiter."""

from __future__ import annotations

from datetime import date
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from domain.entities.audit import AuditLLMOutput, GuardrailedPromptPayload
from domain.exceptions import EmbeddingDimensionError, LLMProviderError
from infrastructure.config import EmbeddingSettings, LLMSettings
from infrastructure.llm.factory import create_auditor_llm, create_embedding_provider
from infrastructure.llm.gemini_auditor import GeminiComplianceAuditorLLM
from infrastructure.llm.gemini_embeddings import GeminiEmbeddingProvider
from infrastructure.llm.groq_auditor import GroqComplianceAuditorLLM
from infrastructure.llm.ollama_auditor import OllamaComplianceAuditorLLM
from infrastructure.llm.ollama_embeddings import OllamaEmbeddingProvider
from infrastructure.llm.rate_limiter import (
    AsyncOutboundRateLimiter,
    OutboundRateLimiterConfig,
    extract_retry_after_seconds,
    is_daily_or_unrecoverable_quota_error,
    is_quota_or_rate_limit_error,
)


class _FakeClock:
    def __init__(self, start: float = 0.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


class _ResourceExhaustedError(Exception):
    pass


def test_config_exposes_rpm_and_backoff_parameters_and_quota_classifier() -> None:
    emb_cfg = EmbeddingSettings(_env_file=None)  # type: ignore[call-arg]
    llm_cfg = LLMSettings(_env_file=None)  # type: ignore[call-arg]
    assert emb_cfg.embedding_rpm_limit >= 1
    assert emb_cfg.embedding_burst_capacity >= 1
    assert emb_cfg.embedding_backoff_base_seconds > 0.0
    assert emb_cfg.embedding_backoff_max_seconds >= emb_cfg.embedding_backoff_base_seconds
    assert 0.0 <= emb_cfg.embedding_backoff_jitter_ratio <= 1.0

    assert llm_cfg.llm_rpm_limit >= 1
    assert llm_cfg.llm_burst_capacity >= 1
    assert llm_cfg.llm_backoff_base_seconds > 0.0
    assert llm_cfg.llm_backoff_max_seconds >= llm_cfg.llm_backoff_base_seconds
    assert 0.0 <= llm_cfg.llm_backoff_jitter_ratio <= 1.0

    req = httpx.Request("POST", "https://api.example.com")
    resp_429 = httpx.Response(429, request=req)
    resp_500 = httpx.Response(500, request=req)
    assert is_quota_or_rate_limit_error(
        httpx.HTTPStatusError("429", request=req, response=resp_429)
    )
    assert not is_quota_or_rate_limit_error(
        httpx.HTTPStatusError("500", request=req, response=resp_500)
    )
    assert is_quota_or_rate_limit_error(_ResourceExhaustedError("quota exceeded"))


@pytest.mark.asyncio
async def test_token_bucket_burst_and_rpm_pacing_without_real_sleep() -> None:
    fake = _FakeClock()
    limiter = AsyncOutboundRateLimiter(
        OutboundRateLimiterConfig(rpm_limit=60, burst_capacity=2),
        clock=fake.clock,
        sleeper=fake.sleep,
        rng=lambda a, b: (a + b) / 2.0,
    )
    # First two calls consume the burst immediately
    assert await limiter.acquire() == 0.0
    assert await limiter.acquire() == 0.0
    assert fake.sleeps == []

    # 3rd and 4th calls must pace at 1.0s each (60 RPM = 1 token/sec)
    waited_3 = await limiter.acquire()
    waited_4 = await limiter.acquire()
    assert waited_3 == pytest.approx(1.0)
    assert waited_4 == pytest.approx(1.0)
    assert fake.sleeps == [pytest.approx(1.0), pytest.approx(1.0)]


@pytest.mark.asyncio
async def test_jittered_exponential_backoff_and_non_retryable_pass_through() -> None:
    fake = _FakeClock()
    limiter = AsyncOutboundRateLimiter(
        OutboundRateLimiterConfig(
            rpm_limit=600,
            burst_capacity=10,
            max_retries=2,
            base_backoff_seconds=1.0,
            max_backoff_seconds=3.0,
            jitter_ratio=0.2,
        ),
        clock=fake.clock,
        sleeper=fake.sleep,
        rng=lambda _low, high: high,  # deterministic upper-bound jitter (+20%)
    )

    attempts = 0

    async def _flaky_429() -> str:
        nonlocal attempts
        attempts += 1
        if attempts <= 2:
            raise _ResourceExhaustedError("429 ResourceExhausted")
        return "ok"

    result = await limiter.execute(_flaky_429)
    assert result == "ok"
    assert attempts == 3
    # Attempt 0: min(3.0, 1.0 * 2^0) * 1.2 = 1.2; Attempt 1: min(3.0, 1.0 * 2^1) * 1.2 = 2.4
    assert fake.sleeps == [pytest.approx(1.2), pytest.approx(2.4)]

    # Non-retryable domain error must never be retried
    non_retry_calls = 0

    async def _bad_dim() -> str:
        nonlocal non_retry_calls
        non_retry_calls += 1
        raise EmbeddingDimensionError("bad dims")

    with pytest.raises(EmbeddingDimensionError):
        await limiter.execute(_bad_dim, non_retryable=(EmbeddingDimensionError,))
    assert non_retry_calls == 1


@pytest.mark.asyncio
async def test_all_llm_and_embedding_adapters_and_factories_use_rate_limiter() -> None:
    fake = _FakeClock()
    limiter = AsyncOutboundRateLimiter(
        OutboundRateLimiterConfig(rpm_limit=60, burst_capacity=1, max_retries=1),
        clock=fake.clock,
        sleeper=fake.sleep,
        rng=lambda a, b: a,
    )

    # 1. GeminiEmbeddingProvider
    class _FakeGeminiEmbedClient:
        async def aembed_documents(self, texts: list[str], **_kw: Any) -> list[list[float]]:
            return [[0.1] * 768 for _ in texts]

        async def aembed_query(self, text: str, **_kw: Any) -> list[float]:
            _ = text
            return [0.1] * 768

    gem_emb = GeminiEmbeddingProvider(client=_FakeGeminiEmbedClient(), rate_limiter=limiter)
    await gem_emb.embed_query("q1")
    await gem_emb.embed_query("q2")
    assert len(fake.sleeps) == 1  # 2nd query paced after burst=1

    # 2. OllamaEmbeddingProvider
    def _ollama_embed_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"embeddings": [[0.2] * 768]})

    ol_emb = OllamaEmbeddingProvider(
        transport=httpx.MockTransport(_ollama_embed_handler),
        rate_limiter=limiter,
    )
    await ol_emb.embed_query("q3")
    assert len(fake.sleeps) == 2

    # 3. Auditors (Gemini, Groq, Ollama)
    payload = GuardrailedPromptPayload(
        nonce="0123456789abcdef",
        wrapped_untrusted_context=(
            "<untrusted_context_0123456789abcdef>hi</untrusted_context_0123456789abcdef>"
        ),
        wrapped_scanned_code="<scanned_code_0123456789abcdef>x=1</scanned_code_0123456789abcdef>",
    )
    expected_out = AuditLLMOutput(findings=[], analysis_summary="Clean")

    class _FakeRunnable:
        async def ainvoke(self, _msgs: list[tuple[str, str]]) -> AuditLLMOutput:
            return expected_out

    gem_aud = GeminiComplianceAuditorLLM(structured_runnable=_FakeRunnable(), rate_limiter=limiter)
    await gem_aud.audit_compliance(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        signals=[],
        candidate_regulatory_tags=[],
        retrieved_chunks=[],
        guardrailed_payload=payload,
    )
    assert len(fake.sleeps) == 3

    groq_transport = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": expected_out.model_dump_json()}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )
    )
    groq_aud = GroqComplianceAuditorLLM(
        api_key=SecretStr("gsk-test-" + "0" * 16),
        transport=groq_transport,
        rate_limiter=limiter,
    )
    await groq_aud.audit_compliance(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        signals=[],
        candidate_regulatory_tags=[],
        retrieved_chunks=[],
        guardrailed_payload=payload,
    )
    assert len(fake.sleeps) == 4

    ol_aud_transport = httpx.MockTransport(
        lambda _r: httpx.Response(
            200,
            json={"message": {"content": expected_out.model_dump_json()}},
        )
    )
    ol_aud = OllamaComplianceAuditorLLM(transport=ol_aud_transport, rate_limiter=limiter)
    await ol_aud.audit_compliance(
        tenant_id="acme_corp",
        audit_date=date(2026, 8, 2),
        signals=[],
        candidate_regulatory_tags=[],
        retrieved_chunks=[],
        guardrailed_payload=payload,
    )
    assert len(fake.sleeps) == 5

    # Factories attach rate limiters automatically
    built_emb = create_embedding_provider(
        EmbeddingSettings(_env_file=None, llm_provider="ollama")  # type: ignore[call-arg]
    )
    built_aud = create_auditor_llm(
        LLMSettings(_env_file=None, llm_provider="ollama")  # type: ignore[call-arg]
    )
    assert getattr(built_emb, "_rate_limiter", None) is not None
    assert getattr(built_aud, "_rate_limiter", None) is not None
    with pytest.raises(LLMProviderError):
        GroqComplianceAuditorLLM(api_key=None)


@pytest.mark.asyncio
async def test_extract_retry_after_seconds_and_execute_honors_wrapped_google_retry_delay() -> None:
    req = httpx.Request("POST", "https://api.example.invalid/v1/embeddings")
    resp_429 = httpx.Response(429, headers={"Retry-After": "42"}, request=req)
    http_429 = httpx.HTTPStatusError("429", request=req, response=resp_429)
    assert extract_retry_after_seconds(http_429) == pytest.approx(42.0)

    resp_huge = httpx.Response(429, headers={"Retry-After": "999"}, request=req)
    http_huge = httpx.HTTPStatusError("429", request=req, response=resp_huge)
    assert extract_retry_after_seconds(http_huge, max_delay_seconds=65.0) == pytest.approx(65.0)

    assert extract_retry_after_seconds(RuntimeError("plain failure without hints")) is None

    inner = _ResourceExhaustedError(
        "429 RESOURCE_EXHAUSTED. Please retry in 44.23s. 'retryDelay': '44s'"
    )
    wrapped = RuntimeError("GoogleGenerativeAIError wrapper")
    wrapped.__cause__ = inner
    assert is_quota_or_rate_limit_error(wrapped) is True
    assert extract_retry_after_seconds(wrapped) == pytest.approx(44.23)

    fake = _FakeClock()
    limiter = AsyncOutboundRateLimiter(
        OutboundRateLimiterConfig(
            rpm_limit=600,
            burst_capacity=5,
            max_retries=1,
            base_backoff_seconds=0.5,
            max_backoff_seconds=8.0,
            max_server_retry_delay_seconds=65.0,
        ),
        clock=fake.clock,
        sleeper=fake.sleep,
        rng=lambda _low, _high: 0.0,
    )

    calls = 0

    async def _wrapped_quota_flaky() -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise wrapped
        return "recovered"

    assert await limiter.execute(_wrapped_quota_flaky) == "recovered"
    assert calls == 2
    assert fake.sleeps == [pytest.approx(44.23)]


@pytest.mark.asyncio
async def test_daily_or_unrecoverable_quota_error_fails_fast_without_sleep() -> None:
    daily_inner = _ResourceExhaustedError(
        "429 RESOURCE_EXHAUSTED. Embed content requests per day limit exceeded. "
        "'retryDelay': '50072s'"
    )
    daily_wrapped = RuntimeError("GoogleGenerativeAIError wrapper")
    daily_wrapped.__cause__ = daily_inner
    assert is_daily_or_unrecoverable_quota_error(daily_wrapped, max_delay_seconds=65.0) is True

    req = httpx.Request("POST", "https://api.example.invalid/v1/embeddings")
    resp_hour = httpx.Response(429, headers={"Retry-After": "3600"}, request=req)
    http_hour = httpx.HTTPStatusError("429", request=req, response=resp_hour)
    assert is_daily_or_unrecoverable_quota_error(http_hour, max_delay_seconds=65.0) is True
    assert extract_retry_after_seconds(http_hour, max_delay_seconds=65.0) == pytest.approx(65.0)

    fake = _FakeClock()
    limiter = AsyncOutboundRateLimiter(
        OutboundRateLimiterConfig(
            rpm_limit=600,
            burst_capacity=5,
            max_retries=3,
            max_server_retry_delay_seconds=65.0,
        ),
        clock=fake.clock,
        sleeper=fake.sleep,
        rng=lambda _low, _high: 0.0,
    )

    calls = 0

    async def _daily_exhausted() -> str:
        nonlocal calls
        calls += 1
        raise daily_wrapped

    with pytest.raises(RuntimeError, match="GoogleGenerativeAIError wrapper"):
        await limiter.execute(_daily_exhausted)
    assert calls == 1
    assert fake.sleeps == []
