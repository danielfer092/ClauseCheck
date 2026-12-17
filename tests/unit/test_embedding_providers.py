"""Unit tests for 768-dim EmbeddingProvider adapters and configuration."""

from __future__ import annotations

import importlib.metadata
import json

import httpx
import pytest
from pydantic import SecretStr

from domain.entities.normative_chunk import EMBEDDING_DIMENSION
from domain.exceptions import EmbeddingDimensionError, EmbeddingProviderError
from domain.ports.embedding_provider import EmbeddingProvider
from infrastructure.config import EmbeddingSettings
from infrastructure.llm.factory import create_embedding_provider
from infrastructure.llm.gemini_embeddings import GeminiEmbeddingProvider
from infrastructure.llm.ollama_embeddings import OllamaEmbeddingProvider


class _StubGeminiClient:
    def __init__(
        self,
        *,
        fail_times: int = 0,
        vector_dim: int = EMBEDDING_DIMENSION,
        inject_nan: bool = False,
        drop_last: bool = False,
    ) -> None:
        self.fail_times = fail_times
        self.vector_dim = vector_dim
        self.inject_nan = inject_nan
        self.drop_last = drop_last
        self.doc_calls: list[dict[str, object]] = []
        self.query_calls: list[dict[str, object]] = []

    async def aembed_documents(
        self,
        texts: list[str],
        *,
        batch_size: int = 100,
        task_type: str | None = None,
        titles: list[str] | None = None,
        output_dimensionality: int | None = None,
    ) -> list[list[float]]:
        self.doc_calls.append(
            {
                "texts": texts,
                "batch_size": batch_size,
                "task_type": task_type,
                "output_dimensionality": output_dimensionality,
            }
        )
        if self.fail_times > 0:
            self.fail_times -= 1
            raise RuntimeError("429 Too Many Requests")

        count = len(texts) - 1 if self.drop_last and texts else len(texts)
        vectors: list[list[float]] = []
        for _ in range(count):
            vec = [0.2] * self.vector_dim
            if self.inject_nan and vec:
                vec[0] = float("nan")
            vectors.append(vec)
        return vectors

    async def aembed_query(
        self,
        text: str,
        *,
        task_type: str | None = None,
        title: str | None = None,
        output_dimensionality: int | None = None,
    ) -> list[float]:
        self.query_calls.append(
            {
                "text": text,
                "task_type": task_type,
                "output_dimensionality": output_dimensionality,
            }
        )
        vec = [0.3] * self.vector_dim
        if self.inject_nan and vec:
            vec[0] = float("nan")
        return vec


def test_embedding_settings_rejects_non_768_dimension(monkeypatch: pytest.MonkeyPatch) -> None:
    """Reject configured embedding_dimension != 768."""
    monkeypatch.delenv("EMBEDDING_DIMENSION", raising=False)
    settings = EmbeddingSettings(_env_file=None)  # type: ignore[call-arg]
    assert settings.embedding_dimension == EMBEDDING_DIMENSION

    with pytest.raises(EmbeddingDimensionError):
        EmbeddingSettings(_env_file=None, embedding_dimension=3072)  # type: ignore[call-arg]


def test_gemini_provider_fails_fast_without_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail fast with EmbeddingProviderError when GOOGLE_API_KEY is missing."""
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    settings = EmbeddingSettings(
        _env_file=None,  # type: ignore[call-arg]
        llm_provider="gemini",
        google_api_key=None,
    )
    with pytest.raises(EmbeddingProviderError):
        create_embedding_provider(settings)


async def test_gemini_provider_forces_768_dim_batches_and_retries_transient_errors() -> None:
    """Pass output_dimensionality=768, batch inputs, and retry transient errors."""
    client = _StubGeminiClient(fail_times=2)
    provider = GeminiEmbeddingProvider(
        model="gemini-embedding-001",
        api_key="super-secret-value",
        batch_size=2,
        max_retries=3,
        retry_min_seconds=0.0,
        retry_max_seconds=0.0,
        client=client,
    )
    assert isinstance(provider, EmbeddingProvider)

    vectors = await provider.embed_texts(["clause 1", "clause 2", "clause 3"])
    assert len(vectors) == 3
    assert all(len(v) == EMBEDDING_DIMENSION for v in vectors)
    assert len(client.doc_calls) == 4  # 2 failures + 1st batch success + 2nd batch success
    assert all(call["output_dimensionality"] == 768 for call in client.doc_calls)
    assert all(call["task_type"] == "RETRIEVAL_DOCUMENT" for call in client.doc_calls)

    query_vec = await provider.embed_query("biometrics")
    assert len(query_vec) == EMBEDDING_DIMENSION
    assert client.query_calls[0]["output_dimensionality"] == 768
    assert client.query_calls[0]["task_type"] == "RETRIEVAL_QUERY"


async def test_gemini_provider_rejects_3072_dim_nan_and_length_mismatch() -> None:
    """Raise EmbeddingDimensionError immediately without retrying dimension bugs."""
    bad_dim_client = _StubGeminiClient(vector_dim=3072)
    bad_dim_provider = GeminiEmbeddingProvider(
        model="gemini-embedding-001",
        api_key="test-key",
        retry_min_seconds=0.0,
        retry_max_seconds=0.0,
        client=bad_dim_client,
    )
    with pytest.raises(EmbeddingDimensionError):
        await bad_dim_provider.embed_texts(["clause"])
    assert len(bad_dim_client.doc_calls) == 1

    nan_client = _StubGeminiClient(inject_nan=True)
    nan_provider = GeminiEmbeddingProvider(
        model="gemini-embedding-001",
        api_key="test-key",
        retry_min_seconds=0.0,
        retry_max_seconds=0.0,
        client=nan_client,
    )
    with pytest.raises(EmbeddingDimensionError):
        await nan_provider.embed_query("clause")

    mismatch_client = _StubGeminiClient(drop_last=True)
    mismatch_provider = GeminiEmbeddingProvider(
        model="gemini-embedding-001",
        api_key="test-key",
        retry_min_seconds=0.0,
        retry_max_seconds=0.0,
        client=mismatch_client,
    )
    with pytest.raises(EmbeddingDimensionError):
        await mismatch_provider.embed_texts(["a", "b"])


async def test_ollama_provider_retries_validates_and_factory_selects() -> None:
    """Call /api/embed, retry 503 once, validate 768-dim output, and test factory selection."""
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        assert request.url.path == "/api/embed"
        body = json.loads(request.content.decode("utf-8"))
        inputs = body["input"]
        count = len(inputs) if isinstance(inputs, list) else 1
        if attempts == 1:
            return httpx.Response(503, json={"error": "warming up"})
        return httpx.Response(200, json={"embeddings": [[0.1] * EMBEDDING_DIMENSION] * count})

    transport = httpx.MockTransport(handler)
    provider = OllamaEmbeddingProvider(
        base_url="http://localhost:11434",
        model="nomic-embed-text",
        max_retries=2,
        retry_min_seconds=0.0,
        retry_max_seconds=0.0,
        transport=transport,
    )
    assert isinstance(provider, EmbeddingProvider)

    vectors = await provider.embed_texts(["c1", "c2"])
    assert len(vectors) == 2
    assert all(len(v) == EMBEDDING_DIMENSION for v in vectors)
    assert attempts == 2

    q_vec = await provider.embed_query("query")
    assert len(q_vec) == EMBEDDING_DIMENSION

    ollama_settings = EmbeddingSettings(
        _env_file=None,  # type: ignore[call-arg]
        llm_provider="ollama",
        embedding_model="nomic-embed-text",
    )
    created = create_embedding_provider(ollama_settings)
    assert isinstance(created, OllamaEmbeddingProvider)


def test_gemini_provider_requires_langchain_google_genai_v4_and_accepts_api_key_without_adc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guard against Dependabot downgrades back to langchain-google-genai 3.x gRPC ADC."""
    raw_version = importlib.metadata.version("langchain-google-genai")
    major_version = int(raw_version.split(".", maxsplit=1)[0])
    assert major_version >= 4, (
        f"Expected langchain-google-genai>=4.0.0, found {raw_version!r}; "
        "3.x regresses to legacy ADC-dependent gRPC transport."
    )

    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    provider = GeminiEmbeddingProvider(
        model="gemini-embedding-001",
        api_key=SecretStr("AIzaFakeUnitTestKey" + "0" * 24),
    )
    assert provider._client is not None
