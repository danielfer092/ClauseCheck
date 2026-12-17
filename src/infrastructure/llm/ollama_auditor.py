"""Local Ollama structured ComplianceAuditorLLM adapter over httpx."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date

import httpx
from pydantic import ValidationError
from tenacity import (
    AsyncRetrying,
    retry_if_not_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from domain.entities.audit import AuditLLMOutput, GuardrailedPromptPayload
from domain.entities.normative_chunk import NormativeChunk
from domain.entities.prefilter import PrefilterSignal
from domain.exceptions import LLMProviderError
from infrastructure.config import validate_http_base_url
from infrastructure.llm.prompts import build_audit_system_prompt, build_audit_user_prompt
from infrastructure.llm.rate_limiter import AsyncOutboundRateLimiter


class OllamaComplianceAuditorLLM:
    """Async Ollama /api/chat structured JSON auditor with granular timeouts and retries."""

    def __init__(
        self,
        *,
        base_url: str = "http://localhost:11434",
        model: str = "llama3.2",
        temperature: float = 0.0,
        timeout_seconds: float = 30.0,
        max_retries: int = 3,
        retry_min_seconds: float = 0.5,
        retry_max_seconds: float = 8.0,
        transport: httpx.AsyncBaseTransport | None = None,
        rate_limiter: AsyncOutboundRateLimiter | None = None,
    ) -> None:
        self._base_url = validate_http_base_url(base_url, setting_name="ollama_base_url")
        self._model = model
        self._temperature = temperature
        self._timeout = httpx.Timeout(
            connect=5.0,
            read=timeout_seconds,
            write=10.0,
            pool=5.0,
        )
        self._max_retries = max(0, max_retries)
        self._retry_min_seconds = retry_min_seconds
        self._retry_max_seconds = retry_max_seconds
        self._transport = transport
        self._last_token_usage: tuple[int, int] | None = None
        self._rate_limiter = rate_limiter

    @property
    def provider_name(self) -> str:
        """Return canonical LLM provider identifier."""
        return "ollama"

    @property
    def model_name(self) -> str:
        """Return configured model identifier."""
        return self._model

    @property
    def last_token_usage(self) -> tuple[int, int] | None:
        """Return last recorded (input_tokens, output_tokens) when available."""
        return self._last_token_usage

    @property
    def timeout(self) -> httpx.Timeout:
        """Return configured granular httpx.Timeout."""
        return self._timeout

    def _retrying(self) -> AsyncRetrying:
        return AsyncRetrying(
            stop=stop_after_attempt(self._max_retries + 1),
            wait=wait_exponential(
                min=self._retry_min_seconds,
                max=self._retry_max_seconds,
            ),
            retry=retry_if_not_exception_type((LLMProviderError,)),
            reraise=True,
        )

    async def audit_compliance(
        self,
        *,
        tenant_id: str,
        audit_date: date,
        signals: Sequence[PrefilterSignal],
        candidate_regulatory_tags: Sequence[str],
        retrieved_chunks: Sequence[NormativeChunk],
        guardrailed_payload: GuardrailedPromptPayload,
        correction_feedback: Sequence[str] = (),
    ) -> AuditLLMOutput:
        """Call Ollama /api/chat with JSON Schema format and validate AuditLLMOutput."""
        system_prompt = build_audit_system_prompt(nonce=guardrailed_payload.nonce)
        user_prompt = build_audit_user_prompt(
            tenant_id=tenant_id,
            audit_date=audit_date,
            signals=signals,
            candidate_regulatory_tags=candidate_regulatory_tags,
            retrieved_chunks=retrieved_chunks,
            guardrailed_payload=guardrailed_payload,
            correction_feedback=correction_feedback,
        )
        request_body = {
            "model": self._model,
            "stream": False,
            "format": AuditLLMOutput.model_json_schema(),
            "options": {"temperature": self._temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        try:
            self._last_token_usage = None
            async with httpx.AsyncClient(
                base_url=self._base_url,
                timeout=self._timeout,
                transport=self._transport,
            ) as client:

                async def _call() -> AuditLLMOutput:
                    response = await client.post("/api/chat", json=request_body)
                    response.raise_for_status()
                    payload = response.json()
                    if isinstance(payload, dict):
                        in_tok = payload.get("prompt_eval_count")
                        out_tok = payload.get("eval_count")
                        if isinstance(in_tok, int) and isinstance(out_tok, int):
                            self._last_token_usage = (max(0, in_tok), max(0, out_tok))
                    message = payload.get("message") if isinstance(payload, dict) else None
                    content = message.get("content") if isinstance(message, dict) else None
                    if not isinstance(content, str) or not content.strip():
                        raise LLMProviderError(
                            "Ollama returned an empty or malformed response payload."
                        )
                    try:
                        return AuditLLMOutput.model_validate_json(content)
                    except ValidationError as exc:
                        raise LLMProviderError(
                            f"Ollama returned invalid AuditLLMOutput JSON: {type(exc).__name__}."
                        ) from exc

                if self._rate_limiter is not None:
                    return await self._rate_limiter.execute(
                        _call,
                        non_retryable=(LLMProviderError,),
                    )
                async for attempt in self._retrying():
                    with attempt:
                        return await _call()
        except LLMProviderError:
            raise
        except Exception as exc:
            raise LLMProviderError(
                f"Ollama compliance audit failed after retries: {type(exc).__name__}."
            ) from exc
        raise LLMProviderError("Ollama compliance audit retry loop terminated unexpectedly.")
