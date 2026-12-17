"""Groq OpenAI-compatible structured ComplianceAuditorLLM adapter over httpx."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date

import httpx
from pydantic import SecretStr, ValidationError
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
from infrastructure.llm.prompts import build_audit_system_prompt, build_audit_user_prompt
from infrastructure.llm.rate_limiter import AsyncOutboundRateLimiter


class GroqComplianceAuditorLLM:
    """Async Groq structured JSON auditor with granular timeouts and retries."""

    def __init__(
        self,
        *,
        api_key: str | SecretStr | None = None,
        model: str = "llama-3.3-70b-versatile",
        base_url: str = "https://api.groq.com/openai/v1",
        temperature: float = 0.0,
        timeout_seconds: float = 30.0,
        max_retries: int = 3,
        retry_min_seconds: float = 0.5,
        retry_max_seconds: float = 8.0,
        transport: httpx.AsyncBaseTransport | None = None,
        rate_limiter: AsyncOutboundRateLimiter | None = None,
    ) -> None:
        secret_value = api_key.get_secret_value() if isinstance(api_key, SecretStr) else api_key
        clean_key = secret_value.strip() if isinstance(secret_value, str) else ""
        if not clean_key:
            raise LLMProviderError("GROQ_API_KEY is required when LLM_PROVIDER='groq'.")

        self._api_key = SecretStr(clean_key)
        self._model = model
        self._base_url = base_url.rstrip("/")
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
        return "groq"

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
        """Call Groq chat completions with JSON mode and validate AuditLLMOutput."""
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
            "temperature": self._temperature,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = {
            "Authorization": f"Bearer {self._api_key.get_secret_value()}",
            "Content-Type": "application/json",
        }

        try:
            self._last_token_usage = None
            async with httpx.AsyncClient(
                base_url=self._base_url,
                timeout=self._timeout,
                transport=self._transport,
            ) as client:

                async def _call() -> AuditLLMOutput:
                    response = await client.post(
                        "/chat/completions",
                        headers=headers,
                        json=request_body,
                    )
                    response.raise_for_status()
                    payload = response.json()
                    usage = payload.get("usage") if isinstance(payload, dict) else None
                    if isinstance(usage, dict):
                        in_tok = usage.get("prompt_tokens")
                        out_tok = usage.get("completion_tokens")
                        if isinstance(in_tok, int) and isinstance(out_tok, int):
                            self._last_token_usage = (max(0, in_tok), max(0, out_tok))
                    choices = payload.get("choices") if isinstance(payload, dict) else None
                    first = choices[0] if isinstance(choices, list) and choices else None
                    message = first.get("message") if isinstance(first, dict) else None
                    content = message.get("content") if isinstance(message, dict) else None
                    if not isinstance(content, str) or not content.strip():
                        raise LLMProviderError(
                            "Groq returned an empty or malformed response payload."
                        )
                    try:
                        return AuditLLMOutput.model_validate_json(content)
                    except ValidationError as exc:
                        raise LLMProviderError(
                            f"Groq returned invalid AuditLLMOutput JSON: {type(exc).__name__}."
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
                f"Groq compliance audit failed after retries: {type(exc).__name__}."
            ) from exc
        raise LLMProviderError("Groq compliance audit retry loop terminated unexpectedly.")
