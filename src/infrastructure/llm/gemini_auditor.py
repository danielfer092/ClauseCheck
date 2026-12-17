"""Gemini structured ComplianceAuditorLLM adapter using LCEL (no LLMChain)."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date
from typing import Protocol, cast

from langchain_google_genai import ChatGoogleGenerativeAI
from pydantic import SecretStr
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


class _StructuredAuditRunnable(Protocol):
    async def ainvoke(self, input: list[tuple[str, str]]) -> AuditLLMOutput: ...


class GeminiComplianceAuditorLLM:
    """Async Gemini compliance auditor returning validated AuditLLMOutput via LCEL."""

    def __init__(
        self,
        *,
        model: str = "gemini-3.5-flash-lite",
        api_key: str | SecretStr | None = None,
        temperature: float = 0.0,
        timeout_seconds: float = 30.0,
        max_retries: int = 3,
        retry_min_seconds: float = 0.5,
        retry_max_seconds: float = 8.0,
        structured_runnable: _StructuredAuditRunnable | None = None,
        rate_limiter: AsyncOutboundRateLimiter | None = None,
    ) -> None:
        self._model = model
        self._last_token_usage: tuple[int, int] | None = None
        self._max_retries = max(0, max_retries)
        self._retry_min_seconds = retry_min_seconds
        self._retry_max_seconds = retry_max_seconds
        self._rate_limiter = rate_limiter

        if structured_runnable is not None:
            self._runnable: _StructuredAuditRunnable = structured_runnable
            return

        secret_value = api_key.get_secret_value() if isinstance(api_key, SecretStr) else api_key
        clean_key = secret_value.strip() if isinstance(secret_value, str) else ""
        if not clean_key:
            raise LLMProviderError("GOOGLE_API_KEY is required when LLM_PROVIDER='gemini'.")

        chat_model = ChatGoogleGenerativeAI(
            model=model,
            api_key=SecretStr(clean_key),
            temperature=temperature,
            timeout=timeout_seconds,
        )
        self._runnable = cast(
            _StructuredAuditRunnable,
            chat_model.with_structured_output(AuditLLMOutput),
        )

    @property
    def provider_name(self) -> str:
        """Return canonical LLM provider identifier."""
        return "gemini"

    @property
    def model_name(self) -> str:
        """Return configured model identifier."""
        return self._model

    @property
    def last_token_usage(self) -> tuple[int, int] | None:
        """Return last recorded (input_tokens, output_tokens) when available."""
        return self._last_token_usage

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
        """Invoke Gemini LCEL structured output with bounded retries."""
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
        messages: list[tuple[str, str]] = [("system", system_prompt), ("human", user_prompt)]

        async def _call() -> AuditLLMOutput:
            raw_output = await self._runnable.ainvoke(messages)
            usage_meta = getattr(raw_output, "usage_metadata", None)
            if isinstance(usage_meta, dict):
                in_tok = usage_meta.get("input_tokens")
                out_tok = usage_meta.get("output_tokens")
                if isinstance(in_tok, int) and isinstance(out_tok, int):
                    self._last_token_usage = (max(0, in_tok), max(0, out_tok))
            if isinstance(raw_output, AuditLLMOutput):
                return raw_output
            return AuditLLMOutput.model_validate(raw_output)

        try:
            self._last_token_usage = None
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
                f"Gemini compliance audit failed after retries: {type(exc).__name__}."
            ) from exc
        raise LLMProviderError("Gemini compliance audit retry loop terminated unexpectedly.")
