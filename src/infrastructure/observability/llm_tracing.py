"""Dual-mode opt-in LLM tracing callbacks with mandatory fail-closed scrubbing."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, Generation, LLMResult

from domain.ports.telemetry import ScrubberChannel
from infrastructure.config import ObservabilitySettings
from infrastructure.observability.metrics import SecurityMetricsRegistry
from infrastructure.observability.scrubber import safe_scrub, scrub_value


def _digest_and_bytes(raw: Any) -> tuple[int, str]:
    if isinstance(raw, str):
        serialized = raw
    else:
        try:
            serialized = json.dumps(raw, default=str, ensure_ascii=False)
        except Exception:
            serialized = repr(raw)
    encoded = serialized.encode("utf-8", errors="replace")
    return len(encoded), hashlib.sha256(encoded).hexdigest()[:12]


def _summarize_prompts(prompts: Sequence[str]) -> list[str]:
    prompt_count = len(prompts)
    summaries: list[str] = []
    for prompt in prompts:
        byte_length, sha256_prefix = _digest_and_bytes(prompt)
        summaries.append(
            json.dumps(
                {
                    "redacted": True,
                    "prompt_count": prompt_count,
                    "byte_length": byte_length,
                    "sha256_prefix": sha256_prefix,
                },
                sort_keys=True,
            )
        )
    return summaries


def _summarize_messages(messages: Sequence[Sequence[Any]]) -> list[list[Any]]:
    message_count = sum(len(batch) for batch in messages)
    summarized_batches: list[list[Any]] = []
    for batch in messages:
        summarized_batch: list[Any] = []
        for msg in batch:
            content = getattr(msg, "content", msg)
            byte_length, sha256_prefix = _digest_and_bytes(content)
            role = getattr(msg, "type", type(msg).__name__)
            summary_dict = {
                "redacted": True,
                "message_count": message_count,
                "role": str(role),
                "byte_length": byte_length,
                "sha256_prefix": sha256_prefix,
            }
            if isinstance(msg, BaseMessage):
                summary_text = json.dumps(summary_dict, sort_keys=True)
                if str(role) == "ai":
                    summarized_batch.append(AIMessage(content=summary_text))
                else:
                    summarized_batch.append(HumanMessage(content=summary_text))
            else:
                summarized_batch.append(summary_dict)
        summarized_batches.append(summarized_batch)
    return summarized_batches


def _summarize_response(response: Any) -> Any:
    if isinstance(response, LLMResult):
        generation_count = sum(len(gens) for gens in response.generations)
        safe_generations: list[list[Any]] = []
        for gens in response.generations:
            safe_gens: list[Any] = []
            for gen in gens:
                msg_obj = getattr(gen, "message", None)
                raw_text = (
                    getattr(msg_obj, "content", None)
                    if msg_obj is not None
                    else getattr(gen, "text", "")
                )
                byte_length, sha256_prefix = _digest_and_bytes(raw_text)
                summary_str = json.dumps(
                    {
                        "redacted": True,
                        "generation_count": generation_count,
                        "byte_length": byte_length,
                        "sha256_prefix": sha256_prefix,
                    },
                    sort_keys=True,
                )
                if isinstance(gen, ChatGeneration) or msg_obj is not None:
                    safe_gens.append(
                        ChatGeneration(text=summary_str, message=AIMessage(content=summary_str))
                    )
                else:
                    safe_gens.append(Generation(text=summary_str))
            safe_generations.append(safe_gens)

        safe_llm_output: dict[str, Any] | None = None
        if isinstance(response.llm_output, Mapping):
            scrubbed_out = scrub_value(dict(response.llm_output))
            if isinstance(scrubbed_out, dict):
                safe_llm_output = scrubbed_out
        return LLMResult(generations=safe_generations, llm_output=safe_llm_output)

    byte_length, sha256_prefix = _digest_and_bytes(response)
    gen_count = len(response) if isinstance(response, (list, tuple)) else 1
    return {
        "redacted": True,
        "generation_count": gen_count,
        "byte_length": byte_length,
        "sha256_prefix": sha256_prefix,
    }


def _summarize_chain_payload(payload: Any, *, field_name: str) -> dict[str, Any]:
    byte_length, sha256_prefix = _digest_and_bytes(payload)
    summary: dict[str, Any] = {
        "redacted": True,
        "field": field_name,
        "byte_length": byte_length,
        "sha256_prefix": sha256_prefix,
        "key_count": len(payload) if isinstance(payload, Mapping) else 1,
    }
    if (
        isinstance(payload, Mapping)
        and isinstance(payload.get("messages"), Sequence)
        and not isinstance(payload.get("messages"), (str, bytes))
    ):
        summary["message_count"] = len(payload["messages"])
    return summary


def langsmith_hide_payload(
    payload: Any,
    *,
    on_drop: Callable[[ScrubberChannel], None] | None = None,
) -> dict[str, Any]:
    """Fail-closed LangSmith hide_inputs/hide_outputs wrapper that always returns a dict."""

    def _scrub_and_summarize(value: Any) -> dict[str, Any]:
        scrubbed = scrub_value(value)
        if not isinstance(scrubbed, Mapping):
            byte_length, sha256_prefix = _digest_and_bytes(value)
            return {
                "redacted": True,
                "dropped": False,
                "byte_length": byte_length,
                "sha256_prefix": sha256_prefix,
            }
        result: dict[str, Any] = {}
        for key, val in scrubbed.items():
            key_str = str(key)
            if (
                key_str == "prompts"
                and isinstance(val, Sequence)
                and not isinstance(val, (str, bytes))
            ):
                result[key_str] = _summarize_prompts([str(item) for item in val])
            elif (
                key_str == "messages"
                and isinstance(val, Sequence)
                and not isinstance(val, (str, bytes))
            ):
                byte_length, sha256_prefix = _digest_and_bytes(val)
                result[key_str] = {
                    "redacted": True,
                    "message_count": len(val),
                    "byte_length": byte_length,
                    "sha256_prefix": sha256_prefix,
                }
            elif key_str in {"response", "generations", "inputs", "outputs"}:
                byte_length, sha256_prefix = _digest_and_bytes(val)
                result[key_str] = {
                    "redacted": True,
                    "byte_length": byte_length,
                    "sha256_prefix": sha256_prefix,
                }
            else:
                result[key_str] = val
        return result

    ok, hidden = safe_scrub(
        _scrub_and_summarize,
        payload,
        channel="llm",
        on_drop=on_drop,
    )
    if not ok or not isinstance(hidden, dict):
        return {"redacted": True, "dropped": True}
    return hidden


class ScrubbingLLMCallbackHandler(BaseCallbackHandler):
    """Callback wrapper scrubbing prompts, messages, and outputs fail-closed before export."""

    def __init__(
        self,
        downstream: Any,
        *,
        metrics: SecurityMetricsRegistry | None = None,
        on_scrubber_drop: Callable[[ScrubberChannel], None] | None = None,
    ) -> None:
        super().__init__()
        self._downstream = downstream
        self._metrics = metrics
        self._on_scrubber_drop = on_scrubber_drop

    def _record_drop(self, channel: ScrubberChannel) -> None:
        if self._metrics is not None:
            self._metrics.increment("telemetry_scrubber_dropped_total")
        if self._on_scrubber_drop is not None:
            self._on_scrubber_drop(channel)

    def _scrub_or_drop(self, payload: Any) -> tuple[bool, Any]:
        return safe_scrub(
            scrub_value,
            payload,
            channel="llm",
            on_drop=self._record_drop,
        )

    def _forward(self, method_name: str, *args: Any, **kwargs: Any) -> None:
        handler = getattr(self._downstream, method_name, None)
        if not callable(handler):
            return
        try:
            handler(*args, **kwargs)
        except Exception:
            # Fail-open for availability if downstream LLM tracer fails.
            pass

    def on_llm_start(
        self,
        serialized: dict[str, Any],
        prompts: list[str],
        **kwargs: Any,
    ) -> None:
        ok, safe = self._scrub_or_drop({"serialized": serialized, "kwargs": kwargs})
        if not ok or not isinstance(safe, dict):
            return
        ok_p, safe_prompts = safe_scrub(
            _summarize_prompts,
            prompts,
            channel="llm",
            on_drop=self._record_drop,
        )
        if not ok_p or not isinstance(safe_prompts, list):
            return
        self._forward("on_llm_start", safe["serialized"], safe_prompts, **safe["kwargs"])

    def on_chat_model_start(
        self,
        serialized: dict[str, Any],
        messages: list[list[Any]],
        **kwargs: Any,
    ) -> None:
        ok, safe = self._scrub_or_drop({"serialized": serialized, "kwargs": kwargs})
        if not ok or not isinstance(safe, dict):
            return
        ok_m, safe_messages = safe_scrub(
            _summarize_messages,
            messages,
            channel="llm",
            on_drop=self._record_drop,
        )
        if not ok_m or not isinstance(safe_messages, list):
            return
        self._forward("on_chat_model_start", safe["serialized"], safe_messages, **safe["kwargs"])

    def on_llm_end(self, response: Any, **kwargs: Any) -> None:
        ok, safe = self._scrub_or_drop({"kwargs": kwargs})
        if not ok or not isinstance(safe, dict):
            return
        ok_r, safe_response = safe_scrub(
            _summarize_response,
            response,
            channel="llm",
            on_drop=self._record_drop,
        )
        if not ok_r or safe_response is None:
            return
        self._forward("on_llm_end", safe_response, **safe["kwargs"])

    def on_llm_error(self, error: BaseException, **kwargs: Any) -> None:
        ok, safe = self._scrub_or_drop({"error": str(error), "kwargs": kwargs})
        if not ok or not isinstance(safe, dict):
            return
        self._forward("on_llm_error", RuntimeError(str(safe["error"])), **safe["kwargs"])

    def on_chain_start(
        self,
        serialized: dict[str, Any],
        inputs: dict[str, Any],
        **kwargs: Any,
    ) -> None:
        ok, safe = self._scrub_or_drop({"serialized": serialized, "kwargs": kwargs})
        if not ok or not isinstance(safe, dict):
            return
        ok_i, safe_inputs = safe_scrub(
            lambda payload: _summarize_chain_payload(payload, field_name="inputs"),
            inputs,
            channel="llm",
            on_drop=self._record_drop,
        )
        if not ok_i or not isinstance(safe_inputs, dict):
            return
        self._forward("on_chain_start", safe["serialized"], safe_inputs, **safe["kwargs"])

    def on_chain_end(self, outputs: dict[str, Any], **kwargs: Any) -> None:
        ok, safe = self._scrub_or_drop({"kwargs": kwargs})
        if not ok or not isinstance(safe, dict):
            return
        ok_o, safe_outputs = safe_scrub(
            lambda payload: _summarize_chain_payload(payload, field_name="outputs"),
            outputs,
            channel="llm",
            on_drop=self._record_drop,
        )
        if not ok_o or not isinstance(safe_outputs, dict):
            return
        self._forward("on_chain_end", safe_outputs, **safe["kwargs"])


def build_llm_callbacks(
    settings: ObservabilitySettings,
    *,
    metrics: SecurityMetricsRegistry | None = None,
    on_scrubber_drop: Callable[[ScrubberChannel], None] | None = None,
) -> tuple[ScrubbingLLMCallbackHandler, ...]:
    """Build opt-in scrubbed LangChain/LangGraph tracing callbacks from ObservabilitySettings."""
    backend = settings.observability_llm_backend
    if backend == "none":
        return ()

    if backend == "langfuse":
        try:
            from langfuse import Langfuse
            from langfuse.langchain import CallbackHandler as LangfuseCallbackHandler

            secret = (
                settings.langfuse_secret_key.get_secret_value()
                if settings.langfuse_secret_key is not None
                else None
            )
            Langfuse(
                public_key=settings.langfuse_public_key,
                secret_key=secret,
                host=settings.langfuse_host,
                timeout=max(1, int(settings.otel_export_timeout_seconds)),
            )
            downstream = LangfuseCallbackHandler(public_key=settings.langfuse_public_key)
            return (
                ScrubbingLLMCallbackHandler(
                    downstream,
                    metrics=metrics,
                    on_scrubber_drop=on_scrubber_drop,
                ),
            )
        except Exception:
            return ()

    if backend == "langsmith":
        try:
            from langchain_core.tracers.langchain import LangChainTracer
            from langsmith import Client as LangSmithClient

            api_key = (
                settings.langsmith_api_key.get_secret_value()
                if settings.langsmith_api_key is not None
                else None
            )

            def _record_langsmith_drop(channel: ScrubberChannel) -> None:
                if metrics is not None:
                    metrics.increment("telemetry_scrubber_dropped_total")
                if on_scrubber_drop is not None:
                    on_scrubber_drop(channel)

            def _hide_payload(payload: Any) -> dict[str, Any]:
                return langsmith_hide_payload(payload, on_drop=_record_langsmith_drop)

            client = LangSmithClient(
                api_key=api_key,
                timeout_ms=int(settings.otel_export_timeout_seconds * 1000),
                hide_inputs=_hide_payload,
                hide_outputs=_hide_payload,
            )
            tracer = LangChainTracer(
                project_name=settings.langsmith_project,
                client=client,
            )
            return (
                ScrubbingLLMCallbackHandler(
                    tracer,
                    metrics=metrics,
                    on_scrubber_drop=on_scrubber_drop,
                ),
            )
        except Exception:
            return ()

    return ()


def llm_callbacks_or_empty(callbacks: Sequence[object]) -> list[object]:
    """Return list copy of callbacks for LangGraph RunnableConfig."""
    return list(callbacks)
