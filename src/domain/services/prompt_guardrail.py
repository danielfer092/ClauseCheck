"""Pure OWASP LLM01 random-nonce XML prompt-injection guardrail service."""

from __future__ import annotations

import re
import secrets
from collections.abc import Sequence
from typing import Final

from domain.entities.audit import GuardrailedPromptPayload
from domain.entities.prefilter import PrefilterSignal, UntrustedContext
from domain.exceptions import PromptGuardrailError

_NONCE_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{32,}$", re.IGNORECASE)
_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_BREAKOUT_TAG_RE: Final[re.Pattern[str]] = re.compile(
    r"<\s*/?\s*(?:scanned_code|untrusted_context)(?:[^>]*)?>",
    re.IGNORECASE,
)


def generate_crypto_nonce(byte_length: int = 16) -> str:
    """Return a cryptographic random hex nonce (>= 16 bytes / 128 bits)."""
    if isinstance(byte_length, bool) or byte_length < 16:
        raise PromptGuardrailError("Guardrail nonce requires at least 16 bytes (128 bits).")
    return secrets.token_hex(byte_length)


def _validate_nonce(nonce: str | None) -> str:
    if nonce is None:
        return generate_crypto_nonce()
    if not isinstance(nonce, str):
        raise PromptGuardrailError("Guardrail nonce must be a hexadecimal string.")
    cleaned = nonce.strip().lower()
    if not _NONCE_HEX_RE.fullmatch(cleaned):
        raise PromptGuardrailError(
            "Guardrail nonce must be a hexadecimal string of at least 32 characters (128 bits)."
        )
    return cleaned


def sanitize_untrusted_text(
    raw_text: str,
    *,
    nonce: str,
    max_chars: int,
) -> tuple[str, int, bool]:
    """Strip unsafe control chars, neutralize XML breakout tags, and enforce char bounds."""
    if max_chars < 1:
        raise PromptGuardrailError("max_chars must be >= 1.")
    clean_nonce = _validate_nonce(nonce)

    stripped_controls = _CONTROL_CHARS_RE.sub("", raw_text)

    neutralized_count = 0

    def _replace_tag(match: re.Match[str]) -> str:
        nonlocal neutralized_count
        neutralized_count += 1
        inner = match.group(0).strip("<>").strip()
        safe_inner = re.sub(re.escape(clean_nonce), "[REDACTED_NONCE]", inner, flags=re.IGNORECASE)
        return f"[NEUTRALIZED_TAG:{safe_inner}]"

    neutralized = _BREAKOUT_TAG_RE.sub(_replace_tag, stripped_controls)

    nonce_re = re.compile(re.escape(clean_nonce), re.IGNORECASE)
    neutralized, nonce_hits = nonce_re.subn("[REDACTED_NONCE]", neutralized)
    neutralized_count += nonce_hits

    was_truncated = len(neutralized) > max_chars
    if was_truncated:
        neutralized = neutralized[:max_chars]

    return neutralized, neutralized_count, was_truncated


def format_prefilter_signals(
    signals: Sequence[PrefilterSignal],
    candidate_regulatory_tags: Sequence[str] = (),
) -> str:
    """Format client/repository prefilter signals and tags for sandboxed XML wrapping."""
    sections: list[str] = []
    if candidate_regulatory_tags:
        sections.append(
            "[CANDIDATE_REGULATORY_TAGS]\n"
            + ", ".join(str(tag) for tag in candidate_regulatory_tags)
        )
    if signals:
        signal_lines = [
            (
                f"- [{sig.category.value}] source={sig.source.value} file={sig.source_file}"
                f":{sig.line_number or '?'} provider={sig.provider_name or 'none'} "
                f"evidence={sig.evidence!r} tags={list(sig.regulatory_tags)}"
            )
            for sig in signals
        ]
        sections.append("[PREFILTER_SIGNALS]\n" + "\n".join(signal_lines))
    return "\n\n".join(sections)


def _format_untrusted_context(
    untrusted_context: UntrustedContext,
    *,
    signals: Sequence[PrefilterSignal] = (),
    candidate_regulatory_tags: Sequence[str] = (),
) -> str:
    sections: list[str] = []
    signals_block = format_prefilter_signals(signals, candidate_regulatory_tags)
    if signals_block:
        sections.append(signals_block)
    if untrusted_context.readme_excerpt:
        sections.append(f"[README_EXCERPT]\n{untrusted_context.readme_excerpt}")
    if untrusted_context.manifest_free_text:
        manifest_lines = [
            f"{key}: {value}" for key, value in sorted(untrusted_context.manifest_free_text.items())
        ]
        sections.append("[MANIFEST_FREE_TEXT]\n" + "\n".join(manifest_lines))
    if untrusted_context.module_docstrings:
        doc_lines = [
            f"- {entry.source_file}: {entry.text}" for entry in untrusted_context.module_docstrings
        ]
        sections.append("[MODULE_DOCSTRINGS]\n" + "\n".join(doc_lines))
    return "\n\n".join(sections) if sections else "(none)"


def _format_code_excerpts(code_excerpts: Sequence[tuple[str, str]]) -> str:
    if not code_excerpts:
        return "(none)"
    blocks = [f"### FILE: {path}\n{content}" for path, content in code_excerpts]
    return "\n\n".join(blocks)


def build_guardrailed_payload(
    untrusted_context: UntrustedContext,
    *,
    code_excerpts: Sequence[tuple[str, str]] = (),
    signals: Sequence[PrefilterSignal] = (),
    candidate_regulatory_tags: Sequence[str] = (),
    nonce: str | None = None,
    max_untrusted_chars: int = 12_000,
    max_code_chars: int = 12_000,
) -> GuardrailedPromptPayload:
    """Wrap sanitized untrusted repository text and code excerpts in random-nonce XML tags."""
    active_nonce = _validate_nonce(nonce)

    raw_untrusted = _format_untrusted_context(
        untrusted_context,
        signals=signals,
        candidate_regulatory_tags=candidate_regulatory_tags,
    )
    safe_untrusted, untrusted_hits, untrusted_truncated = sanitize_untrusted_text(
        raw_untrusted,
        nonce=active_nonce,
        max_chars=max_untrusted_chars,
    )

    raw_code = _format_code_excerpts(code_excerpts)
    safe_code, code_hits, code_truncated = sanitize_untrusted_text(
        raw_code,
        nonce=active_nonce,
        max_chars=max_code_chars,
    )

    truncated_fields: list[str] = []
    if untrusted_truncated:
        truncated_fields.append("untrusted_context")
    if code_truncated:
        truncated_fields.append("scanned_code")

    return GuardrailedPromptPayload(
        nonce=active_nonce,
        wrapped_untrusted_context=(
            f"<untrusted_context_{active_nonce}>\n{safe_untrusted}\n</untrusted_context_{active_nonce}>"
        ),
        wrapped_scanned_code=(
            f"<scanned_code_{active_nonce}>\n{safe_code}\n</scanned_code_{active_nonce}>"
        ),
        truncated_fields=truncated_fields,
        neutralized_breakout_count=untrusted_hits + code_hits,
    )
