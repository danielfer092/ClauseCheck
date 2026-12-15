"""Pure domain port for secret/credential redaction during artifact export."""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class TextScrubberPort(Protocol):
    """Pure domain port for redacting secrets/credentials from exported artifact text."""

    def scrub(self, text: str) -> str:
        """Return a redacted version of text without exposing credentials or secrets."""
        ...
