"""Pure domain sanitization, path normalization, and CI risk-gate evaluation."""

from __future__ import annotations

import re
from typing import Final

from domain.entities.artifacts import RiskGateThreshold
from domain.entities.audit import AuditReport, GroundingStatus
from domain.entities.audit_finding import RiskLevel

_REDACTED_UNSAFE_PATH: Final[str] = "_redacted_unsafe_path_"
_CONTROL_CHARS_ALL_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_CONTROL_CHARS_NON_WS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WINDOWS_DRIVE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z]:")
_URI_SCHEME_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_WORKFLOW_CMD_RE: Final[re.Pattern[str]] = re.compile(
    r"::(error|warning|notice|debug|set-output|set-env|add-mask|save-state|group|endgroup|stop-commands|add-path)\b",
    re.IGNORECASE,
)

_RISK_RANK: Final[dict[RiskLevel, int]] = {
    RiskLevel.MINIMAL: 0,
    RiskLevel.LIMITED: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.UNACCEPTABLE: 3,
}


def normalize_sarif_relative_uri(raw_path: str) -> tuple[str, bool]:
    """Normalize a source file path to a safe relative POSIX URI or redact unsafe paths."""
    if _CONTROL_CHARS_ALL_RE.search(raw_path):
        return (_REDACTED_UNSAFE_PATH, True)

    trimmed = raw_path.strip()
    if not trimmed:
        return (_REDACTED_UNSAFE_PATH, True)

    posix_candidate = trimmed.replace("\\", "/")
    if (
        posix_candidate.startswith("/")
        or posix_candidate.startswith("~")
        or _WINDOWS_DRIVE_RE.match(posix_candidate)
        or _URI_SCHEME_RE.match(posix_candidate)
        or "://" in posix_candidate
    ):
        return (_REDACTED_UNSAFE_PATH, True)

    raw_segments = [seg for seg in posix_candidate.split("/") if seg not in ("", ".")]
    if not raw_segments or any(seg == ".." for seg in raw_segments):
        return (_REDACTED_UNSAFE_PATH, True)

    return ("/".join(raw_segments), False)


def neutralize_github_workflow_commands(text: str) -> str:
    """Escape GitHub Actions workflow command prefixes inside untrusted text."""
    return _WORKFLOW_CMD_RE.sub(lambda match: f"\\:\\:{match.group(1)}", text)


def escape_markdown_and_html(text: str, *, inline_table: bool = False) -> str:
    """Escape HTML tags, defang workflow commands, and escape Markdown table breakouts."""
    cleaned = _CONTROL_CHARS_NON_WS_RE.sub("", text)
    cleaned = cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if inline_table:
        cleaned = " ".join(cleaned.splitlines())
        cleaned = (
            cleaned.replace("\\", "\\\\")
            .replace("|", "\\|")
            .replace("`", "\\`")
            .replace("[", "\\[")
            .replace("]", "\\]")
        )
    return neutralize_github_workflow_commands(cleaned)


def evaluate_risk_gate(report: AuditReport, threshold: RiskGateThreshold) -> bool:
    """Return True when the compliance gate blocks based on risk threshold or failed grounding."""
    if threshold == "NONE":
        return False
    if report.grounding_status == GroundingStatus.FAILED:
        return True
    threshold_level = RiskLevel(threshold)
    return _RISK_RANK[report.overall_risk_level] >= _RISK_RANK[threshold_level]
