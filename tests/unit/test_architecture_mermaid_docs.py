"""Static verification tests for Sprint 6 Mermaid architecture docs, ADR-0008, and Roadmap sync."""

from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ARCH_DIR = PROJECT_ROOT / "docs" / "architecture"
MERMAID_DOCS = (
    "01-hexagonal-architecture.md",
    "02-audit-and-grounding-pipeline.md",
    "03-dual-transport-mcp-oidc.md",
    "04-observability-siem-pgaudit.md",
)
_MERMAID_BLOCK_RE = re.compile(r"```mermaid\s*\n(.*?)```", re.DOTALL)
_HTML_TAG_RE = re.compile(r"<\s*/?\s*(?:br|div|span|script|p|b|i|table|tr|td)\b", re.IGNORECASE)


def test_four_versioned_mermaid_architecture_docs_exist_and_are_valid() -> None:
    for filename in MERMAID_DOCS:
        doc_path = ARCH_DIR / filename
        assert doc_path.exists(), f"Missing architecture doc: {doc_path}"
        content = doc_path.read_text(encoding="utf-8")
        blocks = _MERMAID_BLOCK_RE.findall(content)
        assert blocks, f"Expected at least one fenced mermaid block in {filename}"
        for block in blocks:
            first_line = next(
                (line.strip() for line in block.splitlines() if line.strip()),
                "",
            )
            assert first_line.startswith(("flowchart ", "sequenceDiagram")), (
                f"Unsupported or invalid Mermaid header in {filename}: {first_line!r}"
            )
            assert not _HTML_TAG_RE.search(block), (
                f"HTML tag found inside Mermaid diagram in {filename}"
            )


def test_adr_0008_accepted_and_docs_synchronized_for_sprint6() -> None:
    adr_text = (
        PROJECT_ROOT / "docs" / "adr" / "0008-cloud-auth-siem-and-llmops-evaluation.md"
    ).read_text(encoding="utf-8")
    assert "- **Status:** Accepted" in adr_text

    index_text = (PROJECT_ROOT / "docs" / "adr" / "0000-index.md").read_text(encoding="utf-8")
    assert "0008-cloud-auth-siem-and-llmops-evaluation.md" in index_text
    assert "| Accepted | Sprint 6 |" in index_text

    readme_text = (PROJECT_ROOT / "README.md").read_text(encoding="utf-8")
    for expected in (
        "OAuth2/OIDC",
        "SIEM",
        "pgaudit",
        "--profile langfuse",
        "docs/architecture/",
        "- [x] **Sprint 6",
    ):
        assert expected in readme_text, f"README.md missing Sprint 6 reference: {expected}"

    master_spec = (PROJECT_ROOT / "specs" / "000-master-spec.md").read_text(encoding="utf-8")
    assert "Sprint 6 (Completed)" in master_spec

    threat_model = (PROJECT_ROOT / "docs" / "security" / "threat-model.md").read_text(
        encoding="utf-8"
    )
    assert "OAuth2/OIDC" in threat_model
    assert "pgaudit" in threat_model
