"""Unit tests for Sprint 2 domain ports."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import date

from domain.entities.legal_document import ParsedClauseDraft, ParsedLegalDocument
from domain.entities.normative_chunk import EMBEDDING_DIMENSION, HierarchyLevel, SourceType
from domain.entities.prefilter import RepositoryScanSnapshot
from domain.ports import (
    EmbeddingProvider,
    LegalDocumentParser,
    RepositoryScanner,
    SourceExcerptExtractor,
)


class _StubEmbeddingProvider:
    async def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        return [[0.1] * EMBEDDING_DIMENSION for _ in texts]

    async def embed_query(self, text: str) -> list[float]:
        return [0.1] * EMBEDDING_DIMENSION


class _StubLegalDocumentParser:
    async def parse_source(self, source_path: str) -> list[ParsedLegalDocument]:
        return [
            ParsedLegalDocument(
                source_document=source_path,
                norm_name="EU AI Act",
                source_type=SourceType.PUBLIC_LAW,
                hierarchy_level=HierarchyLevel.EU_REGULATION,
                default_valid_from=date(2026, 8, 2),
                clauses=[
                    ParsedClauseDraft(
                        article_ref="Art. 6",
                        content="High-risk classification.",
                        valid_from=date(2026, 8, 2),
                    )
                ],
            )
        ]


class _StubRepositoryScanner:
    async def scan(self, repository_path: str) -> RepositoryScanSnapshot:
        return RepositoryScanSnapshot(repository_root_name=repository_path, scanned_python_files=0)


async def test_sprint2_runtime_checkable_ports() -> None:
    """Verify runtime_checkable Protocol conformance for all Sprint 2 domain ports."""
    embedder = _StubEmbeddingProvider()
    parser = _StubLegalDocumentParser()
    scanner = _StubRepositoryScanner()

    assert isinstance(embedder, EmbeddingProvider)
    assert isinstance(parser, LegalDocumentParser)
    assert isinstance(scanner, RepositoryScanner)

    vectors = await embedder.embed_texts(["clause"])
    assert len(vectors) == 1 and len(vectors[0]) == EMBEDDING_DIMENSION
    assert len(await embedder.embed_query("query")) == EMBEDDING_DIMENSION
    docs = await parser.parse_source("sample.yaml")
    assert len(docs) == 1
    snapshot = await scanner.scan("repo")
    assert snapshot.scanned_python_files == 0
    assert not isinstance(scanner, SourceExcerptExtractor)


class _StubSourceExcerptExtractor:
    async def extract_fallback_excerpts(
        self,
        repository_path: str,
        *,
        max_files: int = 15,
        max_chars_per_file: int = 4_000,
        max_total_chars: int = 12_000,
    ) -> list[tuple[str, str]]:
        return [(f"{repository_path}/app.py", "x = 1"[:max_chars_per_file])][:max_files]


async def test_source_excerpt_extractor_runtime_checkable_port() -> None:
    """Verify runtime_checkable conformance for SourceExcerptExtractor."""
    extractor = _StubSourceExcerptExtractor()
    assert isinstance(extractor, SourceExcerptExtractor)
    excerpts = await extractor.extract_fallback_excerpts("demo_repo")
    assert excerpts == [("demo_repo/app.py", "x = 1")]
