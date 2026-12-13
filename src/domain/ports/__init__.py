"""Domain ports package."""

from domain.ports.embedding_provider import EmbeddingProvider
from domain.ports.legal_document_parser import LegalDocumentParser
from domain.ports.normative_repository import NormativeRepository
from domain.ports.repository_scanner import RepositoryScanner

__all__ = [
    "EmbeddingProvider",
    "LegalDocumentParser",
    "NormativeRepository",
    "RepositoryScanner",
]
