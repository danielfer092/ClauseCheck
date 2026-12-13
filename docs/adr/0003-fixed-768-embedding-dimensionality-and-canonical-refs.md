# ADR-0003: Fixed 768-Dimensional Embeddings and Canonical Article References

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
1. Embedding models vary in default vector sizes (`gemini-embedding-001` defaults to 3072 dimensions, whereas local/on-premise alternatives such as `nomic-embed-text` or `text-embedding-004` use 768 dimensions).
2. Legal documents cite articles inconsistently (`"Art. 6"`, `"Article 6"`, `"Artículo 6"`), whereas `uq_normative_chunks_version` and `find_by_article_refs` rely on exact composite keys `(tenant_id, norm_name, article_ref, valid_from)`.

## Decision
1. Standardize `EMBEDDING_DIMENSION = 768` across domain invariants and PostgreSQL `vector(768)` columns. All `EmbeddingProvider` adapters (including Gemini via `output_dimensionality=768`) must emit normalized 768-dimensional vectors.
2. Normalize all `article_ref` and `cross_references` identifiers through a pure canonicalization function in `src/domain/` before persistence or lookup.

## Alternatives Discarded
- **3072-dimensional vectors:** Rejected because it increases HNSW memory footprint 4x and breaks drop-in portability to local 768-dim models required for air-gapped or sensitive environments.
- **Fuzzy string matching for `cross_references`:** Rejected because regulatory graph traversal must be deterministic and exact.

## Consequences
- **Positive:** Seamless switching between cloud (Gemini) and local embedding providers without schema migrations; idempotent upserts and deterministic cross-reference resolution.
- **Negative:** Ingestion parsers must map heterogeneous source headings into canonical article identifiers.