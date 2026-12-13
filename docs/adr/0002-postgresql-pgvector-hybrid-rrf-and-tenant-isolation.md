# ADR-0002: PostgreSQL + pgvector Hybrid RRF with CTE Tenant & Temporal Filtering

- **Status:** Accepted
- **Date:** 2026-12-13

## Context
Legal retrieval requires both semantic matching (conceptual obligations) and exact lexical matching (article numbers, technical terms like `Annex III` or `biometric`), while strictly respecting multi-tenant boundaries (`tenant_id="global"` for public law vs. private tenant IDs for internal policies) and effective date windows (`valid_from`, `valid_until`).

## Decision
1. Use **PostgreSQL 16 + `pgvector`** as the single transactional and vector store.
2. Combine dense cosine similarity and PostgreSQL Full-Text Search (`tsvector`/`tsquery`) via **Reciprocal Rank Fusion (RRF)**.
3. Apply `tenant_id` isolation and temporal validity filters (`is_active_on(audit_date)`) **inside the initial `candidate_chunks` CTE** prior to top-K ranking, rather than post-filtering results.

## Alternatives Discarded
- **Dedicated vector database (Qdrant/Pinecone) + separate relational DB:** Rejected due to dual-write consistency risks, operational overhead, and weaker transactional guarantees for legal versioning.
- **Post-filtering top-K vector results by tenant/date:** Rejected because high-scoring chunks from other tenants or repealed provisions can crowd out valid clauses before filtering.

## Consequences
- **Positive:** ACID consistency, deterministic tenant/date isolation, and exact cross-reference resolution (`find_by_article_refs`) in a single database engine.
- **Negative:** Requires maintaining synchronized B-tree, GIN, and HNSW/IVFFlat indexes in PostgreSQL.