FROM pgvector/pgvector:pg16

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        postgresql-16-pgaudit \
    && rm -rf /var/lib/apt/lists/*
