-- Phase 4 schema: content-addressed chunked PQ-encrypted blobs and LRU multi-tier preview cache.

CREATE TABLE IF NOT EXISTS blobs (
    blake3_hash TEXT PRIMARY KEY NOT NULL,
    total_plaintext_bytes INTEGER NOT NULL,
    chunk_size INTEGER NOT NULL,
    chunk_count INTEGER NOT NULL,
    wrapped_dek_envelope TEXT NOT NULL,
    storage_rel_path TEXT NOT NULL,
    ref_count INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS preview_cache (
    cache_key TEXT PRIMARY KEY NOT NULL,
    blob_blake3 TEXT NOT NULL,
    tier TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    storage_rel_path TEXT NOT NULL,
    last_accessed_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_preview_cache_lru ON preview_cache (last_accessed_at ASC);
CREATE INDEX IF NOT EXISTS idx_preview_cache_blob ON preview_cache (blob_blake3);
