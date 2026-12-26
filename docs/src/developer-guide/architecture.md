# System Architecture

MiLife is structured as a modular Rust monorepo with a static React desktop SPA and a native Kotlin + Jetpack Compose Android client sharing a Rust core via `UniFFI`.

## Crate Responsibilities

| Crate | Purpose |
| :--- | :--- |
| `milife-core` | `ModuleId`, `FeatureFlags`, `SyncMeta`/`SyncBatch`, `RecordVersion`, `AuditEvent`. |
| `milife-crypto` | Hybrid PQ `ML-KEM-1024 + X25519 + XChaCha20-Poly1305` envelopes, `Argon2id` sealed vault keyfile, `BLAKE3` digests. |
| `milife-llm` | `PolicyEngine`, `ToolRegistry`, `SessionPolicy`, taint tracking, and `OpenAiCompatibleClient` (Ollama, OpenAI-compatible, OpenRouter) with SSRF/URL validation. |
| `milife-vuln` | Lockfile parsers (`Cargo.lock`, `package-lock.json`), OSV.dev batch client, and LLM provider security posture auditor. |
| `milife-server` | Axum API server, SQLite (WAL) migrations, Tailscale/device token auth, delta-sync push/pull, encrypted provider management, daily vuln scanner. |
| `milife-client-core` | Offline-first delta sync state machine and local encrypted cache shared with Android via `UniFFI`. |

See the full design specification in [`docs/ARCHITECTURE.md`](https://github.com/petesz03/milife/blob/main/docs/ARCHITECTURE.md) and browse the generated [Rust API Reference](../rustdoc/milife_server/index.html).
