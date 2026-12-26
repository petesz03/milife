# Implementation Roadmap

MiLife is built incrementally in seven phases:

1. **Phase 0 (Done):** Monorepo scaffold, Hybrid PQ `ML-KEM-1024 + X25519` crypto, `PolicyEngine`, SQLite WAL schema, Web & Android scaffolds, CI & daily audit workflows.
2. **Phase 1 (Done):** Vault keyfile persistence (`Argon2id`), Tailscale + per-device token auth & revocation, OpenAI-compatible & OpenRouter LLM provider registry + security auditing, delta-sync push/pull + IndexedDB offline cache, live daily vulnerability scanner, and GitHub Pages docs site.
3. **Phase 2 (Done):** Notes (`[[backlinks]]`), Diary & Events (append-preferred + historical flag), Calendar (`.ics` export + `RRULE`), Tasks & Habits (including Habit Remover clean-streak & trigger logs), and SSRF/XSS-hardened Web Clipper with full version history, 1-click rollback, and Trash restore.
4. **Phase 3 (Done):** Zero-plaintext-on-disk encrypted Unified Search & Local RAG (strictly filtered by enabled modules), Unified Chat entrypoint with per-session permission slider, confirm-every-tool toggle, taint tracking, BLAKE3 single-use confirmation cards, MCP JSON-RPC 2.0 endpoint, and PQ-encrypted Voice Memos with bounded CPU Whisper transcription & 1-click triage.
5. **Phase 4 (Done):** Chunked 1 MiB PQ-encrypted File Storage & Photos/Videos (`ML-KEM-1024 + X25519`-wrapped DEKs + `XChaCha20-Poly1305`), content-addressed BLAKE3 deduplication, HTTP `Range` (`206 Partial Content`) streaming, multi-tier LRU preview cache with 200 GB SSD quota monitoring, and sandboxed `ffmpeg`.
6. **Phase 5 (Done):** Gmail OAuth2 (RFC 7636 PKCE `S256`) integration (default OFF, PQ-encrypted token storage, incremental `historyId` sync, automatic session tainting on email reads, mandatory confirmation on `gmail.send_message`).
7. **Phase 6 (Done):** Optional PQ-encrypted backups (atomic `VACUUM INTO` + `ML-KEM-1024 + X25519` envelope + BLAKE3 manifests + safe `restic`/`rclone` wrapper without shell interpolation), automated bare-metal Restore Drills, and host-binary CVE inventory (`restic`, `rclone`, `ffmpeg`, `tailscale`, `ollama`).
8. **Phase 7 (Done):** Expanded `milife-client-core` offline outbox/snapshot/Tailscale-pinning facade, Jetpack Compose Android UI screens (`ChatScreen`, `NotesScreen`, `GalleryScreen`, `SettingsScreen`, `SyncWorker`, `BiometricVaultManager`, Share Sheet Web Clipper), hardened 24/7 `systemd` service & Tailscale ACL policy, restore-drill & soak-check operational scripts, and trimmed `sqlx` default features.

See the full milestone & exit-criteria breakdown in [`docs/IMPLEMENTATION_PLAN.md`](https://github.com/petesz03/milife/blob/main/docs/IMPLEMENTATION_PLAN.md).
