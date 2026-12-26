# Implementation Roadmap

MiLife is built incrementally in seven phases:

1. **Phase 0 (Done):** Monorepo scaffold, Hybrid PQ `ML-KEM-1024 + X25519` crypto, `PolicyEngine`, SQLite WAL schema, Web & Android scaffolds, CI & daily audit workflows.
2. **Phase 1 (In Progress):** Vault keyfile persistence (`Argon2id`), Tailscale + per-device token auth & revocation, OpenAI-compatible & OpenRouter LLM provider registry + security auditing, delta-sync push/pull + IndexedDB offline cache, live daily vulnerability scanner, and GitHub Pages docs site.
3. **Phase 2:** Notes, Diary & Events (append-preferred), Calendar, Tasks & Habits (including habit removal), and SSRF-hardened Web Clipper with full version history & soft-delete.
4. **Phase 3:** Unified encrypted search & local RAG (strictly filtered by enabled modules), single chat entrypoint with confirmation cards, MCP server, and local Whisper voice memos.
5. **Phase 4:** Chunked encrypted File Storage & Photos/Videos with multi-tier LRU preview caching, sandboxed `ffmpeg`, and Android `WorkManager` photo sync.
6. **Phase 5:** Gmail OAuth integration (default OFF, automatic session tainting on email reads, mandatory confirmation on send/reply).
7. **Phase 6 & 7:** Optional `restic`/`rclone crypt` backups with restore drills, native Android Compose polish, and hardened 24/7 `systemd` deployment.

See the full milestone & exit-criteria breakdown in [`docs/IMPLEMENTATION_PLAN.md`](https://github.com/petesz03/milife/blob/main/docs/IMPLEMENTATION_PLAN.md).
