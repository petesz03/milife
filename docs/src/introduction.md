# Welcome to MiLife

**MiLife** is a fast, self-hosted personal productivity and LLM hub designed to run 24/7 on modest hardware (**4 CPU cores, 8 GB RAM, no GPU, 200 GB SSD**) and stay reachable securely from your desktop browser and Android phone over **Tailscale**.

## What MiLife Gives You

- **Self-Hosted Personal Modules:** Calendar, Notes, Diary & Events, Tasks & Habits (including habit removal tracking), Web Clipper, Voice Memos, Encrypted File Storage, Photos & Videos with multi-tier cached previews, and optional Gmail OAuth.
- **Post-Quantum Ready Encryption at Rest:** Every record, file, and API key stored on your server is encrypted with `XChaCha20-Poly1305` wrapped under a hybrid **ML-KEM-1024 (NIST FIPS 203) + X25519** keypair.
- **Unified LLM Hub with Guardrails:** Use local models (Ollama / `llama.cpp`), **OpenAI-compatible** servers, or **OpenRouter** through a single chat entrypoint governed by a permission slider, a **"require confirmation for every tool call"** toggle, and indirect prompt-injection taint tracking.
- **Hard Feature Isolation:** Turn any feature module off in Settings—your stored artifacts remain safely encrypted on disk, while LLMs and search lose all visibility into that module immediately.
- **Offline-First Delta Sync:** Desktop (IndexedDB) and Android (Kotlin + Rust `milife-client-core`) fetch only incremental changes since their last cursor and remain readable offline.
- **Daily Vulnerability Monitoring:** Automated daily scans check Rust crates, npm packages, host binaries, and configured LLM endpoints.

## Documentation Map

- **Users:** Start with [Getting Started](user-guide/getting-started.md), then configure [Tailscale & Device Auth](user-guide/tailscale-and-auth.md) and [LLM Providers](user-guide/llm-providers.md).
- **Developers:** Explore [System Architecture](developer-guide/architecture.md), [Adding a New Module](developer-guide/adding-a-module.md), and the generated [Rust API Docs](rustdoc/milife_server/index.html).
