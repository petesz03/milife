# MiLife

**MiLife** is a fast, modular, self-hosted personal productivity and LLM hub designed to run 24/7 on modest hardware (**4 CPU cores, 8 GB RAM, no GPU, 200 GB SSD**) and connect securely across your desktop and Android devices over **Tailscale**.

## Core Principles

1. **Server-Side Hybrid Post-Quantum Encryption at Rest:** Every stored record and blob is encrypted with per-item 256-bit `XChaCha20-Poly1305` keys wrapped via a hybrid **ML-KEM-1024 (NIST FIPS 203) + X25519** key encapsulation envelope (`milife-crypto`).
2. **Modular Feature Flags with Hard LLM Isolation:** Toggle any module on or off in Settings. Disabled modules preserve all existing encrypted artifacts on disk while **completely blocking LLM tools, MCP discovery, and RAG/search access** to that module.
3. **Permission-Scoped Unified LLM Chat & MCP Gateway:** One chat entrypoint delegates across enabled tools under a deterministic Rust policy engine (`milife-llm`) featuring a per-session permission slider, a **"require confirmation for every tool call"** toggle, indirect prompt-injection taint tracking, and cryptographic argument binding on confirmations.
4. **Soft-Delete + Immutable Versioning:** Every mutable record is backed by version snapshots and tombstones so mistakes (human or LLM) can always be audited and rolled back.
5. **Offline-First Delta Sync:** Monotonic `change_seq` cursors and tombstones power incremental sync for both the **React web app** and the **native Kotlin + Rust (`UniFFI`) Android app**.
6. **Daily Security & Vulnerability Monitoring:** Continuous daily checks (`milife-vuln` + GitHub Actions) against RustSec, OSV.dev, GHSA, npm advisories, and host binaries (`tailscale`, `ffmpeg`, `restic`, `rclone`, `ollama`).

## Workspace Layout

```text
milife/
├── crates/
│   ├── milife-core/         # ModuleId, FeatureFlags, delta-sync & versioning primitives
│   ├── milife-crypto/       # Hybrid ML-KEM-1024 + X25519 + XChaCha20-Poly1305 + Argon2id
│   ├── milife-llm/          # PolicyEngine, RiskTier, confirm-all toggle, taint tracking
│   ├── milife-vuln/         # Daily lockfile & host-binary OSV vulnerability scanner
│   ├── milife-server/       # Axum HTTP API server + SQLite (WAL) storage
│   └── milife-client-core/  # Shared Rust core for Kotlin Android (UniFFI) offline sync
├── web/                     # Desktop Web App (React + TypeScript + Vite)
├── android/                 # Native Android APK (Kotlin + Jetpack Compose + cargo-ndk)
└── docs/
    ├── ARCHITECTURE.md
    └── IMPLEMENTATION_PLAN.md
```

## Quickstart

```bash
# Run all Rust unit & integration tests
cargo test --workspace

# Start the API server (binds 127.0.0.1:8443 by default; bind to Tailscale IP in prod)
cargo run -p milife-server

# Start the web dashboard
cd web && npm install && npm run dev
```

## Documentation

- [Comprehensive Implementation & Testing Plan](docs/IMPLEMENTATION_PLAN.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Security Model & Cryptography](SECURITY.md)
