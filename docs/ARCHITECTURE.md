# MiLife System Architecture

## 1. High-Level Topology

```text
  ┌──────────────────────────┐        ┌──────────────────────────────┐
  │ Desktop Browser (React)  │        │ Android APK (Kotlin/Compose) │
  │ IndexedDB / OPFS Cache   │        │ + Rust milife-client-core    │
  └────────────┬─────────────┘        └──────────────┬───────────────┘
               │           Tailscale Mesh            │
               └──────────────────┬──────────────────┘
                                  ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │  24/7 Host (4 Cores · 8 GB RAM · No GPU · 200 GB SSD)            │
  │                                                                  │
  │  ┌────────────────────────────────────────────────────────────┐  │
  │  │ milife-server (Single Static Rust Binary / Axum)           │  │
  │  │  ├── Auth & Tailscale Device Gate                          │  │
  │  │  ├── FeatureFlag Middleware (Hard Module + LLM Isolation)  │  │
  │  │  ├── Delta Sync Engine (monotonic change_seq + tombstones) │  │
  │  │  ├── LLM Gateway & MCP Server (PolicyEngine + Taint Track) │  │
  │  │  ├── Modular Domain Services (Calendar, Notes, Diary, ...) │  │
  │  │  ├── Bounded CPU Worker Queue (Whisper / Embed / ffmpeg)   │  │
  │  │  └── Daily Vulnerability Monitor (OSV / RustSec / Host)    │  │
  │  └─────────────┬──────────────────────────┬───────────────────┘  │
  │                ▼                          ▼                      │
  │  ┌──────────────────────────┐  ┌──────────────────────────────┐  │
  │  │ SQLite (WAL) + FTS5      │  │ Content-Addressed Encrypted  │  │
  │  │ + Embedded Vector Index  │  │ Blob Store (BLAKE3 sharded)  │  │
  │  └──────────────────────────┘  └──────────────────────────────┘  │
  │                │ (Optional, client-encrypted)                    │
  │                ▼                                                 │
  │     restic / rclone crypt -> External Drive / Secondary Node     │
  └──────────────────────────────────────────────────────────────────┘
```

## 2. Cryptographic Envelope Flow (`milife-crypto`)

Every record payload and blob chunk is sealed independently:

1. Generate fresh 256-bit random `DEK`.
2. Perform **ML-KEM-1024** encapsulation against the server vault's ML-KEM public key -> `(mlkem_ss, mlkem_ct)`.
3. Generate ephemeral **X25519** keypair and run DH against the server vault's X25519 public key -> `(x25519_ss, x25519_eph_pk)`.
4. Derive 256-bit hybrid `KEK = BLAKE3_derive_key("milife.v1.hybrid-kem.mlkem1024-x25519.dek-wrap", mlkem_ss || x25519_ss || x25519_eph_pk)`.
5. Wrap `DEK` under `KEK` with `XChaCha20-Poly1305` (random 192-bit nonce, fixed domain AAD).
6. Encrypt record/blob bytes under `DEK` with `XChaCha20-Poly1305` and record-specific AAD (`<module>:<record_id>:v<version>`).
7. Vault private keys are encrypted on disk under a master key derived via `Argon2id` (64 MiB, 3 iterations, 4 lanes) and unsealed at service start (via interactive passphrase, systemd-creds, or TPM2).

## 3. Resource Budgeting (4 Cores / 8 GB RAM / No GPU / 200 GB SSD)

| Component | Target RAM | Concurrency / Policy |
| :--- | :--- | :--- |
| `milife-server` + SQLite WAL | ~80–200 MB | Always-on; `mmap_size` capped at 256 MB |
| Local LLM (Ollama / `llama.cpp`, 3B–4B Q4_K_M) | ~2.5–3.5 GB (on-demand, auto-unload after 5 min idle) | Max 1 active inference job; serialized via bounded queue |
| Local Whisper (`whisper.cpp` base/small quantized) | ~300–600 MB (on-demand) | Max 1 active transcription job; shares heavy-compute semaphore with LLM |
| Embedding model (`bge-small` / `nomic-embed-text` quantized) | ~200–400 MB (batch idle worker) | Low priority (`nice`), pauses while interactive LLM chat runs |
| Media thumbnailer (`ffmpeg` / Rust image decode) | Capped at 512 MB via sandbox cgroup/rlimit | Max 1 worker; strict 30s per-file timeout |
| OS + Tailscale + Disk Cache Headroom | ~1.5–2.5 GB | Keeps host responsive with zero swap thrashing |

## 4. Modular Expansion Contract

Every future personal module is added as a self-contained crate/module providing:
- A `ModuleId` variant gated by `FeatureFlags`
- SQLite migration table(s) storing encrypted envelopes + `SyncMeta` + `RecordVersion` hooks
- Axum sub-router mounted behind auth + feature-flag middleware
- Typed LLM/MCP `ToolDefinition`s with static `RiskTier` and `taints_session_on_read` flags
- Search/RAG indexer hook (checked against `FeatureFlags` at query time)
