# Security Model & Threat Mitigation (`MiLife`)

MiLife is built as a single-user, self-hosted personal hub where confidentiality, integrity, and blast-radius containment take priority over convenience.

## 1. Defense-in-Depth Layers

| Layer | Mechanism |
| :--- | :--- |
| **Network Perimeter** | Tailscale WireGuard mesh (`tailscale serve` / Tailscale interface bind only; never exposed to the public internet). |
| **Application Authentication** | Tailscale identity verification (`whois`) + per-device cryptographic session tokens / passkeys + Android Keystore biometric unlock. |
| **At-Rest Server Encryption** | Hybrid Post-Quantum envelope encryption: **ML-KEM-1024 (FIPS 203) + X25519** combined with domain-separated `BLAKE3` KDF wrapping per-record 256-bit `XChaCha20-Poly1305` DEKs, authenticated with record-scoped AAD (`module:record_id:version`). |
| **Host Disk & Memory Hygiene** | Recommended LUKS2 full-disk encryption on the 200 GB SSD; `ZeroizeOnDrop` for in-memory keys; `unsafe_code = "forbid"` across core Rust crates. |
| **LLM Safety & Isolation** | Deterministic Rust middleware (`milife-llm`) enforcing hard module feature-flag isolation, permission slider, global "confirm every tool call" toggle, taint tracking for untrusted inputs, and BLAKE3 argument-bound confirmation tokens. |
| **External LLM Providers (OpenAI-Compatible & OpenRouter)** | Strict URL SSRF validation (HTTPS required for remote endpoints, blocks cloud metadata `169.254.0.0/16` & embedded URL credentials), API keys sealed at rest in the Hybrid PQ vault (never logged or returned in plaintext), bounded timeouts/response sizes, strict TLS verification, and daily provider + HTTP/TLS crate vulnerability audits (`milife-vuln`). |
| **Untrusted Media / Web Sandboxing** | `ffmpeg`, PDF extractors, and image decoders run inside isolated subprocesses (`bubblewrap` / seccomp, no network, strict memory/CPU/timeout limits). Web Clipper blocks SSRF to loopback, RFC1918, link-local, and Tailscale (`100.64.0.0/10`) CIDRs. |
| **Supply Chain & Daily Monitoring** | Daily OSV.dev + RustSec + `cargo-deny` + `npm audit` + host binary version checks (`tailscale`, `ffmpeg`, `restic`, `rclone`, `ollama`). |

## 2. Post-Quantum Limitations & Honesty

- **At rest:** All encrypted envelopes on the server use ML-KEM-1024 + X25519 hybrid wrapping + 256-bit XChaCha20-Poly1305, providing strong protection against harvest-now-decrypt-later attacks on stored backups and disk snapshots.
- **In transit:** Tailscale WireGuard currently relies on classical Curve25519 handshakes (though WireGuard supports pre-shared symmetric keys). For sensitive endpoints, Phase 1 adds an optional application-layer ML-KEM-1024 + X25519 session key exchange over the Tailscale tunnel so even traffic captured inside the network has hybrid PQ forward secrecy.

## 3. Hard Guarantee on Disabled Modules

When a feature module is toggled **OFF** in Settings:
1. All existing SQLite rows, version history, and encrypted blobs remain safely stored on disk.
2. Module API endpoints return `403 ModuleDisabled`.
3. `ToolRegistry::visible_tools()` strips the module's tools from LLM schemas and MCP `tools/list`.
4. `PolicyEngine::evaluate()` unconditionally returns `PolicyDecision::Deny` for any tool belonging to a disabled module.
5. Unified search and local RAG queries filter out disabled modules in SQL *before* decrypting or assembling prompt context.

## 4. Reporting Vulnerabilities

If you discover a security issue in MiLife, please open a private security advisory on GitHub or avoid posting exploit details publicly until a patch is available.
