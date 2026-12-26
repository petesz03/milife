# Testing & Security Audits

## Local Verification Commands

```bash
# Rust formatting, strict pedantic Clippy, and unit/integration tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Desktop Web typecheck and production build
cd web && npm run typecheck && npm run build

# Security audits (RustSec, cargo-deny, npm audit)
make audit
```

## Five-Layer Test Pyramid

1. **Unit & Property Tests:** PQ hybrid crypto round-trips, AAD/keypair tamper rejection, `Argon2id` keyfile sealing, `PolicyEngine` rules, LLM endpoint SSRF/URL validation, lockfile parsers, and offline delta-sync cursor/tombstone logic.
2. **API & SQLite Integration Tests:** `tower::ServiceExt` tests exercising Axum routes, SQLite WAL migrations, device auth/revocation, feature-flag hard isolation, optimistic-concurrency sync push/pull, and encrypted LLM provider storage.
3. **Adversarial Security Tests:** Indirect prompt injection (taint escalation), BLAKE3 confirmation token bait-and-switch checks, SSRF protection for LLM providers and Web Clipper, and media sandbox containment.
4. **Client & Offline Sync Tests:** TypeScript strict checks, IndexedDB offline cache replay, and `milife-client-core` `UniFFI` contract tests.
5. **Resource & Recovery Drills:** Soak testing within the 4-core / 8 GB RAM / 200 GB SSD budget and automated backup-restore drills.

## Daily Automated Security Monitoring

- GitHub Actions (`.github/workflows/daily-security-audit.yml`) runs daily RustSec (`cargo-audit`), `cargo-deny`, and `npm audit`.
- `milife-server` runs an in-process daily `milife-vuln` job querying OSV.dev for lockfiles and auditing all configured OpenAI-compatible/OpenRouter/local LLM endpoints.
