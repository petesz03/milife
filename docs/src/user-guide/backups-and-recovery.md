# Encrypted Backups & Restore Drills

Backups in MiLife are **optional** and **disabled by default** (`ModuleId::Backups = false`). Enabling backups never uploads plaintext data:

1. **Atomic Online SQLite Snapshot:** MiLife runs `VACUUM INTO` inside the single-slot compute semaphore so the 4-core / 8 GB RAM host stays responsive.
2. **Post-Quantum Sealing:** The SQLite snapshot is encrypted with the server's Hybrid PQ keypair (`ML-KEM-1024 + X25519 + XChaCha20-Poly1305`) into `sqlite.pqenc`.
3. **Encrypted Blobs + BLAKE3 Manifest:** Already-encrypted content-addressed blobs are bundled alongside `manifest.json`, which records BLAKE3 digests for every file.
4. **Optional `restic` / `rclone` Forwarding:** Repository paths and `rclone` remote names are strictly validated against CLI flag injection (leading `-`), shell metacharacters, and `..` path traversal, and are always passed via literal `Command::arg(...)` (never `sh -c`).

## API Endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/backups/status` | View current backup config and recent run/drill history |
| `PUT /api/v1/backups/config` | Configure `local_encrypted_snapshot`, `restic_local`, or `restic_rclone` (passwords PQ-sealed at rest) |
| `POST /api/v1/backups/run` | Execute an atomic PQ-encrypted backup snapshot |
| `POST /api/v1/backups/verify` | Recompute and check BLAKE3 digests of the latest snapshot |
| `POST /api/v1/backups/restore-drill` | Decrypt the latest snapshot into an isolated temp dir, run `PRAGMA integrity_check`, and decrypt sample records |

## Host Binary Vulnerability Monitoring

Because backup tools like `restic` and `rclone` handle sensitive archives, `milife-vuln` automatically inventories installed versions of `restic`, `rclone`, `ffmpeg`, `tailscale`, and `ollama` and includes them in the daily OSV.dev vulnerability scan and Security Dashboard.
