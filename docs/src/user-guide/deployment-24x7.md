# 24/7 Host Deployment & Hardening Guide

MiLife is engineered to run 24/7 on modest hardware (**4 CPU cores, 8 GB RAM, no GPU, 200 GB SSD**) reachable strictly over your private Tailscale mesh.

## 1. Host Prerequisites & Disk Encryption

1. Install Ubuntu 24.04 LTS (or Debian 12+) with **LUKS2 full-disk encryption** enabled so physical theft protects both OS files and swap.
2. Connect the host to your tailnet (`tailscale up --ssh`) and apply the least-privilege ACL template in [`deploy/tailscale-acl.example.hujson`](https://github.com/petesz03/milife/blob/main/deploy/tailscale-acl.example.hujson) so only your personal `tag:milife-client` devices can reach `tag:milife-hub`.
3. Create an unprivileged service user and secret environment file:

```bash
sudo useradd --system --home /var/lib/milife --shell /usr/sbin/nologin milife
sudo install -d -m 0700 -o root -g root /etc/milife
sudo tee /etc/milife/milife.env >/dev/null <<'EOF'
MILIFE_VAULT_PASSPHRASE=replace-with-high-entropy-offline-passphrase
MILIFE_ALLOWED_TAILSCALE_USER=you@example.com
EOF
sudo chmod 0600 /etc/milife/milife.env
```

> **Recovery Tip:** Write `MILIFE_VAULT_PASSPHRASE` on an offline recovery sheet (or password manager outside the host). Without it, `vault.keyfile.json` and PQ-encrypted backups cannot be unsealed.

## 2. Hardened `systemd` Service

Build the release binary and install [`deploy/milife.service`](https://github.com/petesz03/milife/blob/main/deploy/milife.service):

```bash
cargo build --release -p milife-server
sudo install -m 0755 target/release/milife-server /usr/local/bin/milife-server
sudo install -m 0644 deploy/milife.service /etc/systemd/system/milife.service
sudo systemctl daemon-reload
sudo systemctl enable --now milife.service
```

The unit enforces `ProtectSystem=strict`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `MemoryHigh=5G`, `MemoryMax=6G`, `CPUQuota=350%`, `PrivateTmp=true`, and `UMask=0077`.

## 3. HTTPS Termination via `tailscale serve`

Keep `milife-server` bound to `127.0.0.1:8443` and let Tailscale terminate automatic Let's Encrypt HTTPS certificates for your MagicDNS hostname (`https://<host>.<tailnet>.ts.net`) while injecting verified `Tailscale-User-Login` headers:

```bash
sudo tailscale serve --bg http://127.0.0.1:8443
```

## 4. Building the Android APK (Kotlin + Rust Core)

```bash
cd android
./scripts/build-rust-jni.sh
./gradlew assembleRelease
```

Install the signed APK on your Android device (connected to the same Tailscale network), set your Tailscale Hub URL (`https://<host>.<tailnet>.ts.net`) and per-device bearer token in **Settings**, and Android Keystore (`EncryptedSharedPreferences`) will seal credentials locally with cloud backup disabled (`android:allowBackup="false"`).

## 5. Ongoing Operations & Recovery Drills

- **Weekly Restore Drill:** Run `./scripts/restore-drill.sh` (or schedule a `systemd` timer) to verify BLAKE3 checksums, decrypt the latest PQ SQLite snapshot into a temp directory, and run `PRAGMA integrity_check` + sample record decryption.
- **Resource & Posture Check:** Run `./scripts/soak-check.sh` to verify SSD preview-cache headroom, PQ encryption status, LLM endpoint audits, and monitored host binary versions (`restic`, `rclone`, `ffmpeg`, `tailscale`, `ollama`).
- **UPS / Power Loss:** SQLite runs in `WAL` mode with `PRAGMA synchronous = NORMAL`; pairing the host with a small UPS and `nut` graceful shutdown prevents mid-write power loss.
