# Getting Started

## Host Requirements

MiLife is engineered for a single low-power 24/7 Linux host:

- **CPU:** 4 cores (no GPU required)
- **RAM:** 8 GB
- **Storage:** 200 GB SSD (LUKS2 full-disk encryption recommended)
- **Network:** Tailscale installed and signed into your personal tailnet

## Running Locally for Development

```bash
git clone https://github.com/petesz03/milife.git
cd milife

# 1. Start the Rust server (creates data/milife.db and sealed PQ vault keyfile)
MILIFE_VAULT_PASSPHRASE="replace-with-strong-passphrase" \
MILIFE_ALLOW_INSECURE_DEV_AUTH=1 \
cargo run -p milife-server

# 2. Start the desktop React web dashboard
cd web
npm install
npm run dev
```

Visit `http://localhost:5173` in development. In production, serve the compiled `web/dist` bundle directly from `milife-server` bound only to your Tailscale interface (`MILIFE_BIND_ADDR=<tailscale-ip>:8443`) and leave `MILIFE_ALLOW_INSECURE_DEV_AUTH` unset.

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `MILIFE_BIND_ADDR` | `127.0.0.1:8443` | Listen address (bind to your Tailscale IP in production). |
| `MILIFE_DATABASE_URL` | `sqlite://data/milife.db?mode=rwc` | SQLite WAL database path. |
| `MILIFE_VAULT_KEYFILE` | `data/vault.key.json` | Argon2id-encrypted Hybrid PQ server keyfile path. |
| `MILIFE_VAULT_PASSPHRASE` | *(prompt / ephemeral in tests)* | Passphrase used to seal/unseal the server PQ vault keypair. |
| `MILIFE_ALLOWED_TAILSCALE_USER` | *(unset)* | Optional Tailscale login email verified against `Tailscale-User-Login` header when behind `tailscale serve`. |
| `MILIFE_ALLOW_INSECURE_DEV_AUTH` | `0` | Must stay unset/`0` in production; allows unauthenticated localhost development only. |
