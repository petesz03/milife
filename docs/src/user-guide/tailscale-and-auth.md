# Tailscale & Device Authentication

MiLife uses **defense in depth**: Tailscale is your encrypted private network perimeter, and per-device authentication enforces identity inside the tailnet.

## Recommended Tailscale Setup

1. Bind `milife-server` to localhost or your Tailscale IP (`100.x.y.z`). Never bind to `0.0.0.0` on an internet-facing host.
2. Optionally front `milife-server` with `tailscale serve` so Tailscale terminates HTTPS with a valid MagicDNS certificate and injects verified `Tailscale-User-Login` identity headers:

```bash
tailscale serve --bg http://127.0.0.1:8443
```

3. Set `MILIFE_ALLOWED_TAILSCALE_USER="you@example.com"` so requests from any other Tailscale user are rejected immediately.

## Per-Device Tokens

Even inside your tailnet, every desktop browser and Android phone registers as a named device:

- Registration returns a high-entropy bearer token **once**.
- The server stores only the `BLAKE3` hash of that token in the `devices` table—never plaintext.
- On Android, the token and local offline-cache key are protected by Android Keystore + BiometricPrompt.
- If a device is lost or replaced, revoking it in **Settings → Devices** (`DELETE /api/v1/devices/{id}`) invalidates its token immediately.
