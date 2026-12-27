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

## Application-Layer Hybrid Post-Quantum Transport (`MiLife PQT v1`)

Because Tailscale WireGuard itself is not yet fully post-quantum, MiLife adds an application-layer Hybrid PQ encrypted transport on top of Tailscale + HTTPS:

- **Forward-Secret Key Exchange:** Ephemeral `ML-KEM-1024` (FIPS 203) + ephemeral `X25519` rotated in server RAM every 15 minutes, deriving directional 256-bit traffic keys (`k_c2s`, `k_s2c`) via domain-separated `BLAKE3`.
- **Hybrid Post-Quantum Server Authentication:** The server signs its ephemeral handshake key with BOTH `ML-DSA-65` (FIPS 204) and `Ed25519` (persisted sealed in `identity.key.json` alongside `vault.key.json`). Both signatures must verify, and clients pin the server's `BLAKE3` identity fingerprint.
- **Full Inner-Envelope Encryption:** Method, URI + search query parameters, `Authorization` headers, and bodies are encrypted with `XChaCha20-Poly1305` and protected by a 64-bit sliding replay window. Large files and HTTP `Range` videos stream over `/api/v1/pqt/stream` in `64 KiB` authenticated chunks.
- **Production Enforcement:** Setting `MILIFE_REQUIRE_PQ_TRANSPORT=true` (enabled by default in `deploy/milife.service`) rejects any unencapsulated API call with `426 Upgrade Required`.

## Connecting External MCP Clients via `milife-mcp-bridge`

External MCP tools (Claude Desktop, Cursor, IDE agents) do not speak `MiLife PQT v1` natively. Instead of exempting `/api/v1/mcp` from post-quantum transport, run the local `milife-mcp-bridge` binary on your workstation:

```bash
cargo build --release -p milife-mcp-bridge
```

Configure your MCP client to spawn `milife-mcp-bridge` over local `stdio`:

```json
{
  "mcpServers": {
    "milife": {
      "command": "/usr/local/bin/milife-mcp-bridge",
      "env": {
        "MILIFE_HUB_URL": "https://milife-hub.tailnet.ts.net",
        "MILIFE_DEVICE_TOKEN": "<your-device-bearer-token>",
        "MILIFE_SERVER_FINGERPRINT": "<blake3-identity-fingerprint-from-settings>"
      }
    }
  }
}
```

All MCP prompts and tool results stay on local `stdio` on your laptop and cross Tailscale exclusively inside Hybrid PQ `/api/v1/pqt/call` envelopes. (If you ever explicitly need direct HTTPS MCP access without the bridge, set `MILIFE_ALLOW_DIRECT_MCP=true` on the server.)
