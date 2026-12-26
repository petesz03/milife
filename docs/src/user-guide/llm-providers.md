# LLM Providers (Local, OpenAI-Compatible & OpenRouter)

MiLife lets you choose between running models completely locally on your host or connecting to **OpenAI-compatible** endpoints and **OpenRouter**.

## Supported Provider Types

| Kind | Example Base URL | Data Egress |
| :--- | :--- | :--- |
| **`local_ollama`** | `http://127.0.0.1:11434/v1` | Stays 100% on your 24/7 host |
| **`openai_compatible`** | `https://api.openai.com/v1` or local `http://127.0.0.1:8080/v1` | Local or External (audited automatically) |
| **`openrouter`** | `https://openrouter.ai/api/v1` | External (supports `HTTP-Referer` & `X-Title`) |

## Security & Vulnerability Guardrails

Because external endpoints expand the threat surface, MiLife enforces strict checks on every configured provider:

1. **URL & SSRF Validation:**
   - Remote endpoints **must use `https://`**. Plaintext `http://` is permitted only for explicit loopback (`127.0.0.1`, `::1`, `localhost`) local runtimes.
   - Cloud metadata & link-local addresses (`169.254.0.0/16`, `fe80::/10`), embedded URL credentials (`https://user:pass@host`), and malformed hosts are unconditionally rejected.
2. **Post-Quantum Encrypted API Key Storage:**
   - Provider API keys are sealed with `ML-KEM-1024 + X25519 + XChaCha20-Poly1305` before touching SQLite.
   - API responses and logs **never** emit raw keys—only `has_api_key: true` and a masked suffix (`...abcd`).
3. **Tool-Call Policy Enforcement:**
   - Responses from OpenRouter or any OpenAI-compatible model are treated as **untrusted proposals**. Every tool call still runs through Rust `PolicyEngine` (hard disabled-module blocking, confirmation slider, confirm-every-tool toggle, taint escalation, and BLAKE3 argument binding).
4. **Daily Security & Vulnerability Checks:**
   - `milife-vuln` audits configured providers (flagging non-HTTPS remote URLs, external data-egress posture, missing auth keys on remote endpoints, and unsafe timeout settings) alongside daily OSV/RustSec scans of `reqwest`, `rustls`, and JSON dependencies.
