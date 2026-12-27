/**
 * Browser client for MiLife PQT v1 (Application-Layer Hybrid Post-Quantum Transport):
 * - Key Exchange: Ephemeral ML-KEM-1024 (FIPS 203) + X25519
 * - Server Auth: Hybrid ML-DSA-65 (FIPS 204) + Ed25519 with BLAKE3 fingerprint pinning (TOFU)
 * - Record Layer: XChaCha20-Poly1305 wrapping full inner HTTP envelopes (method, URI/query, headers, body)
 *
 * Uses `milife-crypto-wasm` (compiled from pure Rust via `web/scripts/build-wasm.sh`).
 */

const PINNED_FP_STORAGE_KEY = "milife.pqt.server_identity_fingerprint_blake3";
const PQT_SUITE = "ML-KEM-1024 + X25519 + ML-DSA-65 + Ed25519 + XChaCha20-Poly1305";

interface PqWasmSessionInstance {
  handshake_init_json(): string;
  server_fingerprint(): string;
  complete_handshake(ackJson: string): string;
  seal_request(innerRequestJson: string): string;
  open_response(encryptedFrameJson: string): string;
  open_stream_chunk(chunkJson: string): Uint8Array;
  free(): void;
}

interface PqWasmModule {
  default: () => Promise<unknown>;
  PqWasmSession: new (
    helloJson: string,
    expectedFingerprint: string | undefined,
    nowUnixSecs: number,
  ) => PqWasmSessionInstance;
}

interface InnerHttpRequest {
  method: string;
  uri: string;
  headers: [string, string][];
  body_b64: string;
}

interface InnerHttpResponse {
  status: number;
  headers: [string, string][];
  body_b64: string;
}

export interface PqTransportStatus {
  mode: "hybrid_pq_wasm" | "https_fallback_dev";
  suite: string;
  sessionId: string | null;
  pinnedServerFingerprint: string | null;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

class PqTransportManager {
  private wasmMod: PqWasmModule | null = null;
  private wasmChecked = false;
  private session: PqWasmSessionInstance | null = null;
  private sessionId: string | null = null;
  private handshakeInFlight: Promise<PqWasmSessionInstance | null> | null = null;

  getPinnedFingerprint(): string | null {
    return window.localStorage.getItem(PINNED_FP_STORAGE_KEY);
  }

  clearPinnedFingerprint(): void {
    window.localStorage.removeItem(PINNED_FP_STORAGE_KEY);
    this.resetSession();
  }

  resetSession(): void {
    if (this.session) {
      try {
        this.session.free();
      } catch {
        // Ignore already-freed WASM handle
      }
      this.session = null;
    }
    this.sessionId = null;
  }

  getStatus(): PqTransportStatus {
    return {
      mode: this.session ? "hybrid_pq_wasm" : "https_fallback_dev",
      suite: PQT_SUITE,
      sessionId: this.sessionId,
      pinnedServerFingerprint: this.getPinnedFingerprint(),
    };
  }

  private async loadWasmIfBuilt(): Promise<PqWasmModule | null> {
    if (this.wasmChecked) return this.wasmMod;
    this.wasmChecked = true;
    try {
      // Dynamic runtime path so `vite build` succeeds even before running `web/scripts/build-wasm.sh`.
      const wasmPath = "/wasm/milife_crypto_wasm.js";
      const mod = (await import(/* @vite-ignore */ wasmPath)) as PqWasmModule;
      await mod.default();
      this.wasmMod = mod;
      return mod;
    } catch {
      return null;
    }
  }

  private async ensureSession(): Promise<PqWasmSessionInstance | null> {
    if (this.session) return this.session;
    if (this.handshakeInFlight) return this.handshakeInFlight;

    this.handshakeInFlight = (async () => {
      const wasm = await this.loadWasmIfBuilt();
      if (!wasm) return null;

      const helloResp = await fetch("/api/v1/pqt/hello");
      if (!helloResp.ok) {
        throw new Error(`PQ hello failed: HTTP ${helloResp.status}`);
      }
      const helloJson = await helloResp.text();
      const expectedFp = this.getPinnedFingerprint() ?? undefined;
      const nowSecs = Math.floor(Date.now() / 1000);

      const sess = new wasm.PqWasmSession(helloJson, expectedFp, nowSecs);
      try {
        const initJson = sess.handshake_init_json();
        const hsResp = await fetch("/api/v1/pqt/handshake", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: initJson,
        });
        if (!hsResp.ok) {
          throw new Error(`PQ handshake failed: HTTP ${hsResp.status}: ${await hsResp.text()}`);
        }
        const ackJson = await hsResp.text();
        const sid = sess.complete_handshake(ackJson);
        const verifiedFp = sess.server_fingerprint();
        if (!expectedFp) {
          window.localStorage.setItem(PINNED_FP_STORAGE_KEY, verifiedFp);
        }
        this.session = sess;
        this.sessionId = sid;
        return sess;
      } catch (err) {
        sess.free();
        throw err;
      }
    })();

    try {
      return await this.handshakeInFlight;
    } finally {
      this.handshakeInFlight = null;
    }
  }

  /**
   * Executes an API call tunneled through `/api/v1/pqt/call` when `milife-crypto-wasm` is loaded,
   * automatically rekeying once if the server restarted or expired the session.
   */
  async fetch(url: string, init?: RequestInit): Promise<Response> {
    const sess = await this.ensureSession();
    if (!sess) {
      return fetch(url, init);
    }

    try {
      return await this.callTunneled(sess, url, init);
    } catch (err) {
      if (err instanceof Error && err.message.includes("PQT_REKEY_REQUIRED")) {
        this.resetSession();
        const fresh = await this.ensureSession();
        if (fresh) {
          return this.callTunneled(fresh, url, init);
        }
      }
      throw err;
    }
  }

  private async callTunneled(
    sess: PqWasmSessionInstance,
    url: string,
    init?: RequestInit,
  ): Promise<Response> {
    const method = (init?.method ?? "GET").toUpperCase();
    const headerEntries: [string, string][] = [];
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((value, key) => {
        headerEntries.push([key, value]);
      });
    }

    let bodyB64 = "";
    if (typeof init?.body === "string") {
      bodyB64 = bytesToBase64(new TextEncoder().encode(init.body));
    } else if (init?.body instanceof Uint8Array) {
      bodyB64 = bytesToBase64(init.body);
    }

    const innerReq: InnerHttpRequest = {
      method,
      uri: url,
      headers: headerEntries,
      body_b64: bodyB64,
    };
    const sealedReqJson = sess.seal_request(JSON.stringify(innerReq));

    const outerResp = await fetch("/api/v1/pqt/call", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: sealedReqJson,
    });
    if (outerResp.status === 401) {
      throw new Error("PQT_REKEY_REQUIRED");
    }
    if (!outerResp.ok) {
      throw new Error(`PQ transport error HTTP ${outerResp.status}: ${await outerResp.text()}`);
    }

    const sealedRespJson = await outerResp.text();
    const innerRespJson = sess.open_response(sealedRespJson);
    const innerResp = JSON.parse(innerRespJson) as InnerHttpResponse;
    const decodedBytes = base64ToBytes(innerResp.body_b64);
    const respHeaders = new Headers();
    for (const [k, v] of innerResp.headers) {
      respHeaders.append(k, v);
    }
    return new Response(new Uint8Array(decodedBytes).buffer, {
      status: innerResp.status,
      headers: respHeaders,
    });
  }
}

export const pqTransport = new PqTransportManager();
