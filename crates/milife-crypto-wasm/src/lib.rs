//! Browser WebAssembly bindings for `MiLife PQT v1`
//! (`ML-KEM-1024 + X25519` key exchange, `ML-DSA-65 + Ed25519` hybrid server authentication,
//! and `XChaCha20-Poly1305` inner HTTP envelope & chunked stream encryption).

use milife_crypto::transport::{
    EncryptedPqtFrame, PqSessionCipher, PqtStreamChunk, ServerHandshakeAck, ServerHello,
    TrafficDirection, client_initiate_handshake,
};
use wasm_bindgen::prelude::*;

/// Stateful browser Hybrid PQ transport session held strictly in WASM memory.
#[wasm_bindgen]
pub struct PqWasmSession {
    cipher: PqSessionCipher,
    init_json: String,
}

#[wasm_bindgen]
impl PqWasmSession {
    /// Verifies `hello_json` (both `ML-DSA-65` and `Ed25519` signatures + optional pinned
    /// `expected_fingerprint`), performs `ML-KEM-1024 + X25519` encapsulation, and returns
    /// a session object whose `handshake_init_json()` should be sent via `POST` to `/api/v1/pqt/handshake`.
    #[allow(clippy::needless_pass_by_value)]
    #[wasm_bindgen(constructor)]
    pub fn new(
        hello_json: &str,
        expected_fingerprint: Option<String>,
        now_unix_secs: f64,
    ) -> Result<Self, JsValue> {
        let hello: ServerHello = serde_json::from_str(hello_json)
            .map_err(|e| JsValue::from_str(&format!("invalid ServerHello JSON: {e}")))?;
        #[allow(clippy::cast_possible_truncation)]
        let now_unix = now_unix_secs as i64;
        let (init, cipher) =
            client_initiate_handshake(&hello, expected_fingerprint.as_deref(), now_unix)
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let init_json = serde_json::to_string(&init)
            .map_err(|e| JsValue::from_str(&format!("serialize handshake init: {e}")))?;
        Ok(Self { cipher, init_json })
    }

    /// Returns the JSON payload for `POST /api/v1/pqt/handshake`.
    #[must_use]
    #[wasm_bindgen]
    pub fn handshake_init_json(&self) -> String {
        self.init_json.clone()
    }

    /// Returns the verified server identity `BLAKE3` fingerprint (for TOFU pinning in the UI).
    #[must_use]
    #[wasm_bindgen]
    pub fn server_fingerprint(&self) -> String {
        self.cipher.server_fingerprint_blake3.clone()
    }

    /// Verifies `ServerHandshakeAck` in constant time and binds `session_id`.
    #[wasm_bindgen]
    pub fn complete_handshake(&mut self, ack_json: &str) -> Result<String, JsValue> {
        let ack: ServerHandshakeAck = serde_json::from_str(ack_json)
            .map_err(|e| JsValue::from_str(&format!("invalid ServerHandshakeAck JSON: {e}")))?;
        self.cipher
            .verify_and_bind_ack(&ack)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(ack.session_id)
    }

    /// Encrypts a serialized `InnerHttpRequest` JSON string into an `EncryptedPqtFrame` JSON string.
    #[wasm_bindgen]
    pub fn seal_request(&mut self, inner_request_json: &str) -> Result<String, JsValue> {
        let frame = self
            .cipher
            .seal_frame(
                TrafficDirection::ClientToServer,
                inner_request_json.as_bytes(),
            )
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&frame)
            .map_err(|e| JsValue::from_str(&format!("serialize frame: {e}")))
    }

    /// Decrypts an `EncryptedPqtFrame` JSON string from the server into an `InnerHttpResponse` JSON string.
    #[wasm_bindgen]
    pub fn open_response(&mut self, encrypted_frame_json: &str) -> Result<String, JsValue> {
        let frame: EncryptedPqtFrame = serde_json::from_str(encrypted_frame_json)
            .map_err(|e| JsValue::from_str(&format!("invalid EncryptedPqtFrame JSON: {e}")))?;
        let plain = self
            .cipher
            .open_frame(TrafficDirection::ServerToClient, &frame)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        String::from_utf8(plain)
            .map_err(|e| JsValue::from_str(&format!("invalid UTF-8 inner response: {e}")))
    }

    /// Decrypts a single `64 KiB` streaming chunk from `/api/v1/pqt/stream`.
    #[wasm_bindgen]
    pub fn open_stream_chunk(&self, chunk_json: &str) -> Result<Vec<u8>, JsValue> {
        let chunk: PqtStreamChunk = serde_json::from_str(chunk_json)
            .map_err(|e| JsValue::from_str(&format!("invalid PqtStreamChunk JSON: {e}")))?;
        self.cipher
            .open_stream_chunk(TrafficDirection::ServerToClient, &chunk)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }
}
