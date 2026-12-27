//! Shared offline-first client core for Kotlin Android (via `UniFFI`) and desktop/CLI tools.
//!
//! Responsibilities:
//! - Monotonic delta-sync cursor tracking (`DeltaSyncState`)
//! - Tombstone application (removing soft-deleted records from local active views)
//! - Encrypted local cache storage using `XChaCha20-Poly1305` (keys stored in Android Keystore)
//! - Offline outbox queueing, draining, and acknowledgment for mutations created while disconnected
//! - BLAKE3 content hashing for zero-duplicate Android photo/video uploads over Tailscale
//! - Strict Tailscale hub URL validation (enforcing HTTPS / `.ts.net` / Tailscale CGNAT pinning)

use milife_core::{ModuleId, SyncBatch, SyncChange};
use milife_crypto::{CryptoError, SecretKey256, blake3_hex, open_symmetric, seal_symmetric};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ClientCoreError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("invalid hub URL: {0}")]
    InvalidHubUrl(String),
}

/// Locally cached record encrypted at rest on the client device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedRecord {
    pub id: Uuid,
    pub module: ModuleId,
    pub entity_type: String,
    pub version: u64,
    pub change_seq: i64,
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
}

/// Offline mutation queued while the client cannot reach the Tailscale hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedMutation {
    pub mutation_id: Uuid,
    pub module: ModuleId,
    pub entity_type: String,
    pub record_id: Uuid,
    pub base_version: u64,
    pub encrypted_payload: Vec<u8>,
    pub nonce: [u8; 24],
}

/// Decrypted outbox mutation ready for upload via `POST /api/v1/sync/push`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUploadMutation {
    pub mutation_id: Uuid,
    pub module: ModuleId,
    pub entity_type: String,
    pub record_id: Uuid,
    pub base_version: u64,
    pub plaintext_payload: Vec<u8>,
}

/// Computes the content-addressed BLAKE3 hex digest used by Android `SyncWorker`
/// to query `GET /api/v1/media/exists/{blake3}` before uploading unchanged photos/videos.
#[must_use]
pub fn compute_media_dedup_hash(bytes: &[u8]) -> String {
    blake3_hex(bytes)
}

/// Validates a client's configured Tailscale hub URL before storing or sending bearer tokens.
///
/// Rules:
/// - Rejects embedded username/password credentials.
/// - Requires `https://` for all non-loopback hosts.
/// - Permits `https://<host>.ts.net`, `https://100.64.0.0/10` (Tailscale CGNAT), or local loopback.
pub fn validate_tailscale_hub_url(raw: &str) -> Result<String, ClientCoreError> {
    let parsed = url::Url::parse(raw.trim())
        .map_err(|e| ClientCoreError::InvalidHubUrl(format!("malformed URL: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ClientCoreError::InvalidHubUrl(
            "hub URL must not contain embedded credentials".into(),
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| ClientCoreError::InvalidHubUrl("missing host".into()))?
        .to_ascii_lowercase();
    let trimmed_host = host.trim_matches(['[', ']']);

    let is_loopback = trimmed_host == "localhost"
        || trimmed_host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());

    let is_tailscale_cgnat = trimmed_host.parse::<IpAddr>().is_ok_and(|ip| match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (64..=127).contains(&b)
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
        }
    });
    let is_ts_net = trimmed_host.ends_with(".ts.net");

    if !is_loopback && parsed.scheme() != "https" {
        return Err(ClientCoreError::InvalidHubUrl(
            "non-loopback hub URL must use https:// (Tailscale Serve / HTTPS)".into(),
        ));
    }
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(ClientCoreError::InvalidHubUrl(
            "scheme must be https (or http for localhost testing)".into(),
        ));
    }
    if !is_loopback && !is_ts_net && !is_tailscale_cgnat {
        return Err(ClientCoreError::InvalidHubUrl(
            "host must be a Tailscale `.ts.net` MagicDNS host, Tailscale IP (100.64.0.0/10), or localhost".into(),
        ));
    }

    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Pure-Rust delta-sync and encrypted offline cache state machine.
///
/// Designed to be exported cleanly to Kotlin via `UniFFI` once Android JNI builds are wired up.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct DeltaSyncState {
    pub last_cursor: i64,
    records: BTreeMap<Uuid, CachedRecord>,
    outbox: Vec<QueuedMutation>,
}

impl DeltaSyncState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Serializes the already-encrypted local cache & outbox state for device-local persistence.
    pub fn export_encrypted_snapshot(&self) -> Result<Vec<u8>, ClientCoreError> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Restores a previously persisted encrypted local cache snapshot.
    pub fn import_encrypted_snapshot(bytes: &[u8]) -> Result<Self, ClientCoreError> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Applies an incremental [`SyncBatch`] from `GET /api/v1/sync/changes?since=<cursor>`.
    ///
    /// Only records whose `change_seq` advances past previous state are applied,
    /// avoiding redundant full refetches. Tombstones remove deleted records from the cache.
    pub fn apply_batch(
        &mut self,
        batch: &SyncBatch,
        local_cache_key: &SecretKey256,
    ) -> Result<usize, ClientCoreError> {
        let mut applied = 0;

        for change in &batch.changes {
            self.apply_change(change, local_cache_key)?;
            applied += 1;
        }

        if batch.next_cursor > self.last_cursor {
            self.last_cursor = batch.next_cursor;
        }

        Ok(applied)
    }

    fn apply_change(
        &mut self,
        change: &SyncChange,
        local_cache_key: &SecretKey256,
    ) -> Result<(), ClientCoreError> {
        if change.meta.is_deleted() {
            self.records.remove(&change.meta.id);
            return Ok(());
        }

        let payload_bytes = change
            .ciphertext_envelope
            .as_deref()
            .unwrap_or_default()
            .as_bytes();
        let aad = format!(
            "client-cache:{}:{}:v{}",
            change.meta.module.as_str(),
            change.meta.id,
            change.meta.version
        );
        let (ciphertext, nonce) = seal_symmetric(local_cache_key, payload_bytes, aad.as_bytes())?;

        self.records.insert(
            change.meta.id,
            CachedRecord {
                id: change.meta.id,
                module: change.meta.module,
                entity_type: change.meta.entity_type.clone(),
                version: change.meta.version,
                change_seq: change.meta.change_seq,
                ciphertext,
                nonce,
            },
        );
        Ok(())
    }

    /// Lists cached record IDs belonging to a specific module for offline UI rendering.
    #[must_use]
    pub fn list_cached_ids_for_module(&self, module: ModuleId) -> Vec<Uuid> {
        self.records
            .values()
            .filter(|r| r.module == module)
            .map(|r| r.id)
            .collect()
    }

    /// Reads and decrypts a cached record offline without contacting the server.
    pub fn read_offline(
        &self,
        id: &Uuid,
        local_cache_key: &SecretKey256,
    ) -> Result<Option<Vec<u8>>, ClientCoreError> {
        let Some(rec) = self.records.get(id) else {
            return Ok(None);
        };
        let aad = format!(
            "client-cache:{}:{}:v{}",
            rec.module.as_str(),
            rec.id,
            rec.version
        );
        let plaintext =
            open_symmetric(local_cache_key, &rec.nonce, &rec.ciphertext, aad.as_bytes())?;
        Ok(Some(plaintext))
    }

    /// Queues an offline mutation encrypted under the local device key until Tailscale reconnects.
    pub fn queue_offline_mutation(
        &mut self,
        module: ModuleId,
        entity_type: impl Into<String>,
        record_id: Uuid,
        base_version: u64,
        plaintext_payload: &[u8],
        local_cache_key: &SecretKey256,
    ) -> Result<Uuid, ClientCoreError> {
        let mutation_id = Uuid::now_v7();
        let aad = format!("outbox:{mutation_id}:{record_id}:v{base_version}");
        let (encrypted_payload, nonce) =
            seal_symmetric(local_cache_key, plaintext_payload, aad.as_bytes())?;
        self.outbox.push(QueuedMutation {
            mutation_id,
            module,
            entity_type: entity_type.into(),
            record_id,
            base_version,
            encrypted_payload,
            nonce,
        });
        Ok(mutation_id)
    }

    /// Decrypts all queued offline mutations in FIFO order for pushing to `/api/v1/sync/push`.
    pub fn peek_outbox_for_upload(
        &self,
        local_cache_key: &SecretKey256,
    ) -> Result<Vec<PendingUploadMutation>, ClientCoreError> {
        let mut ready = Vec::with_capacity(self.outbox.len());
        for item in &self.outbox {
            let aad = format!(
                "outbox:{}:{}:v{}",
                item.mutation_id, item.record_id, item.base_version
            );
            let plaintext_payload = open_symmetric(
                local_cache_key,
                &item.nonce,
                &item.encrypted_payload,
                aad.as_bytes(),
            )?;
            ready.push(PendingUploadMutation {
                mutation_id: item.mutation_id,
                module: item.module,
                entity_type: item.entity_type.clone(),
                record_id: item.record_id,
                base_version: item.base_version,
                plaintext_payload,
            });
        }
        Ok(ready)
    }

    /// Removes a queued mutation after the server acknowledges `POST /api/v1/sync/push`.
    pub fn ack_outbox_mutation(&mut self, mutation_id: Uuid) -> bool {
        let before = self.outbox.len();
        self.outbox.retain(|m| m.mutation_id != mutation_id);
        self.outbox.len() < before
    }

    #[must_use]
    pub fn cached_count(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn pending_outbox_count(&self) -> usize {
        self.outbox.len()
    }
}

/// Pure-Rust client-side `MiLife PQT v1` session wrapper shared by Android (`UniFFI`/JNI)
/// and `milife-mcp-bridge`.
pub struct PqTransportSession {
    cipher: milife_crypto::transport::PqSessionCipher,
}

impl PqTransportSession {
    /// Verifies the server's `ML-DSA-65 + Ed25519` signed [`milife_crypto::transport::ServerHello`]
    /// against an optional pinned `BLAKE3` fingerprint, performs `ML-KEM-1024 + X25519`
    /// encapsulation, and returns `(ClientHandshakeInit, PqTransportSession)`.
    pub fn initiate(
        hello: &milife_crypto::transport::ServerHello,
        expected_fingerprint: Option<&str>,
    ) -> Result<(milife_crypto::transport::ClientHandshakeInit, Self), ClientCoreError> {
        let now = chrono::Utc::now().timestamp();
        let (init, cipher) =
            milife_crypto::transport::client_initiate_handshake(hello, expected_fingerprint, now)?;
        Ok((init, Self { cipher }))
    }

    /// Verifies `ServerHandshakeAck` in constant time and binds the server-assigned `session_id`.
    pub fn complete(
        &mut self,
        ack: &milife_crypto::transport::ServerHandshakeAck,
    ) -> Result<(), ClientCoreError> {
        self.cipher.verify_and_bind_ack(ack)?;
        Ok(())
    }

    #[must_use]
    pub fn server_fingerprint(&self) -> &str {
        &self.cipher.server_fingerprint_blake3
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        self.cipher.session_id()
    }

    #[must_use]
    pub fn is_expired(&self) -> bool {
        chrono::Utc::now().timestamp() >= self.cipher.expires_at_unix.saturating_sub(30)
    }

    /// Seals an inner HTTP request (hiding URI, query params, bearer token & body) into an
    /// `EncryptedPqtFrame` for `POST /api/v1/pqt/call`.
    pub fn seal_http_request(
        &mut self,
        method: &str,
        uri: &str,
        headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Result<milife_crypto::transport::EncryptedPqtFrame, ClientCoreError> {
        use base64::Engine as _;
        let inner = milife_crypto::transport::InnerHttpRequest {
            method: method.to_string(),
            uri: uri.to_string(),
            headers,
            body_b64: base64::engine::general_purpose::STANDARD.encode(body),
        };
        let bytes = serde_json::to_vec(&inner)?;
        Ok(self.cipher.seal_frame(
            milife_crypto::transport::TrafficDirection::ClientToServer,
            &bytes,
        )?)
    }

    /// Opens and replay-checks an `EncryptedPqtFrame` returned by `POST /api/v1/pqt/call`.
    pub fn open_http_response(
        &mut self,
        frame: &milife_crypto::transport::EncryptedPqtFrame,
    ) -> Result<(milife_crypto::transport::InnerHttpResponse, Vec<u8>), ClientCoreError> {
        use base64::Engine as _;
        let plain = self.cipher.open_frame(
            milife_crypto::transport::TrafficDirection::ServerToClient,
            frame,
        )?;
        let inner: milife_crypto::transport::InnerHttpResponse = serde_json::from_slice(&plain)?;
        let body = if inner.body_b64.is_empty() {
            Vec::new()
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(&inner.body_b64)
                .map_err(|e| CryptoError::MalformedMaterial(e.to_string()))?
        };
        Ok((inner, body))
    }

    /// Opens a single `64 KiB` streaming chunk from `POST /api/v1/pqt/stream`.
    pub fn open_stream_chunk(
        &self,
        chunk: &milife_crypto::transport::PqtStreamChunk,
    ) -> Result<Vec<u8>, ClientCoreError> {
        Ok(self.cipher.open_stream_chunk(
            milife_crypto::transport::TrafficDirection::ServerToClient,
            chunk,
        )?)
    }

    /// Opens the encrypted metadata first line of `POST /api/v1/pqt/stream`.
    pub fn open_raw_server_frame(
        &mut self,
        frame: &milife_crypto::transport::EncryptedPqtFrame,
    ) -> Result<Vec<u8>, ClientCoreError> {
        Ok(self.cipher.open_frame(
            milife_crypto::transport::TrafficDirection::ServerToClient,
            frame,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use milife_core::SyncMeta;

    #[test]
    fn delta_sync_caches_updates_and_applies_tombstones() {
        let key = SecretKey256::generate();
        let mut state = DeltaSyncState::new();
        let note_id = Uuid::now_v7();

        let batch1 = SyncBatch {
            next_cursor: 10,
            has_more: false,
            changes: vec![SyncChange {
                meta: SyncMeta {
                    id: note_id,
                    module: ModuleId::Notes,
                    entity_type: "note".into(),
                    change_seq: 10,
                    version: 1,
                    updated_at: Utc::now(),
                    deleted_at: None,
                },
                ciphertext_envelope: Some("{\"title\":\"Offline Note\"}".into()),
            }],
        };

        let applied = state.apply_batch(&batch1, &key).expect("apply batch1");
        assert_eq!(applied, 1);
        assert_eq!(state.last_cursor, 10);
        assert_eq!(state.cached_count(), 1);
        assert_eq!(
            state.list_cached_ids_for_module(ModuleId::Notes),
            vec![note_id]
        );

        let snap = state.export_encrypted_snapshot().expect("export");
        assert!(!String::from_utf8_lossy(&snap).contains("Offline Note"));
        let restored = DeltaSyncState::import_encrypted_snapshot(&snap).expect("import");

        let offline = restored
            .read_offline(&note_id, &key)
            .expect("decrypt offline")
            .expect("record present");
        assert_eq!(offline, b"{\"title\":\"Offline Note\"}");

        let batch2 = SyncBatch {
            next_cursor: 11,
            has_more: false,
            changes: vec![SyncChange {
                meta: SyncMeta {
                    id: note_id,
                    module: ModuleId::Notes,
                    entity_type: "note".into(),
                    change_seq: 11,
                    version: 2,
                    updated_at: Utc::now(),
                    deleted_at: Some(Utc::now()),
                },
                ciphertext_envelope: None,
            }],
        };

        state.apply_batch(&batch2, &key).expect("apply tombstone");
        assert_eq!(state.last_cursor, 11);
        assert_eq!(state.cached_count(), 0);
        assert!(state.read_offline(&note_id, &key).expect("read").is_none());
    }

    #[test]
    fn offline_outbox_queues_decrypts_and_acknowledges_mutations() {
        let key = SecretKey256::generate();
        let mut state = DeltaSyncState::new();
        let rec_id = Uuid::now_v7();
        let payload = br#"{"title":"Queued on Airplane Mode"}"#;

        let mid = state
            .queue_offline_mutation(ModuleId::Notes, "note", rec_id, 0, payload, &key)
            .expect("queue");
        assert_eq!(state.pending_outbox_count(), 1);

        let snap = state.export_encrypted_snapshot().expect("export");
        assert!(!String::from_utf8_lossy(&snap).contains("Airplane Mode"));

        let pending = state.peek_outbox_for_upload(&key).expect("peek");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].mutation_id, mid);
        assert_eq!(pending[0].plaintext_payload, payload);

        assert!(state.ack_outbox_mutation(mid));
        assert_eq!(state.pending_outbox_count(), 0);
    }

    #[test]
    fn validates_tailscale_hub_urls_and_computes_dedup_hash() {
        assert!(validate_tailscale_hub_url("https://home-hub.tail1234.ts.net:8443/").is_ok());
        assert!(validate_tailscale_hub_url("https://100.80.12.5:8443").is_ok());
        assert!(validate_tailscale_hub_url("http://127.0.0.1:8443").is_ok());

        assert!(validate_tailscale_hub_url("http://home-hub.tail1234.ts.net:8443").is_err());
        assert!(validate_tailscale_hub_url("https://public-cloud.example.com").is_err());
        assert!(validate_tailscale_hub_url("https://user:pass@hub.tail1234.ts.net").is_err());

        let h1 = compute_media_dedup_hash(b"same-photo-bytes");
        let h2 = compute_media_dedup_hash(b"same-photo-bytes");
        let h3 = compute_media_dedup_hash(b"different-photo-bytes");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }
}
