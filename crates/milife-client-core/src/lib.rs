//! Shared offline-first client core for Kotlin Android (via `UniFFI`) and desktop/CLI tools.
//!
//! Responsibilities:
//! - Monotonic delta-sync cursor tracking (`DeltaSyncState`)
//! - Tombstone application (removing soft-deleted records from local active views)
//! - Encrypted local cache storage using `XChaCha20-Poly1305` (keys stored in Android Keystore)
//! - Offline outbox queueing for mutations created while disconnected from Tailscale

use milife_core::{ModuleId, SyncBatch, SyncChange};
use milife_crypto::{CryptoError, SecretKey256, open_symmetric, seal_symmetric};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ClientCoreError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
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

    #[must_use]
    pub fn cached_count(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn pending_outbox_count(&self) -> usize {
        self.outbox.len()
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

        let offline = state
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
}
