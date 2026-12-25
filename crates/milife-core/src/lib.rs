//! Core domain types, module registry contracts, feature flags,
//! delta-sync metadata, soft-delete/versioning primitives, and audit records.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;
use uuid::Uuid;

/// Identifies every first-class pluggable module in `MiLife`.
///
/// New personal tools can be added by adding a variant (or registering a
/// module crate) without modifying core sync, encryption, or LLM gating logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    Calendar,
    Notes,
    Diary,
    TasksHabits,
    WebClipper,
    VoiceMemos,
    Files,
    Media,
    EmailGmail,
    Backups,
    VulnMonitor,
}

impl ModuleId {
    /// Returns all known modules in deterministic display order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Calendar,
            Self::Notes,
            Self::Diary,
            Self::TasksHabits,
            Self::WebClipper,
            Self::VoiceMemos,
            Self::Files,
            Self::Media,
            Self::EmailGmail,
            Self::Backups,
            Self::VulnMonitor,
        ]
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Calendar => "calendar",
            Self::Notes => "notes",
            Self::Diary => "diary",
            Self::TasksHabits => "tasks_habits",
            Self::WebClipper => "web_clipper",
            Self::VoiceMemos => "voice_memos",
            Self::Files => "files",
            Self::Media => "media",
            Self::EmailGmail => "email_gmail",
            Self::Backups => "backups",
            Self::VulnMonitor => "vuln_monitor",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Calendar => "Calendar",
            Self::Notes => "Notes",
            Self::Diary => "Diary & Events",
            Self::TasksHabits => "Tasks & Habits",
            Self::WebClipper => "Web Clipper",
            Self::VoiceMemos => "Voice Memos",
            Self::Files => "File Storage",
            Self::Media => "Photos & Videos",
            Self::EmailGmail => "Email (Gmail OAuth)",
            Self::Backups => "Encrypted Backups",
            Self::VulnMonitor => "Vulnerability Monitor",
        }
    }
}

/// Per-module enable/disable configuration.
///
/// # Security Invariant
/// Disabling a module NEVER deletes its stored artifacts or encrypted blobs,
/// but it MUST immediately block all LLM tool execution, MCP discovery, and
/// unified RAG/search access to that module's data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureFlags {
    modules: BTreeMap<ModuleId, bool>,
}

impl Default for FeatureFlags {
    fn default() -> Self {
        let mut modules = BTreeMap::new();
        for &module in ModuleId::all() {
            // Core privacy-first local modules enabled by default;
            // external/optional integrations default off until configured.
            let default_enabled = !matches!(module, ModuleId::EmailGmail | ModuleId::Backups);
            modules.insert(module, default_enabled);
        }
        Self { modules }
    }
}

impl FeatureFlags {
    /// Checks whether a module is currently enabled.
    /// Defaults to `false` (fail-closed) if unknown.
    #[must_use]
    pub fn is_enabled(&self, module: ModuleId) -> bool {
        self.modules.get(&module).copied().unwrap_or(false)
    }

    /// Enables or disables a module without touching persisted artifacts.
    pub fn set_enabled(&mut self, module: ModuleId, enabled: bool) {
        self.modules.insert(module, enabled);
    }

    /// Returns the full map of modules to their enabled state.
    #[must_use]
    pub fn as_map(&self) -> &BTreeMap<ModuleId, bool> {
        &self.modules
    }

    /// Returns only modules currently permitted to be surfaced to LLM/RAG layers.
    #[must_use]
    pub fn llm_accessible_modules(&self) -> Vec<ModuleId> {
        self.modules
            .iter()
            .filter_map(|(&m, &enabled)| enabled.then_some(m))
            .collect()
    }
}

/// Metadata attached to every syncable record across all modules.
///
/// Supports monotonic cursor delta sync (`change_seq`), optimistic concurrency
/// (`version`), and soft-delete tombstones (`deleted_at`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMeta {
    pub id: Uuid,
    pub module: ModuleId,
    pub entity_type: String,
    pub change_seq: i64,
    pub version: u64,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl SyncMeta {
    #[must_use]
    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }
}

/// A single delta-sync record returned by `GET /api/v1/sync/changes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChange {
    pub meta: SyncMeta,
    /// Encrypted payload envelope (base64/JSON) or `None` when tombstoned.
    pub ciphertext_envelope: Option<String>,
}

/// Paginated delta-sync response from the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBatch {
    pub next_cursor: i64,
    pub has_more: bool,
    pub changes: Vec<SyncChange>,
}

/// Immutable historical snapshot of a record prior to mutation or soft-delete,
/// enabling full version browsing and one-click undo of user or LLM edits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordVersion {
    pub version_id: Uuid,
    pub record_id: Uuid,
    pub module: ModuleId,
    pub version_number: u64,
    pub encrypted_snapshot: Vec<u8>,
    pub actor: Actor,
    pub created_at: DateTime<Utc>,
}

/// Who initiated an operation (human device vs. LLM session).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Actor {
    User {
        device_id: String,
    },
    LlmSession {
        session_id: Uuid,
        approved_by: Option<String>,
    },
    System {
        job_name: String,
    },
}

/// Append-only audit entry persisted for security visibility and rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub actor: Actor,
    pub module: Option<ModuleId>,
    pub action: String,
    pub target_id: Option<Uuid>,
    pub outcome: AuditOutcome,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allowed,
    Confirmed,
    Denied,
    Failed,
}

/// Common domain error type shared across crates.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("module `{0}` is currently disabled in settings")]
    ModuleDisabled(&'static str),
    #[error("record not found: {0}")]
    NotFound(Uuid),
    #[error("version conflict: expected {expected}, found {actual}")]
    VersionConflict { expected: u64, actual: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_modules_are_excluded_from_llm_access() {
        let mut flags = FeatureFlags::default();
        assert!(flags.is_enabled(ModuleId::Notes));
        assert!(flags.llm_accessible_modules().contains(&ModuleId::Notes));

        flags.set_enabled(ModuleId::Notes, false);
        assert!(!flags.is_enabled(ModuleId::Notes));
        assert!(!flags.llm_accessible_modules().contains(&ModuleId::Notes));
    }

    #[test]
    fn external_modules_default_off() {
        let flags = FeatureFlags::default();
        assert!(!flags.is_enabled(ModuleId::EmailGmail));
        assert!(!flags.is_enabled(ModuleId::Backups));
    }
}
