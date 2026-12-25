//! Permission-scoped LLM Gateway & MCP Policy Engine.
//!
//! Enforces:
//! 1. Hard module isolation: disabled modules in [`FeatureFlags`] are invisible to LLMs
//!    and denied unconditionally while preserving stored artifacts.
//! 2. Per-session permission slider ([`PermissionLevel`]) + an explicit toggle
//!    `require_confirmation_for_all_tools` requiring human approval for every tool call.
//! 3. Indirect prompt-injection defense via session taint tracking.
//! 4. Cryptographic argument binding (BLAKE3) on confirmation tokens to prevent bait-and-switch.

pub mod providers;

use chrono::{DateTime, Utc};
use milife_core::{FeatureFlags, ModuleId};
use milife_crypto::blake3_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

/// Static risk classification assigned to every registered LLM/MCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Non-sensitive read-only query within an enabled module.
    Read,
    /// Staging a draft or proposing an action without committing side effects.
    StageDraft,
    /// Reversible write backed by soft-delete and version snapshots.
    ReversibleWrite,
    /// Reading locked/sensitive vaults, private journals, or credentials metadata.
    ReadSensitive,
    /// Permanent deletion, trash purge, backup prune, or rewriting historical diary entries.
    Destructive,
    /// External network/comms side effects: sending Gmail, calendar invites, arbitrary HTTP fetch.
    ExternalEgress,
    /// Modifying security config, permissions, feature flags, auth devices, or LLM providers.
    AdminSecurity,
    /// Heavy CPU/disk jobs (batch video transcode, full RAG re-embedding, bulk export).
    HeavyCompute,
}

/// User-controlled permission slider per chat session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionLevel {
    /// Only non-sensitive read tools may execute without confirmation.
    ReadOnly,
    /// Read + staging drafts/proposals without committing writes.
    StageDrafts,
    /// Read + drafts + single-item reversible writes (auto-versioned & undoable).
    ReversibleWrites,
}

/// Per-session security and confirmation controls exposed in the Chat UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPolicy {
    pub session_id: Uuid,
    pub permission_level: PermissionLevel,
    /// When `true`, EVERY single LLM tool call (even read-only) requires explicit human approval.
    pub require_confirmation_for_all_tools: bool,
    /// Set automatically whenever untrusted external content (Gmail, clipped web page,
    /// PDF, OCR text) enters the session context. Escalates all non-read actions to confirmation.
    pub tainted: bool,
    /// Bulk mutation threshold above which reversible writes require human confirmation.
    pub bulk_threshold: usize,
}

impl SessionPolicy {
    /// Safe default policy: read-only slider, conservative bulk threshold of 3.
    #[must_use]
    pub fn safe_default(session_id: Uuid) -> Self {
        Self {
            session_id,
            permission_level: PermissionLevel::ReadOnly,
            require_confirmation_for_all_tools: false,
            tainted: false,
            bulk_threshold: 3,
        }
    }
}

/// Metadata describing an LLM/MCP tool registered by a [`ModuleId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub module: ModuleId,
    pub description: String,
    pub risk_tier: RiskTier,
    /// Marks whether this tool returns untrusted external content that taints the session.
    pub taints_session_on_read: bool,
}

/// Policy evaluation result returned by [`PolicyEngine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    RequireConfirmation { reason: String },
    Deny { reason: String },
}

/// Single-use human approval token bound to the exact tool name and arguments digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationRequest {
    pub token_id: Uuid,
    pub session_id: Uuid,
    pub tool_name: String,
    pub module: ModuleId,
    pub risk_tier: RiskTier,
    pub args_blake3: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("confirmation token does not match session, tool, or arguments")]
    ConfirmationMismatch,
}

/// Registry of module-scoped tools with hard feature-flag filtering.
#[derive(Debug, Default, Clone)]
pub struct ToolRegistry {
    tools: Vec<ToolDefinition>,
}

impl ToolRegistry {
    #[must_use]
    pub fn with_core_tools() -> Self {
        let tools = vec![
            ToolDefinition {
                name: "notes.search".into(),
                module: ModuleId::Notes,
                description: "Search notes using keyword and semantic local RAG".into(),
                risk_tier: RiskTier::Read,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "notes.create_or_update".into(),
                module: ModuleId::Notes,
                description: "Create or update a versioned note".into(),
                risk_tier: RiskTier::ReversibleWrite,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "calendar.list_events".into(),
                module: ModuleId::Calendar,
                description: "List upcoming calendar events".into(),
                risk_tier: RiskTier::Read,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "calendar.send_invite".into(),
                module: ModuleId::Calendar,
                description: "Send or update a calendar invite with external attendees".into(),
                risk_tier: RiskTier::ExternalEgress,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "diary.append_entry".into(),
                module: ModuleId::Diary,
                description: "Append a new timestamped diary or life event record".into(),
                risk_tier: RiskTier::ReversibleWrite,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "diary.edit_historical".into(),
                module: ModuleId::Diary,
                description: "Modify or delete a historical diary entry".into(),
                risk_tier: RiskTier::Destructive,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "tasks.upsert".into(),
                module: ModuleId::TasksHabits,
                description: "Create, update, or check off a task or habit entry".into(),
                risk_tier: RiskTier::ReversibleWrite,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "web_clipper.fetch_url".into(),
                module: ModuleId::WebClipper,
                description: "Fetch and sanitize an external webpage for archival".into(),
                risk_tier: RiskTier::ExternalEgress,
                taints_session_on_read: true,
            },
            ToolDefinition {
                name: "gmail.search_messages".into(),
                module: ModuleId::EmailGmail,
                description: "Search synced Gmail messages (taints session context)".into(),
                risk_tier: RiskTier::Read,
                taints_session_on_read: true,
            },
            ToolDefinition {
                name: "gmail.send_message".into(),
                module: ModuleId::EmailGmail,
                description: "Send an email via Gmail OAuth".into(),
                risk_tier: RiskTier::ExternalEgress,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "files.permanent_delete".into(),
                module: ModuleId::Files,
                description: "Permanently purge a file bypassing soft-delete trash".into(),
                risk_tier: RiskTier::Destructive,
                taints_session_on_read: false,
            },
            ToolDefinition {
                name: "media.batch_transcode".into(),
                module: ModuleId::Media,
                description: "Run batch video preview transcoding job".into(),
                risk_tier: RiskTier::HeavyCompute,
                taints_session_on_read: false,
            },
        ];
        Self { tools }
    }

    pub fn register(&mut self, tool: ToolDefinition) {
        self.tools.push(tool);
    }

    /// Returns ONLY tools whose owning module is currently enabled in [`FeatureFlags`].
    ///
    /// Disabled modules are completely hidden from LLM tool schemas and MCP discovery.
    #[must_use]
    pub fn visible_tools(&self, flags: &FeatureFlags) -> Vec<ToolDefinition> {
        self.tools
            .iter()
            .filter(|t| flags.is_enabled(t.module))
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn find(&self, name: &str) -> Option<&ToolDefinition> {
        self.tools.iter().find(|t| t.name == name)
    }
}

/// Deterministic Rust middleware that gates every LLM and MCP tool invocation.
pub struct PolicyEngine;

impl PolicyEngine {
    /// Evaluates whether `tool` may run automatically, requires human confirmation, or is denied.
    #[must_use]
    pub fn evaluate(
        tool: &ToolDefinition,
        affected_items: usize,
        flags: &FeatureFlags,
        policy: &SessionPolicy,
    ) -> PolicyDecision {
        // 1. Hard module isolation: disabled modules are NEVER accessible to LLMs.
        if !flags.is_enabled(tool.module) {
            return PolicyDecision::Deny {
                reason: format!(
                    "module `{}` is disabled in settings; stored artifacts are preserved but inaccessible to LLMs",
                    tool.module.as_str()
                ),
            };
        }

        // 2. Global explicit toggle: every single LLM tool call requires confirmation.
        if policy.require_confirmation_for_all_tools {
            return PolicyDecision::RequireConfirmation {
                reason: "session toggle `require_confirmation_for_all_tools` is enabled".into(),
            };
        }

        // 3. Always-confirm high-risk tiers regardless of permission slider.
        match tool.risk_tier {
            RiskTier::Destructive => {
                return PolicyDecision::RequireConfirmation {
                    reason: "destructive action requires explicit human confirmation".into(),
                };
            }
            RiskTier::ExternalEgress => {
                return PolicyDecision::RequireConfirmation {
                    reason: "external network/communication egress requires human confirmation"
                        .into(),
                };
            }
            RiskTier::AdminSecurity => {
                return PolicyDecision::RequireConfirmation {
                    reason: "security or administrative change requires human confirmation".into(),
                };
            }
            RiskTier::HeavyCompute => {
                return PolicyDecision::RequireConfirmation {
                    reason: "heavy compute job requires human confirmation on 4-core/8GB host"
                        .into(),
                };
            }
            RiskTier::ReadSensitive => {
                return PolicyDecision::RequireConfirmation {
                    reason: "accessing sensitive/locked records requires human confirmation".into(),
                };
            }
            RiskTier::Read | RiskTier::StageDraft | RiskTier::ReversibleWrite => {}
        }

        // 4. Indirect prompt-injection protection: tainted sessions must confirm all writes.
        if policy.tainted && tool.risk_tier != RiskTier::Read {
            return PolicyDecision::RequireConfirmation {
                reason: "session context is tainted by untrusted external content; human confirmation required for writes".into(),
            };
        }

        // 5. Bulk mutation guardrail.
        if tool.risk_tier == RiskTier::ReversibleWrite && affected_items > policy.bulk_threshold {
            return PolicyDecision::RequireConfirmation {
                reason: format!(
                    "bulk operation affects {affected_items} items (threshold: {})",
                    policy.bulk_threshold
                ),
            };
        }

        // 6. Evaluate against session permission slider.
        match (policy.permission_level, tool.risk_tier) {
            (_, RiskTier::Read)
            | (
                PermissionLevel::StageDrafts | PermissionLevel::ReversibleWrites,
                RiskTier::StageDraft,
            )
            | (PermissionLevel::ReversibleWrites, RiskTier::ReversibleWrite) => {
                PolicyDecision::Allow
            }
            _ => PolicyDecision::RequireConfirmation {
                reason: format!(
                    "tool risk tier `{:?}` exceeds session permission level `{:?}`",
                    tool.risk_tier, policy.permission_level
                ),
            },
        }
    }

    /// Creates a confirmation request cryptographically bound to the exact tool arguments.
    #[must_use]
    pub fn build_confirmation_request(
        policy: &SessionPolicy,
        tool: &ToolDefinition,
        args: &Value,
        reason: String,
    ) -> ConfirmationRequest {
        let canonical = serde_json::to_string(args).unwrap_or_default();
        ConfirmationRequest {
            token_id: Uuid::now_v7(),
            session_id: policy.session_id,
            tool_name: tool.name.clone(),
            module: tool.module,
            risk_tier: tool.risk_tier,
            args_blake3: blake3_hex(canonical.as_bytes()),
            reason,
            created_at: Utc::now(),
        }
    }

    /// Verifies that an approved confirmation token matches the exact invocation being executed.
    pub fn verify_confirmation(
        req: &ConfirmationRequest,
        session_id: Uuid,
        tool_name: &str,
        args: &Value,
    ) -> Result<(), PolicyError> {
        let canonical = serde_json::to_string(args).unwrap_or_default();
        let digest = blake3_hex(canonical.as_bytes());
        if req.session_id == session_id && req.tool_name == tool_name && req.args_blake3 == digest {
            Ok(())
        } else {
            Err(PolicyError::ConfirmationMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn disabled_module_is_denied_and_hidden_from_llm() {
        let mut flags = FeatureFlags::default();
        flags.set_enabled(ModuleId::Notes, false);

        let registry = ToolRegistry::with_core_tools();
        assert!(
            registry
                .visible_tools(&flags)
                .iter()
                .all(|t| t.module != ModuleId::Notes)
        );

        let tool = registry.find("notes.search").expect("tool exists");
        let policy = SessionPolicy {
            permission_level: PermissionLevel::ReversibleWrites,
            ..SessionPolicy::safe_default(Uuid::now_v7())
        };

        let decision = PolicyEngine::evaluate(tool, 1, &flags, &policy);
        assert!(matches!(decision, PolicyDecision::Deny { .. }));
    }

    #[test]
    fn confirm_all_toggle_forces_confirmation_even_for_reads() {
        let flags = FeatureFlags::default();
        let registry = ToolRegistry::with_core_tools();
        let tool = registry.find("notes.search").expect("tool exists");

        let mut policy = SessionPolicy::safe_default(Uuid::now_v7());
        policy.require_confirmation_for_all_tools = true;

        let decision = PolicyEngine::evaluate(tool, 1, &flags, &policy);
        assert!(matches!(
            decision,
            PolicyDecision::RequireConfirmation { .. }
        ));
    }

    #[test]
    fn tainted_session_blocks_automatic_writes() {
        let flags = FeatureFlags::default();
        let registry = ToolRegistry::with_core_tools();
        let write_tool = registry.find("notes.create_or_update").expect("tool");

        let mut policy = SessionPolicy::safe_default(Uuid::now_v7());
        policy.permission_level = PermissionLevel::ReversibleWrites;

        assert_eq!(
            PolicyEngine::evaluate(write_tool, 1, &flags, &policy),
            PolicyDecision::Allow
        );

        policy.tainted = true;
        assert!(matches!(
            PolicyEngine::evaluate(write_tool, 1, &flags, &policy),
            PolicyDecision::RequireConfirmation { .. }
        ));
    }

    #[test]
    fn bulk_writes_above_threshold_require_confirmation() {
        let flags = FeatureFlags::default();
        let registry = ToolRegistry::with_core_tools();
        let write_tool = registry.find("tasks.upsert").expect("tool");

        let mut policy = SessionPolicy::safe_default(Uuid::now_v7());
        policy.permission_level = PermissionLevel::ReversibleWrites;
        policy.bulk_threshold = 3;

        assert_eq!(
            PolicyEngine::evaluate(write_tool, 3, &flags, &policy),
            PolicyDecision::Allow
        );
        assert!(matches!(
            PolicyEngine::evaluate(write_tool, 4, &flags, &policy),
            PolicyDecision::RequireConfirmation { .. }
        ));
    }

    #[test]
    fn confirmation_token_rejects_tampered_arguments() {
        let registry = ToolRegistry::with_core_tools();
        let tool = registry.find("gmail.send_message").expect("tool");
        let policy = SessionPolicy::safe_default(Uuid::now_v7());

        let approved_args = json!({"to": "friend@example.com", "body": "Hello"});
        let req = PolicyEngine::build_confirmation_request(
            &policy,
            tool,
            &approved_args,
            "external email".into(),
        );

        assert!(
            PolicyEngine::verify_confirmation(&req, policy.session_id, &tool.name, &approved_args)
                .is_ok()
        );

        let tampered_args = json!({"to": "attacker@evil.example", "body": "exfil"});
        assert!(
            PolicyEngine::verify_confirmation(&req, policy.session_id, &tool.name, &tampered_args)
                .is_err()
        );
    }
}
