export type ModuleId =
  | "calendar"
  | "notes"
  | "diary"
  | "tasks_habits"
  | "web_clipper"
  | "voice_memos"
  | "files"
  | "media"
  | "email_gmail"
  | "backups"
  | "vuln_monitor";

export type PermissionLevel = "read_only" | "stage_drafts" | "reversible_writes";

export interface FeatureFlagItem {
  module: ModuleId;
  display_name: string;
  enabled: boolean;
  llm_accessible: boolean;
}

export interface FeaturesResponse {
  modules: FeatureFlagItem[];
  artifact_retention_policy: string;
}

export interface SessionPolicy {
  session_id: string;
  permission_level: PermissionLevel;
  require_confirmation_for_all_tools: boolean;
  tainted: boolean;
  bulk_threshold: number;
}

export interface ToolDefinition {
  name: string;
  module: ModuleId;
  description: string;
  risk_tier: string;
  taints_session_on_read: boolean;
}

export interface SecurityStatus {
  server_side_encryption: string;
  pq_key_encapsulation: string;
  transport_recommendation: string;
  soft_delete_and_versioning: boolean;
  daily_vuln_monitor_enabled: boolean;
  public_key_fingerprint_blake3: string;
}

export interface SyncChange {
  meta: {
    id: string;
    module: ModuleId;
    entity_type: string;
    change_seq: number;
    version: number;
    updated_at: string;
    deleted_at: string | null;
  };
  ciphertext_envelope: string | null;
}

export interface SyncBatch {
  next_cursor: number;
  has_more: boolean;
  changes: SyncChange[];
}
