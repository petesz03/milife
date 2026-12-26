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

export type ProviderKind = "local_ollama" | "openai_compatible" | "openrouter";

export type SecuritySeverity = "info" | "low" | "medium" | "high" | "critical";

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

export interface ProviderConfig {
  id: string;
  name: string;
  kind: ProviderKind;
  base_url: string;
  default_model: string;
  enabled: boolean;
  allow_external_egress: boolean;
  has_api_key: boolean;
  api_key_masked: string | null;
  timeout_secs: number;
  max_response_bytes: number;
  openrouter_referer: string | null;
  openrouter_title: string | null;
  locality: "local_loopback" | "private_or_tailscale" | "external_public";
}

export interface CreateProviderPayload {
  name: string;
  kind: ProviderKind;
  base_url?: string;
  default_model: string;
  enabled: boolean;
  allow_external_egress: boolean;
  api_key?: string;
  openrouter_title?: string;
}

export interface EndpointSecurityFinding {
  check_id: string;
  provider_name: string;
  severity: SecuritySeverity;
  message: string;
  remediation: string;
}

export interface ScanReport {
  scanned_at: string;
  components_checked: number;
  findings: {
    advisory_id: string;
    summary: string;
  }[];
}

export interface SecurityStatus {
  server_side_encryption: string;
  pq_key_encapsulation: string;
  vault_mode: "sealed_keyfile" | "ephemeral_memory";
  strict_device_auth: boolean;
  active_devices: number;
  transport_recommendation: string;
  soft_delete_and_versioning: boolean;
  daily_vuln_monitor_enabled: boolean;
  public_key_fingerprint_blake3: string;
  latest_vuln_scan: ScanReport | null;
  provider_security_findings: EndpointSecurityFinding[];
}

export interface DeviceSummary {
  device_id: string;
  name: string;
  platform: string;
  tailscale_user: string | null;
  created_at: string;
  last_seen_at: string;
  revoked_at: string | null;
}

export interface RegisterDeviceResponse {
  device: DeviceSummary;
  bearer_token: string;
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

export interface StoredRecord<T> {
  id: string;
  module: ModuleId;
  entity_type: string;
  version: number;
  updated_at: string;
  deleted_at: string | null;
  data: T;
}

export interface NoteData {
  title: string;
  body_markdown: string;
  folder: string | null;
  tags: string[];
  pinned: boolean;
  backlinks: string[];
}

export type DiaryEventKind = "journal" | "life_event" | "milestone" | "log";

export interface DiaryData {
  title: string;
  body_markdown: string;
  event_time: string;
  event_kind: DiaryEventKind;
  mood: string | null;
  tags: string[];
}

export interface DiaryRecord extends StoredRecord<DiaryData> {
  is_historical: boolean;
}

export interface CalendarEventData {
  title: string;
  description: string;
  start_at: string;
  end_at: string;
  all_day: boolean;
  location: string | null;
  rrule: string | null;
  attendees: string[];
  reminder_minutes: number | null;
}

export type TaskStatus = "todo" | "in_progress" | "done";
export type TaskPriority = "low" | "medium" | "high" | "urgent";

export interface TaskData {
  title: string;
  notes: string;
  status: TaskStatus;
  priority: TaskPriority;
  due_at: string | null;
  recurrence: string | null;
  tags: string[];
}

export type HabitMode = "build" | "remove";
export type HabitLogKind = "completed" | "craving_resisted" | "slip";

export interface HabitData {
  name: string;
  mode: HabitMode;
  target_per_week: number;
  started_at: string;
  motivation: string;
  logs: {
    logged_at: string;
    kind: HabitLogKind;
    trigger: string | null;
    reflection: string | null;
  }[];
}

export interface HabitRecord extends StoredRecord<HabitData> {
  progress: {
    current_streak_days: number;
    total_completions: number;
    cravings_resisted: number;
    slips_logged: number;
  };
}

export interface WebClipData {
  source_url: string;
  title: string;
  sanitized_markdown: string;
  tags: string[];
  clipped_at: string;
  untrusted_external: boolean;
}

export interface VersionEntry {
  version_id: string;
  record_id: string;
  module: ModuleId;
  version_number: number;
  created_at: string;
  payload_preview: Record<string, unknown>;
}

export interface TrashItem {
  id: string;
  module: ModuleId;
  entity_type: string;
  version: number;
  deleted_at: string;
  latest_preview: Record<string, unknown> | null;
}
