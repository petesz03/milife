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

export interface HostBinaryInfo {
  name: string;
  installed: boolean;
  version: string | null;
  ecosystem: string;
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
  pq_transport_required: boolean;
  pq_transport_suite: string;
  active_pq_sessions: number;
  server_identity_fingerprint_blake3: string;
  latest_vuln_scan: ScanReport | null;
  provider_security_findings: EndpointSecurityFinding[];
  host_binaries: HostBinaryInfo[];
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

export interface SearchHit {
  record_id: string;
  module: ModuleId;
  entity_type: string;
  version: number;
  title: string;
  snippet: string;
  score: number;
  untrusted_external: boolean;
}

export interface SearchResponse {
  query: string;
  searched_modules: ModuleId[];
  excluded_disabled_modules: ModuleId[];
  any_untrusted_hit: boolean;
  hits: SearchHit[];
}

export interface ChatSessionView {
  session_id: string;
  title: string;
  permission_level: PermissionLevel;
  require_confirmation_for_all_tools: boolean;
  tainted: boolean;
  bulk_threshold: number;
  created_at: string;
  updated_at: string;
}

export interface DecryptedChatMessage {
  message_id: string;
  session_id: string;
  role: string;
  content: string;
  citations: SearchHit[];
  created_at: string;
}

export interface ConfirmationCardView {
  token_id: string;
  session_id: string;
  tool_name: string;
  module: ModuleId;
  risk_tier: string;
  args_blake3: string;
  args_preview: Record<string, unknown>;
  reason: string;
  status: string;
  created_at: string;
}

export interface ChatSessionDetail {
  session: ChatSessionView;
  messages: DecryptedChatMessage[];
  pending_confirmations: ConfirmationCardView[];
}

export interface SendMessageResponse {
  session: ChatSessionView;
  assistant_message: DecryptedChatMessage;
  confirmation_required: ConfirmationCardView | null;
  tool_result: Record<string, unknown> | null;
}

export interface VoiceMemoSummary {
  id: string;
  version: number;
  title: string;
  mime_type: string;
  duration_secs: number;
  audio_size_bytes: number;
  has_audio: boolean;
  transcript: string;
  transcription_status: "pending" | "completed" | "manual" | "unavailable";
  tags: string[];
  recorded_at: string;
}

export interface AuditEventView {
  event_id: string;
  timestamp: string;
  module: ModuleId | null;
  action: string;
  outcome: "allowed" | "confirmed" | "denied" | "failed";
  detail: string;
}

export interface FileItemData {
  filename: string;
  folder: string;
  mime_type: string;
  size_bytes: number;
  blake3_hash: string;
  tags: string[];
  uploaded_at: string;
}

export interface MediaItemData {
  filename: string;
  media_kind: "photo" | "video";
  mime_type: string;
  size_bytes: number;
  blake3_hash: string;
  width: number | null;
  height: number | null;
  duration_secs: number | null;
  taken_at: string;
  tags: string[];
  camera_model: string | null;
}

export interface StorageStatsResponse {
  unique_blobs: number;
  total_blob_bytes: number;
  preview_cache_entries: number;
  preview_cache_bytes: number;
  preview_cache_quota_bytes: number;
  ssd_budget_bytes: number;
  usage_warning: string | null;
}

export interface EmailMessageData {
  gmail_message_id: string;
  thread_id: string;
  history_id: string;
  from: string;
  to: string[];
  subject: string;
  body_markdown: string;
  received_at: string;
  labels: string[];
  is_draft: boolean;
  untrusted_external: boolean;
}

export interface EmailStatusResponse {
  connected: boolean;
  email_address: string | null;
  has_encrypted_tokens: boolean;
  last_history_id: string | null;
  last_synced_at: string | null;
  cached_messages: number;
}

export type BackupTargetKind = "local_encrypted_snapshot" | "restic_local" | "restic_rclone";

export interface BackupConfigView {
  target_kind: BackupTargetKind;
  repository_target: string;
  rclone_remote: string | null;
  schedule_cron: string;
  retention_keep_daily: number;
  retention_keep_weekly: number;
  has_repository_password: boolean;
  updated_at: string;
}

export interface BackupRunView {
  run_id: string;
  run_kind: string;
  target_kind: BackupTargetKind;
  snapshot_path: string;
  status: string;
  sqlite_bytes: number;
  blob_count: number;
  blob_bytes: number;
  manifest_blake3: string;
  records_verified: number;
  detail: string;
  started_at: string;
  finished_at: string;
}

export interface BackupStatusResponse {
  configured: boolean;
  config: BackupConfigView | null;
  recent_runs: BackupRunView[];
}

export interface BackupActionResponse {
  run: BackupRunView;
  integrity_check: string | null;
}
