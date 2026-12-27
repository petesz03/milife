import type {
  AuditEventView,
  BackupActionResponse,
  BackupConfigView,
  BackupStatusResponse,
  BackupTargetKind,
  CalendarEventData,
  ChatSessionDetail,
  ChatSessionView,
  CreateProviderPayload,
  DeviceSummary,
  DiaryEventKind,
  DiaryRecord,
  EmailMessageData,
  EmailStatusResponse,
  FeaturesResponse,
  FileItemData,
  HabitLogKind,
  HabitMode,
  HabitRecord,
  MediaItemData,
  ModuleId,
  NoteData,
  PermissionLevel,
  ProviderConfig,
  RegisterDeviceResponse,
  SearchResponse,
  SecurityStatus,
  SendMessageResponse,
  SessionPolicy,
  StorageStatsResponse,
  StoredRecord,
  SyncBatch,
  TaskData,
  TaskPriority,
  TaskStatus,
  ToolDefinition,
  TrashItem,
  VersionEntry,
  VoiceMemoSummary,
  WebClipData,
} from "../types/hub";

import { pqTransport } from "../crypto/pqTransport";

const TOKEN_STORAGE_KEY = "milife.device.bearer_token";

export const deviceTokenStore = {
  get(): string | null {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
  },
  set(token: string) {
    window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
  },
  clear() {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  },
};

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const token = deviceTokenStore.get();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };

  const resp = await pqTransport.fetch(url, {
    ...init,
    headers: { ...headers, ...(init?.headers as Record<string, string> | undefined) },
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}: ${await resp.text()}`);
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

export const hubApi = {
  getFeatures: () => requestJson<FeaturesResponse>("/api/v1/settings/features"),
  updateFeature: (module: ModuleId, enabled: boolean) =>
    requestJson<FeaturesResponse>("/api/v1/settings/features", {
      method: "PATCH",
      body: JSON.stringify({ updates: { [module]: enabled } }),
    }),
  getLlmPolicy: () => requestJson<SessionPolicy>("/api/v1/llm/policy"),
  updateLlmPolicy: (patch: Partial<SessionPolicy>) =>
    requestJson<SessionPolicy>("/api/v1/llm/policy", {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  listVisibleTools: () => requestJson<ToolDefinition[]>("/api/v1/llm/tools"),
  listProviders: () => requestJson<ProviderConfig[]>("/api/v1/llm/providers"),
  createProvider: (payload: CreateProviderPayload) =>
    requestJson<ProviderConfig>("/api/v1/llm/providers", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteProvider: (providerId: string) =>
    requestJson<void>(`/api/v1/llm/providers/${encodeURIComponent(providerId)}`, {
      method: "DELETE",
    }),
  listDevices: () => requestJson<DeviceSummary[]>("/api/v1/devices"),
  registerDevice: (name: string, platform = "desktop_web") =>
    requestJson<RegisterDeviceResponse>("/api/v1/devices", {
      method: "POST",
      body: JSON.stringify({ name, platform }),
    }),
  revokeDevice: (deviceId: string) =>
    requestJson<void>(`/api/v1/devices/${encodeURIComponent(deviceId)}`, {
      method: "DELETE",
    }),
  getSecurityStatus: () => requestJson<SecurityStatus>("/api/v1/security/status"),
  runSecurityScan: (offlineOnly = false) =>
    requestJson<{ scan_report: SecurityStatus["latest_vuln_scan"] }>("/api/v1/security/scan", {
      method: "POST",
      body: JSON.stringify({ offline_only: offlineOnly }),
    }),
  fetchSyncChanges: (since: number, limit = 100) =>
    requestJson<SyncBatch>(`/api/v1/sync/changes?since=${since}&limit=${limit}`),

  // Phase 2: Notes
  listNotes: () => requestJson<StoredRecord<NoteData>[]>("/api/v1/notes"),
  createNote: (payload: {
    title: string;
    body_markdown: string;
    folder?: string;
    tags?: string[];
    pinned?: boolean;
  }) =>
    requestJson<StoredRecord<NoteData>>("/api/v1/notes", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateNote: (
    id: string,
    payload: {
      title: string;
      body_markdown: string;
      folder?: string | null;
      tags?: string[];
      pinned?: boolean;
      expected_version?: number;
    },
  ) =>
    requestJson<StoredRecord<NoteData>>(`/api/v1/notes/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteNote: (id: string) =>
    requestJson<void>(`/api/v1/notes/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Phase 2: Diary
  listDiary: () => requestJson<DiaryRecord[]>("/api/v1/diary"),
  createDiary: (payload: {
    title: string;
    body_markdown: string;
    event_kind: DiaryEventKind;
    mood?: string;
    tags?: string[];
  }) =>
    requestJson<DiaryRecord>("/api/v1/diary", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteDiary: (id: string) =>
    requestJson<void>(`/api/v1/diary/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Phase 2: Calendar
  listCalendarEvents: () => requestJson<StoredRecord<CalendarEventData>[]>("/api/v1/calendar/events"),
  createCalendarEvent: (payload: {
    title: string;
    description: string;
    start_at: string;
    end_at: string;
    location?: string;
    rrule?: string;
  }) =>
    requestJson<StoredRecord<CalendarEventData>>("/api/v1/calendar/events", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteCalendarEvent: (id: string) =>
    requestJson<void>(`/api/v1/calendar/events/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Phase 2: Tasks & Habits
  listTasks: () => requestJson<StoredRecord<TaskData>[]>("/api/v1/tasks"),
  createTask: (payload: {
    title: string;
    notes?: string;
    priority: TaskPriority;
    status?: TaskStatus;
  }) =>
    requestJson<StoredRecord<TaskData>>("/api/v1/tasks", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateTask: (
    id: string,
    payload: { title: string; notes: string; status: TaskStatus; priority: TaskPriority },
  ) =>
    requestJson<StoredRecord<TaskData>>(`/api/v1/tasks/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteTask: (id: string) =>
    requestJson<void>(`/api/v1/tasks/${encodeURIComponent(id)}`, { method: "DELETE" }),

  listHabits: () => requestJson<HabitRecord[]>("/api/v1/habits"),
  createHabit: (payload: {
    name: string;
    mode: HabitMode;
    target_per_week?: number;
    motivation?: string;
  }) =>
    requestJson<HabitRecord>("/api/v1/habits", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  logHabit: (id: string, payload: { kind: HabitLogKind; trigger?: string; reflection?: string }) =>
    requestJson<HabitRecord>(`/api/v1/habits/${encodeURIComponent(id)}/logs`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteHabit: (id: string) =>
    requestJson<void>(`/api/v1/habits/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Phase 2: Web Clipper
  listClips: () => requestJson<StoredRecord<WebClipData>[]>("/api/v1/clips"),
  createClip: (payload: { url: string; title?: string; raw_html?: string; tags?: string[] }) =>
    requestJson<StoredRecord<WebClipData>>("/api/v1/clips", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteClip: (id: string) =>
    requestJson<void>(`/api/v1/clips/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Phase 2: Versions & Trash
  listVersions: (recordId: string) =>
    requestJson<VersionEntry[]>(`/api/v1/records/${encodeURIComponent(recordId)}/versions`),
  rollbackRecord: (recordId: string, targetVersion: number) =>
    requestJson<StoredRecord<Record<string, unknown>>>(
      `/api/v1/records/${encodeURIComponent(recordId)}/rollback`,
      {
        method: "POST",
        body: JSON.stringify({ target_version: targetVersion }),
      },
    ),
  listTrash: () => requestJson<TrashItem[]>("/api/v1/trash"),
  restoreRecord: (recordId: string) =>
    requestJson<StoredRecord<Record<string, unknown>>>(
      `/api/v1/records/${encodeURIComponent(recordId)}/restore`,
      { method: "POST" },
    ),

  // Phase 3: Unified Search & Local RAG
  search: (query: string, limit = 15) =>
    requestJson<SearchResponse>(
      `/api/v1/search?q=${encodeURIComponent(query)}&limit=${limit}`,
    ),

  // Phase 3: Unified Chat & Confirmation Cards
  listChatSessions: () => requestJson<ChatSessionView[]>("/api/v1/chat/sessions"),
  createChatSession: (payload: {
    title?: string;
    permission_level?: PermissionLevel;
    require_confirmation_for_all_tools?: boolean;
  }) =>
    requestJson<ChatSessionView>("/api/v1/chat/sessions", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getChatSession: (id: string) =>
    requestJson<ChatSessionDetail>(`/api/v1/chat/sessions/${encodeURIComponent(id)}`),
  updateChatSession: (
    id: string,
    patch: {
      title?: string;
      permission_level?: PermissionLevel;
      require_confirmation_for_all_tools?: boolean;
    },
  ) =>
    requestJson<ChatSessionView>(`/api/v1/chat/sessions/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    }),
  deleteChatSession: (id: string) =>
    requestJson<void>(`/api/v1/chat/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),
  sendChatMessage: (
    sessionId: string,
    payload: { content: string; provider_id?: string; use_rag?: boolean },
  ) =>
    requestJson<SendMessageResponse>(
      `/api/v1/chat/sessions/${encodeURIComponent(sessionId)}/messages`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  approveConfirmation: (tokenId: string) =>
    requestJson<Record<string, unknown>>(
      `/api/v1/chat/confirmations/${encodeURIComponent(tokenId)}/approve`,
      { method: "POST" },
    ),
  rejectConfirmation: (tokenId: string) =>
    requestJson<void>(`/api/v1/chat/confirmations/${encodeURIComponent(tokenId)}/reject`, {
      method: "POST",
    }),
  listAuditLog: () => requestJson<AuditEventView[]>("/api/v1/audit"),

  // Phase 3: Voice Memos
  listVoiceMemos: () => requestJson<VoiceMemoSummary[]>("/api/v1/voice-memos"),
  createVoiceMemo: (payload: {
    title: string;
    duration_secs?: number;
    mime_type?: string;
    audio_b64?: string;
    transcript?: string;
    tags?: string[];
  }) =>
    requestJson<Record<string, unknown>>("/api/v1/voice-memos", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  transcribeVoiceMemo: (id: string) =>
    requestJson<Record<string, unknown>>(
      `/api/v1/voice-memos/${encodeURIComponent(id)}/transcribe`,
      { method: "POST" },
    ),
  triageVoiceMemo: (id: string, target: "note" | "diary" | "task") =>
    requestJson<Record<string, unknown>>(`/api/v1/voice-memos/${encodeURIComponent(id)}/triage`, {
      method: "POST",
      body: JSON.stringify({ target }),
    }),
  deleteVoiceMemo: (id: string) =>
    requestJson<void>(`/api/v1/voice-memos/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Phase 4: Files, Photos/Videos & Storage Stats
  listFiles: () => requestJson<StoredRecord<FileItemData>[]>("/api/v1/files"),
  uploadFile: (payload: {
    filename: string;
    folder: string;
    mime_type: string;
    content_b64: string;
  }) =>
    requestJson<Record<string, unknown>>("/api/v1/files", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteFile: (id: string) =>
    requestJson<void>(`/api/v1/files/${encodeURIComponent(id)}`, { method: "DELETE" }),
  listMedia: () => requestJson<StoredRecord<MediaItemData>[]>("/api/v1/media"),
  uploadMedia: (payload: {
    filename: string;
    media_kind: "photo" | "video";
    mime_type: string;
    content_b64: string;
  }) =>
    requestJson<Record<string, unknown>>("/api/v1/media", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteMedia: (id: string) =>
    requestJson<void>(`/api/v1/media/${encodeURIComponent(id)}`, { method: "DELETE" }),
  getStorageStats: () => requestJson<StorageStatsResponse>("/api/v1/storage/stats"),

  // Phase 5: Gmail OAuth2 & Encrypted Inbox
  getEmailStatus: () => requestJson<EmailStatusResponse>("/api/v1/email/status"),
  startGmailOAuth: (payload: {
    email_address: string;
    client_id: string;
    redirect_uri: string;
  }) =>
    requestJson<{ authorization_url: string; state: string }>("/api/v1/email/oauth/start", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listEmailMessages: () => requestJson<StoredRecord<EmailMessageData>[]>("/api/v1/email/messages"),
  createEmailDraft: (payload: { to: string[]; subject: string; body_markdown: string }) =>
    requestJson<Record<string, unknown>>("/api/v1/email/drafts", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // Phase 6: Optional Encrypted Backups & Restore Drills
  getBackupStatus: () => requestJson<BackupStatusResponse>("/api/v1/backups/status"),
  updateBackupConfig: (payload: {
    target_kind: BackupTargetKind;
    repository_target: string;
    rclone_remote?: string;
    schedule_cron?: string;
    retention_keep_daily?: number;
    retention_keep_weekly?: number;
    repository_password?: string;
  }) =>
    requestJson<BackupConfigView>("/api/v1/backups/config", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  runBackup: () =>
    requestJson<BackupActionResponse>("/api/v1/backups/run", {
      method: "POST",
    }),
  verifyBackup: () =>
    requestJson<BackupActionResponse>("/api/v1/backups/verify", {
      method: "POST",
    }),
  runRestoreDrill: () =>
    requestJson<BackupActionResponse>("/api/v1/backups/restore-drill", {
      method: "POST",
    }),
};
