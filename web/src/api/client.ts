import type {
  CalendarEventData,
  CreateProviderPayload,
  DeviceSummary,
  DiaryEventKind,
  DiaryRecord,
  FeaturesResponse,
  HabitLogKind,
  HabitMode,
  HabitRecord,
  ModuleId,
  NoteData,
  ProviderConfig,
  RegisterDeviceResponse,
  SecurityStatus,
  SessionPolicy,
  StoredRecord,
  SyncBatch,
  TaskData,
  TaskPriority,
  TaskStatus,
  ToolDefinition,
  TrashItem,
  VersionEntry,
  WebClipData,
} from "../types/hub";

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

  const resp = await fetch(url, {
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
};
