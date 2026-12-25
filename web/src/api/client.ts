import type {
  CreateProviderPayload,
  DeviceSummary,
  FeaturesResponse,
  ModuleId,
  ProviderConfig,
  RegisterDeviceResponse,
  SecurityStatus,
  SessionPolicy,
  SyncBatch,
  ToolDefinition,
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
};
