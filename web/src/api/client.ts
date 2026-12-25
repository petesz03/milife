import type {
  FeaturesResponse,
  ModuleId,
  SecurityStatus,
  SessionPolicy,
  SyncBatch,
  ToolDefinition,
} from "../types/hub";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    ...init,
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}: ${await resp.text()}`);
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
  getSecurityStatus: () => requestJson<SecurityStatus>("/api/v1/security/status"),
  fetchSyncChanges: (since: number, limit = 100) =>
    requestJson<SyncBatch>(`/api/v1/sync/changes?since=${since}&limit=${limit}`),
};
