import { useEffect, useState } from "react";
import { hubApi } from "./api/client";
import { BackupsPanel } from "./components/BackupsPanel";
import { CalendarPanel } from "./components/CalendarPanel";
import { ChatPanel } from "./components/ChatPanel";
import { ClipperPanel } from "./components/ClipperPanel";
import { DiaryPanel } from "./components/DiaryPanel";
import { EmailPanel } from "./components/EmailPanel";
import { FilesMediaPanel } from "./components/FilesMediaPanel";
import { NotesPanel } from "./components/NotesPanel";
import { TasksHabitsPanel } from "./components/TasksHabitsPanel";
import { TrashPanel } from "./components/TrashPanel";
import { VoicePanel } from "./components/VoicePanel";
import { offlineSyncStore } from "./sync/offlineStore";
import type {
  DeviceSummary,
  FeatureFlagItem,
  ModuleId,
  PermissionLevel,
  ProviderConfig,
  ProviderKind,
  SecurityStatus,
  SessionPolicy,
  ToolDefinition,
} from "./types/hub";

type TabId =
  | "chat"
  | "notes"
  | "diary"
  | "calendar"
  | "tasks_habits"
  | "web_clipper"
  | "voice_memos"
  | "files_media"
  | "email_gmail"
  | "backups"
  | "trash"
  | "settings";

const TABS: { id: TabId; label: string; module?: ModuleId }[] = [
  { id: "chat", label: "Chat & Search" },
  { id: "notes", label: "Notes", module: "notes" },
  { id: "diary", label: "Diary & Events", module: "diary" },
  { id: "calendar", label: "Calendar", module: "calendar" },
  { id: "tasks_habits", label: "Tasks & Habits", module: "tasks_habits" },
  { id: "web_clipper", label: "Web Clipper", module: "web_clipper" },
  { id: "voice_memos", label: "Voice Memos", module: "voice_memos" },
  { id: "files_media", label: "Files & Photos", module: "files" },
  { id: "email_gmail", label: "Email (Gmail)", module: "email_gmail" },
  { id: "backups", label: "Backups", module: "backups" },
  { id: "trash", label: "Trash" },
  { id: "settings", label: "Settings & Security" },
];

const PERMISSION_LEVELS: { value: PermissionLevel; label: string; desc: string }[] = [
  {
    value: "read_only",
    label: "Read Only",
    desc: "Only non-sensitive reads in enabled modules.",
  },
  {
    value: "stage_drafts",
    label: "Stage Drafts",
    desc: "Read + draft proposals without committing writes.",
  },
  {
    value: "reversible_writes",
    label: "Reversible Writes",
    desc: "Auto-versioned single-item writes (high-risk & bulk still confirm).",
  },
];

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("chat");
  const [modules, setModules] = useState<FeatureFlagItem[]>([]);
  const [retentionNote, setRetentionNote] = useState("");
  const [policy, setPolicy] = useState<SessionPolicy | null>(null);
  const [tools, setTools] = useState<ToolDefinition[]>([]);
  const [providers, setProviders] = useState<ProviderConfig[]>([]);
  const [devices, setDevices] = useState<DeviceSummary[]>([]);
  const [security, setSecurity] = useState<SecurityStatus | null>(null);
  const [cursor, setCursor] = useState(0);
  const [cachedRecords, setCachedRecords] = useState(0);
  const [error, setError] = useState<string | null>(null);

  const [provName, setProvName] = useState("");
  const [provKind, setProvKind] = useState<ProviderKind>("openrouter");
  const [provBaseUrl, setProvBaseUrl] = useState("https://openrouter.ai/api/v1");
  const [provModel, setProvModel] = useState("anthropic/claude-3.5-sonnet");
  const [provApiKey, setProvApiKey] = useState("");
  const [provAllowEgress, setProvAllowEgress] = useState(true);

  async function refreshAll() {
    try {
      setError(null);
      const [feat, pol, visTools, provs, devs, sec, snap] = await Promise.all([
        hubApi.getFeatures(),
        hubApi.getLlmPolicy(),
        hubApi.listVisibleTools(),
        hubApi.listProviders(),
        hubApi.listDevices(),
        hubApi.getSecurityStatus(),
        offlineSyncStore.getSnapshot(),
      ]);
      setModules(feat.modules);
      setRetentionNote(feat.artifact_retention_policy);
      setPolicy(pol);
      setTools(visTools);
      setProviders(provs);
      setDevices(devs);
      setSecurity(sec);
      setCursor(snap.cursor);
      setCachedRecords(snap.cachedRecords);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to connect to MiLife server");
    }
  }

  useEffect(() => {
    void refreshAll();
  }, []);

  function isModuleEnabled(mod?: ModuleId): boolean {
    if (!mod) return true;
    const found = modules.find((m) => m.module === mod);
    return found ? found.enabled : true;
  }

  async function toggleModule(module: ModuleId, enabled: boolean) {
    try {
      const updated = await hubApi.updateFeature(module, enabled);
      setModules(updated.modules);
      setTools(await hubApi.listVisibleTools());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update feature");
    }
  }

  async function updatePolicy(patch: Partial<SessionPolicy>) {
    try {
      setPolicy(await hubApi.updateLlmPolicy(patch));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update LLM policy");
    }
  }

  async function handleAddProvider(e: React.FormEvent) {
    e.preventDefault();
    try {
      setError(null);
      await hubApi.createProvider({
        name: provName.trim(),
        kind: provKind,
        base_url: provBaseUrl.trim() || undefined,
        default_model: provModel.trim(),
        enabled: true,
        allow_external_egress: provAllowEgress,
        api_key: provApiKey.trim() || undefined,
        openrouter_title: provKind === "openrouter" ? "MiLife Hub" : undefined,
      });
      setProvName("");
      setProvApiKey("");
      await refreshAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save LLM provider");
    }
  }

  async function handleDeleteProvider(id: string) {
    try {
      await hubApi.deleteProvider(id);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to delete provider");
    }
  }

  async function handleRunScan() {
    try {
      setError(null);
      await hubApi.runSecurityScan(false);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Vulnerability scan failed");
    }
  }

  async function runDeltaSync() {
    try {
      const batch = await hubApi.fetchSyncChanges(cursor);
      const snap = await offlineSyncStore.applyBatch(batch);
      setCursor(snap.cursor);
      setCachedRecords(snap.cachedRecords);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Delta sync failed");
    }
  }

  function handleKindChange(kind: ProviderKind) {
    setProvKind(kind);
    if (kind === "local_ollama") {
      setProvBaseUrl("http://127.0.0.1:11434/v1");
      setProvModel("llama3.2:3b");
      setProvAllowEgress(false);
    } else if (kind === "openrouter") {
      setProvBaseUrl("https://openrouter.ai/api/v1");
      setProvModel("anthropic/claude-3.5-sonnet");
      setProvAllowEgress(true);
    } else {
      setProvBaseUrl("https://api.openai.com/v1");
      setProvModel("gpt-4o-mini");
      setProvAllowEgress(true);
    }
  }

  return (
    <div className="shell">
      <header className="header">
        <div>
          <h1>MiLife Hub</h1>
          <p className="subtitle">Self-hosted, post-quantum encrypted personal hub over Tailscale</p>
        </div>
        <div className="header-actions">
          <span className="badge">
            Sync #{cursor} · {cachedRecords} cached
          </span>
          <button type="button" onClick={() => void runDeltaSync()}>
            Delta Sync
          </button>
        </div>
      </header>

      <nav className="tab-bar">
        {TABS.map((tab) => {
          const disabled = !isModuleEnabled(tab.module);
          return (
            <button
              key={tab.id}
              type="button"
              className={activeTab === tab.id ? "tab active" : "tab"}
              disabled={disabled}
              onClick={() => {
                setError(null);
                setActiveTab(tab.id);
              }}
            >
              {tab.label}
              {disabled ? " (Off)" : ""}
            </button>
          );
        })}
      </nav>

      {error && <div className="banner-error">{error}</div>}

      <main>
        {activeTab === "chat" && <ChatPanel providers={providers} onError={setError} />}
        {activeTab === "notes" && <NotesPanel onError={setError} />}
        {activeTab === "diary" && <DiaryPanel onError={setError} />}
        {activeTab === "calendar" && <CalendarPanel onError={setError} />}
        {activeTab === "tasks_habits" && <TasksHabitsPanel onError={setError} />}
        {activeTab === "web_clipper" && <ClipperPanel onError={setError} />}
        {activeTab === "voice_memos" && <VoicePanel onError={setError} />}
        {activeTab === "files_media" && <FilesMediaPanel onError={setError} />}
        {activeTab === "email_gmail" && <EmailPanel onError={setError} />}
        {activeTab === "backups" && <BackupsPanel onError={setError} />}
        {activeTab === "trash" && <TrashPanel onError={setError} />}

        {activeTab === "settings" && (
          <div className="grid">
            <section className="card">
              <h2>Feature Modules &amp; LLM Isolation</h2>
              <p className="muted">
                {retentionNote || "Toggle modules on/off without losing stored data."}
              </p>
              <ul className="list">
                {modules.map((item) => (
                  <li key={item.module} className="row">
                    <div>
                      <strong>{item.display_name}</strong>
                      <div className="meta">
                        {item.enabled
                          ? "Active · Visible to LLM/RAG"
                          : "Disabled · Artifacts preserved, LLM blocked"}
                      </div>
                    </div>
                    <label className="toggle">
                      <input
                        type="checkbox"
                        checked={item.enabled}
                        onChange={(e) => void toggleModule(item.module, e.target.checked)}
                      />
                      <span>{item.enabled ? "On" : "Off"}</span>
                    </label>
                  </li>
                ))}
              </ul>
            </section>

            <section className="card">
              <h2>Unified LLM Session Controls</h2>
              {policy ? (
                <div className="stack">
                  <label className="confirm-all-box">
                    <input
                      type="checkbox"
                      checked={policy.require_confirmation_for_all_tools}
                      onChange={(e) =>
                        void updatePolicy({ require_confirmation_for_all_tools: e.target.checked })
                      }
                    />
                    <span>
                      <strong>Require confirmation for every LLM tool call</strong>
                      <small>Even read-only queries pause for explicit approval.</small>
                    </span>
                  </label>

                  <div className="slider-group">
                    {PERMISSION_LEVELS.map((lvl) => (
                      <button
                        key={lvl.value}
                        type="button"
                        className={policy.permission_level === lvl.value ? "pill active" : "pill"}
                        onClick={() => void updatePolicy({ permission_level: lvl.value })}
                      >
                        <strong>{lvl.label}</strong>
                        <span>{lvl.desc}</span>
                      </button>
                    ))}
                  </div>

                  <div className="meta">
                    Session Taint Status:{" "}
                    <strong>
                      {policy.tainted ? "TAINTED (untrusted external input)" : "Clean"}
                    </strong>{" "}
                    · Bulk Confirm Threshold: <strong>{policy.bulk_threshold} items</strong>
                  </div>

                  <h3>Currently Visible LLM Tools ({tools.length})</h3>
                  <ul className="tool-list">
                    {tools.map((t) => (
                      <li key={t.name}>
                        <code>{t.name}</code> <span className="tag">{t.risk_tier}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p className="muted">Connect to milife-server to manage LLM session permissions.</p>
              )}
            </section>

            <section className="card full">
              <h2>LLM Providers (Local, OpenAI-Compatible &amp; OpenRouter)</h2>
              <p className="muted">
                API keys are sealed server-side with ML-KEM-1024 + X25519 + XChaCha20-Poly1305 and
                audited daily for TLS/SSRF posture.
              </p>
              <form className="provider-form" onSubmit={(e) => void handleAddProvider(e)}>
                <input
                  type="text"
                  placeholder="Provider label (e.g. openrouter-main)"
                  value={provName}
                  onChange={(e) => setProvName(e.target.value)}
                  required
                />
                <select
                  value={provKind}
                  onChange={(e) => handleKindChange(e.target.value as ProviderKind)}
                >
                  <option value="local_ollama">Local Ollama / llama.cpp</option>
                  <option value="openai_compatible">OpenAI-Compatible Endpoint</option>
                  <option value="openrouter">OpenRouter</option>
                </select>
                <input
                  type="url"
                  placeholder="Base URL"
                  value={provBaseUrl}
                  onChange={(e) => setProvBaseUrl(e.target.value)}
                  required
                />
                <input
                  type="text"
                  placeholder="Default model"
                  value={provModel}
                  onChange={(e) => setProvModel(e.target.value)}
                  required
                />
                <input
                  type="password"
                  placeholder="API Key (optional for localhost; sealed at rest)"
                  value={provApiKey}
                  onChange={(e) => setProvApiKey(e.target.value)}
                />
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={provAllowEgress}
                    onChange={(e) => setProvAllowEgress(e.target.checked)}
                  />
                  <span>Allow external egress</span>
                </label>
                <button type="submit">Add Provider</button>
              </form>

              <ul className="list">
                {providers.map((p) => (
                  <li key={p.id} className="row">
                    <div>
                      <strong>{p.name}</strong> <span className="tag">{p.kind}</span>{" "}
                      <span className="tag">{p.locality}</span>
                      <div className="meta">
                        <code>{p.base_url}</code> · model: <code>{p.default_model}</code> · key:{" "}
                        {p.has_api_key ? p.api_key_masked : "none"}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn-danger"
                      onClick={() => void handleDeleteProvider(p.id)}
                    >
                      Remove
                    </button>
                  </li>
                ))}
              </ul>
            </section>

            <section className="card full">
              <div className="card-header-row">
                <h2>Security, Devices &amp; Daily Vulnerability Monitor</h2>
                <button type="button" onClick={() => void handleRunScan()}>
                  Run Security Scan
                </button>
              </div>
              {security ? (
                <div className="stack">
                  <dl className="kv">
                    <dt>At-Rest Encryption</dt>
                    <dd>{security.pq_key_encapsulation}</dd>
                    <dt>In-Transit PQ Layer</dt>
                    <dd>
                      {security.pq_transport_suite} (
                      {security.pq_transport_required ? "Enforced (426 on plaintext)" : "Optional"} ·{" "}
                      {security.active_pq_sessions} active sessions)
                    </dd>
                    <dt>Server Identity Fingerprint (ML-DSA-65 + Ed25519)</dt>
                    <dd>
                      <code>{security.server_identity_fingerprint_blake3.slice(0, 32)}…</code>
                    </dd>
                    <dt>Vault Persistence</dt>
                    <dd>{security.vault_mode}</dd>
                    <dt>Device Auth</dt>
                    <dd>
                      {security.strict_device_auth ? "Strict Bearer + Tailscale" : "Dev Mode"} (
                      {security.active_devices} active / {devices.length} total devices)
                    </dd>
                    <dt>Last Dependency Scan</dt>
                    <dd>
                      {security.latest_vuln_scan
                        ? `${security.latest_vuln_scan.components_checked} components · ${security.latest_vuln_scan.findings.length} advisories (${new Date(security.latest_vuln_scan.scanned_at).toLocaleString()})`
                        : "Not run yet"}
                    </dd>
                    <dt>Vault Fingerprint (BLAKE3)</dt>
                    <dd>
                      <code>{security.public_key_fingerprint_blake3.slice(0, 32)}…</code>
                    </dd>
                  </dl>

                  {security.host_binaries.length > 0 && (
                    <div>
                      <h3>Monitored Host Binaries (CVE Inventory)</h3>
                      <ul className="tool-list">
                        {security.host_binaries.map((bin) => (
                          <li key={bin.name}>
                            <code>{bin.name}</code>{" "}
                            <span className="tag">
                              {bin.installed ? (bin.version ?? "installed") : "not installed"}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {security.provider_security_findings.length > 0 && (
                    <div>
                      <h3>LLM Endpoint Security Audits</h3>
                      <ul className="list">
                        {security.provider_security_findings.map((f, idx) => (
                          <li key={`${f.check_id}-${idx}`} className="row">
                            <div>
                              <span className={`tag sev-${f.severity}`}>
                                {f.severity.toUpperCase()}
                              </span>{" "}
                              <strong>{f.check_id}</strong> ({f.provider_name}): {f.message}
                              <div className="meta">{f.remediation}</div>
                            </div>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              ) : (
                <p className="muted">Waiting for server security telemetry…</p>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
