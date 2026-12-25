import { useEffect, useState } from "react";
import { hubApi } from "./api/client";
import { offlineSyncStore } from "./sync/offlineStore";
import type {
  FeatureFlagItem,
  ModuleId,
  PermissionLevel,
  SecurityStatus,
  SessionPolicy,
  ToolDefinition,
} from "./types/hub";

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
  const [modules, setModules] = useState<FeatureFlagItem[]>([]);
  const [retentionNote, setRetentionNote] = useState("");
  const [policy, setPolicy] = useState<SessionPolicy | null>(null);
  const [tools, setTools] = useState<ToolDefinition[]>([]);
  const [security, setSecurity] = useState<SecurityStatus | null>(null);
  const [cursor, setCursor] = useState<number>(() => offlineSyncStore.getCursor());
  const [error, setError] = useState<string | null>(null);

  async function refreshAll() {
    try {
      setError(null);
      const [feat, pol, visTools, sec] = await Promise.all([
        hubApi.getFeatures(),
        hubApi.getLlmPolicy(),
        hubApi.listVisibleTools(),
        hubApi.getSecurityStatus(),
      ]);
      setModules(feat.modules);
      setRetentionNote(feat.artifact_retention_policy);
      setPolicy(pol);
      setTools(visTools);
      setSecurity(sec);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unable to connect to MiLife server");
    }
  }

  useEffect(() => {
    void refreshAll();
  }, []);

  async function toggleModule(module: ModuleId, enabled: boolean) {
    try {
      const updated = await hubApi.updateFeature(module, enabled);
      setModules(updated.modules);
      const visTools = await hubApi.listVisibleTools();
      setTools(visTools);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update feature");
    }
  }

  async function updatePolicy(patch: Partial<SessionPolicy>) {
    try {
      const updated = await hubApi.updateLlmPolicy(patch);
      setPolicy(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to update LLM policy");
    }
  }

  async function runDeltaSync() {
    try {
      const batch = await hubApi.fetchSyncChanges(cursor);
      setCursor(offlineSyncStore.applyBatch(batch));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Delta sync failed");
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
          <span className="badge">Sync Cursor: #{cursor}</span>
          <button type="button" onClick={() => void runDeltaSync()}>
            Delta Sync
          </button>
        </div>
      </header>

      {error && <div className="banner-error">{error}</div>}

      <main className="grid">
        <section className="card">
          <h2>Feature Modules &amp; LLM Isolation</h2>
          <p className="muted">{retentionNote || "Toggle modules on/off without losing stored data."}</p>
          <ul className="list">
            {modules.map((item) => (
              <li key={item.module} className="row">
                <div>
                  <strong>{item.display_name}</strong>
                  <div className="meta">
                    {item.enabled ? "Active · Visible to LLM/RAG" : "Disabled · Artifacts preserved, LLM blocked"}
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
                <strong>{policy.tainted ? "TAINTED (untrusted external input)" : "Clean"}</strong> ·
                Bulk Confirm Threshold: <strong>{policy.bulk_threshold} items</strong>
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
          <h2>Security &amp; Cryptography Status</h2>
          {security ? (
            <dl className="kv">
              <dt>At-Rest Encryption</dt>
              <dd>{security.pq_key_encapsulation}</dd>
              <dt>Transport</dt>
              <dd>{security.transport_recommendation}</dd>
              <dt>Soft-Delete &amp; Versioning</dt>
              <dd>{security.soft_delete_and_versioning ? "Enabled across mutable modules" : "Off"}</dd>
              <dt>Daily Vulnerability Monitor</dt>
              <dd>{security.daily_vuln_monitor_enabled ? "Enabled (OSV / RustSec / GHSA)" : "Disabled"}</dd>
              <dt>Vault Public Key Fingerprint (BLAKE3)</dt>
              <dd>
                <code>{security.public_key_fingerprint_blake3.slice(0, 32)}…</code>
              </dd>
            </dl>
          ) : (
            <p className="muted">Waiting for server security telemetry…</p>
          )}
        </section>
      </main>
    </div>
  );
}
