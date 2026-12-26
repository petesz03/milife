import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type {
  AuditEventView,
  ChatSessionDetail,
  ChatSessionView,
  PermissionLevel,
  ProviderConfig,
  SearchResponse,
} from "../types/hub";

interface ChatPanelProps {
  providers: ProviderConfig[];
  onError: (msg: string | null) => void;
}

const LEVELS: { value: PermissionLevel; label: string }[] = [
  { value: "read_only", label: "Read Only" },
  { value: "stage_drafts", label: "Stage Drafts" },
  { value: "reversible_writes", label: "Reversible Writes" },
];

export function ChatPanel({ providers, onError }: ChatPanelProps) {
  const [sessions, setSessions] = useState<ChatSessionView[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ChatSessionDetail | null>(null);
  const [input, setInput] = useState("");
  const [selectedProvider, setSelectedProvider] = useState<string>("");
  const [searchQuery, setSearchQuery] = useState("");
  const [searchResult, setSearchResult] = useState<SearchResponse | null>(null);
  const [auditEvents, setAuditEvents] = useState<AuditEventView[]>([]);

  async function loadSessions(selectId?: string) {
    try {
      const [list, audit] = await Promise.all([hubApi.listChatSessions(), hubApi.listAuditLog()]);
      setSessions(list);
      setAuditEvents(audit);
      const nextId = selectId ?? activeId ?? list[0]?.session_id ?? null;
      setActiveId(nextId);
      if (nextId) {
        setDetail(await hubApi.getChatSession(nextId));
      } else {
        setDetail(null);
      }
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load chat sessions");
    }
  }

  useEffect(() => {
    void loadSessions();
  }, []);

  async function handleNewSession() {
    try {
      onError(null);
      const created = await hubApi.createChatSession({ title: `Chat ${sessions.length + 1}` });
      await loadSessions(created.session_id);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to create session");
    }
  }

  async function handleDeleteSession(id: string) {
    try {
      await hubApi.deleteChatSession(id);
      const remaining = sessions.filter((s) => s.session_id !== id);
      await loadSessions(remaining[0]?.session_id);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to delete session");
    }
  }

  async function handleUpdateSession(patch: {
    permission_level?: PermissionLevel;
    require_confirmation_for_all_tools?: boolean;
  }) {
    if (!activeId) return;
    try {
      await hubApi.updateChatSession(activeId, patch);
      setDetail(await hubApi.getChatSession(activeId));
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to update session controls");
    }
  }

  async function handleSend(e: React.FormEvent) {
    e.preventDefault();
    if (!input.trim()) return;
    try {
      onError(null);
      let sid = activeId;
      if (!sid) {
        const created = await hubApi.createChatSession({ title: input.trim().slice(0, 32) });
        sid = created.session_id;
        setActiveId(sid);
      }
      await hubApi.sendChatMessage(sid, {
        content: input.trim(),
        provider_id: selectedProvider || undefined,
        use_rag: true,
      });
      setInput("");
      await loadSessions(sid);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to send message");
    }
  }

  async function handleConfirm(tokenId: string, approve: boolean) {
    try {
      onError(null);
      if (approve) {
        await hubApi.approveConfirmation(tokenId);
      } else {
        await hubApi.rejectConfirmation(tokenId);
      }
      if (activeId) {
        await loadSessions(activeId);
      }
    } catch (e) {
      onError(e instanceof Error ? e.message : "Confirmation action failed");
    }
  }

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    try {
      onError(null);
      setSearchResult(await hubApi.search(searchQuery.trim()));
    } catch (err) {
      onError(err instanceof Error ? err.message : "Search failed");
    }
  }

  const enabledProviders = providers.filter((p) => p.enabled);

  return (
    <div className="stack">
      <section className="card full">
        <h2>Unified Encrypted Search &amp; Local RAG</h2>
        <p className="muted">
          Searches only enabled modules in memory (zero plaintext index on disk). Disabled modules remain hidden.
        </p>
        <form className="search-row" onSubmit={(e) => void handleSearch(e)}>
          <input
            type="text"
            placeholder="Search across Notes, Diary, Calendar, Tasks, Web Clips, Voice Memos…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          <button type="submit">Search</button>
        </form>
        {searchResult && (
          <div className="stack" style={{ marginTop: "0.75rem" }}>
            <div className="meta">
              {searchResult.hits.length} hit(s) · Searched: {searchResult.searched_modules.join(", ") || "none"}
              {searchResult.excluded_disabled_modules.length > 0
                ? ` · Excluded (disabled): ${searchResult.excluded_disabled_modules.join(", ")}`
                : ""}
            </div>
            <ul className="list">
              {searchResult.hits.map((h) => (
                <li key={`${h.record_id}-${h.version}`} className="row column-row">
                  <div>
                    <strong>{h.title}</strong> <span className="tag">{h.module}</span>{" "}
                    <span className="tag">v{h.version}</span>
                    {h.untrusted_external && <span className="tag sev-medium">Untrusted External</span>}
                  </div>
                  <div className="meta">{h.snippet}</div>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      <div className="chat-layout">
        <section className="card">
          <div className="card-header-row">
            <h2>Sessions</h2>
            <button type="button" onClick={() => void handleNewSession()}>
              + New
            </button>
          </div>
          <ul className="list">
            {sessions.map((s) => (
              <li key={s.session_id} className="row">
                <button
                  type="button"
                  className={activeId === s.session_id ? "pill active" : "pill"}
                  style={{ flex: 1 }}
                  onClick={() => void loadSessions(s.session_id)}
                >
                  <strong>{s.title}</strong>
                  <span>
                    {s.permission_level} {s.tainted ? "· TAINTED" : ""}
                  </span>
                </button>
                <button
                  type="button"
                  className="btn-danger"
                  onClick={() => void handleDeleteSession(s.session_id)}
                >
                  ×
                </button>
              </li>
            ))}
          </ul>
        </section>

        <section className="card">
          <h2>Unified LLM Chat &amp; Tool Delegation</h2>
          {detail && (
            <div className="session-controls">
              <div className="header-actions" style={{ flexWrap: "wrap" }}>
                {LEVELS.map((lvl) => (
                  <button
                    key={lvl.value}
                    type="button"
                    className={detail.session.permission_level === lvl.value ? "tab active" : "tab"}
                    onClick={() => void handleUpdateSession({ permission_level: lvl.value })}
                  >
                    {lvl.label}
                  </button>
                ))}
                <label className="toggle">
                  <input
                    type="checkbox"
                    checked={detail.session.require_confirmation_for_all_tools}
                    onChange={(e) =>
                      void handleUpdateSession({
                        require_confirmation_for_all_tools: e.target.checked,
                      })
                    }
                  />
                  <span>Confirm EVERY tool call</span>
                </label>
                {detail.session.tainted && (
                  <span className="tag sev-high">TAINTED (external input read — writes confirm)</span>
                )}
              </div>
            </div>
          )}

          {detail && detail.pending_confirmations.length > 0 && (
            <div className="stack" style={{ marginBottom: "1rem" }}>
              {detail.pending_confirmations.map((card) => (
                <div key={card.token_id} className="confirm-card">
                  <div className="row-top">
                    <div>
                      <span className="tag sev-high">CONFIRMATION REQUIRED</span>{" "}
                      <strong>{card.tool_name}</strong> <span className="tag">{card.module}</span>{" "}
                      <span className="tag">{card.risk_tier}</span>
                    </div>
                  </div>
                  <div className="meta">{card.reason}</div>
                  <pre className="clip-preview">{JSON.stringify(card.args_preview, null, 2)}</pre>
                  <div className="header-actions">
                    <button type="button" onClick={() => void handleConfirm(card.token_id, true)}>
                      Approve Once
                    </button>
                    <button
                      type="button"
                      className="btn-danger"
                      onClick={() => void handleConfirm(card.token_id, false)}
                    >
                      Reject
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="chat-transcript">
            {detail && detail.messages.length > 0 ? (
              detail.messages.map((m) => (
                <div key={m.message_id} className={`chat-bubble role-${m.role}`}>
                  <div className="meta">
                    <strong>{m.role.toUpperCase()}</strong> ·{" "}
                    {new Date(m.created_at).toLocaleTimeString()}
                  </div>
                  <p className="body-preview">{m.content}</p>
                  {m.citations.length > 0 && (
                    <div className="meta" style={{ marginTop: "0.35rem" }}>
                      Citations:{" "}
                      {m.citations.map((c) => (
                        <span key={c.record_id} className="tag">
                          {c.module}: {c.title} (v{c.version})
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              ))
            ) : (
              <p className="muted">
                Ask anything across enabled modules, or delegate directly with{" "}
                <code>/note Title | Body</code>, <code>/task Title</code>,{" "}
                <code>/diary Title | Body</code>, or <code>/search query</code>.
              </p>
            )}
          </div>

          <form className="stack" onSubmit={(e) => void handleSend(e)} style={{ marginTop: "0.85rem" }}>
            <select
              value={selectedProvider}
              onChange={(e) => setSelectedProvider(e.target.value)}
            >
              <option value="">Local RAG + Tool Delegation (no external model call)</option>
              {enabledProviders.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.kind} · {p.default_model})
                </option>
              ))}
            </select>
            <div className="search-row">
              <input
                type="text"
                placeholder="Ask MiLife or run /note, /task, /diary, /search…"
                value={input}
                onChange={(e) => setInput(e.target.value)}
              />
              <button type="submit">Send</button>
            </div>
          </form>
        </section>
      </div>

      {auditEvents.length > 0 && (
        <section className="card full">
          <h3>Recent LLM &amp; MCP Audit Log ({auditEvents.length})</h3>
          <ul className="list">
            {auditEvents.slice(0, 10).map((ev) => (
              <li key={ev.event_id} className="row">
                <div>
                  <span className={`tag ${ev.outcome === "denied" ? "sev-high" : "sev-info"}`}>
                    {ev.outcome.toUpperCase()}
                  </span>{" "}
                  <code>{ev.action}</code> — {ev.detail}
                </div>
                <span className="meta">{new Date(ev.timestamp).toLocaleTimeString()}</span>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
