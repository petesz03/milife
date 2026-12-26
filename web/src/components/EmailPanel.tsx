import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { EmailMessageData, EmailStatusResponse, StoredRecord } from "../types/hub";

interface EmailPanelProps {
  onError: (msg: string | null) => void;
}

export function EmailPanel({ onError }: EmailPanelProps) {
  const [status, setStatus] = useState<EmailStatusResponse | null>(null);
  const [messages, setMessages] = useState<StoredRecord<EmailMessageData>[]>([]);
  const [emailAddr, setEmailAddr] = useState("");
  const [clientId, setClientId] = useState("");
  const [redirectUri, setRedirectUri] = useState(
    `${window.location.origin}/api/v1/email/oauth/callback`,
  );
  const [authUrl, setAuthUrl] = useState<string | null>(null);

  const [draftTo, setDraftTo] = useState("");
  const [draftSubject, setDraftSubject] = useState("");
  const [draftBody, setDraftBody] = useState("");

  async function loadAll() {
    try {
      const [st, msgs] = await Promise.all([hubApi.getEmailStatus(), hubApi.listEmailMessages()]);
      setStatus(st);
      setMessages(msgs);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Enable Email (Gmail OAuth) in Settings first");
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function handleStartOAuth(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      const res = await hubApi.startGmailOAuth({
        email_address: emailAddr,
        client_id: clientId,
        redirect_uri: redirectUri,
      });
      setAuthUrl(res.authorization_url);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to initiate Gmail OAuth PKCE");
    }
  }

  async function handleCreateDraft(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      await hubApi.createEmailDraft({
        to: draftTo
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        subject: draftSubject,
        body_markdown: draftBody,
      });
      setDraftTo("");
      setDraftSubject("");
      setDraftBody("");
      await loadAll();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to save draft");
    }
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>Gmail OAuth2 (PKCE S256)</h2>
        <p className="muted">
          Tokens are sealed in the Hybrid PQ vault. Every synced email is marked untrusted so LLM reads taint the session and sends always require human confirmation.
        </p>
        {status && (
          <div className="meta" style={{ marginBottom: "0.75rem" }}>
            Status: <strong>{status.connected ? `Connected (${status.email_address})` : "Not connected"}</strong>{" "}
            · History Cursor: <code>{status.last_history_id ?? "none"}</code> · Cached:{" "}
            <strong>{status.cached_messages}</strong>
          </div>
        )}
        <form className="stack" onSubmit={(e) => void handleStartOAuth(e)}>
          <input
            type="text"
            placeholder="Gmail address (you@gmail.com)"
            value={emailAddr}
            onChange={(e) => setEmailAddr(e.target.value)}
            required
          />
          <input
            type="text"
            placeholder="Google OAuth2 Client ID"
            value={clientId}
            onChange={(e) => setClientId(e.target.value)}
            required
          />
          <input
            type="url"
            placeholder="OAuth Redirect URI"
            value={redirectUri}
            onChange={(e) => setRedirectUri(e.target.value)}
            required
          />
          <button type="submit">Generate PKCE Consent Link</button>
        </form>
        {authUrl && (
          <div style={{ marginTop: "0.75rem" }}>
            <a className="badge" href={authUrl} target="_blank" rel="noreferrer">
              Open Google OAuth Consent →
            </a>
          </div>
        )}

        <h3 style={{ marginTop: "1.25rem" }}>Stage Encrypted Draft</h3>
        <form className="stack" onSubmit={(e) => void handleCreateDraft(e)}>
          <input
            type="text"
            placeholder="To (comma-separated emails)"
            value={draftTo}
            onChange={(e) => setDraftTo(e.target.value)}
            required
          />
          <input
            type="text"
            placeholder="Subject"
            value={draftSubject}
            onChange={(e) => setDraftSubject(e.target.value)}
            required
          />
          <textarea
            rows={4}
            placeholder="Draft body…"
            value={draftBody}
            onChange={(e) => setDraftBody(e.target.value)}
          />
          <button type="submit">Save Draft</button>
        </form>
      </section>

      <section className="card">
        <h2>Cached Inbox &amp; Drafts ({messages.length})</h2>
        <ul className="list">
          {messages.map((m) => (
            <li key={m.id} className="row column-row">
              <div className="row-top">
                <div>
                  <strong>{m.data.subject}</strong>{" "}
                  {m.data.is_draft ? (
                    <span className="tag sev-info">DRAFT</span>
                  ) : (
                    <span className="tag sev-medium">Untrusted External</span>
                  )}
                </div>
              </div>
              <div className="meta">
                From: {m.data.from} · {new Date(m.data.received_at).toLocaleString()}
              </div>
              <p className="body-preview">{m.data.body_markdown}</p>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
