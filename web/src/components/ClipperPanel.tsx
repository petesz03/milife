import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { StoredRecord, WebClipData } from "../types/hub";

interface ClipperPanelProps {
  onError: (msg: string | null) => void;
}

export function ClipperPanel({ onError }: ClipperPanelProps) {
  const [clips, setClips] = useState<StoredRecord<WebClipData>[]>([]);
  const [url, setUrl] = useState("");
  const [title, setTitle] = useState("");
  const [rawHtml, setRawHtml] = useState("");

  async function loadClips() {
    try {
      setClips(await hubApi.listClips());
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load clips");
    }
  }

  useEffect(() => {
    void loadClips();
  }, []);

  async function handleClip(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      await hubApi.createClip({
        url,
        title: title.trim() || undefined,
        raw_html: rawHtml.trim() || undefined,
      });
      setUrl("");
      setTitle("");
      setRawHtml("");
      await loadClips();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Clip failed");
    }
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>SSRF-Hardened Web Clipper</h2>
        <p className="muted">
          Blocks loopback, LAN, metadata, and Tailscale IPs. Strips scripts &amp; trackers into clean Markdown and marks clips as untrusted for LLM taint protection.
        </p>
        <form className="stack" onSubmit={(e) => void handleClip(e)}>
          <input
            type="url"
            placeholder="https://example.com/article"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            required
          />
          <input
            type="text"
            placeholder="Custom title (optional)"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
          />
          <textarea
            rows={4}
            placeholder="Optional raw HTML to sanitize offline (leave empty to fetch URL server-side)"
            value={rawHtml}
            onChange={(e) => setRawHtml(e.target.value)}
          />
          <button type="submit">Clip &amp; Sanitize</button>
        </form>
      </section>

      <section className="card">
        <h2>Archived Articles ({clips.length})</h2>
        <ul className="list">
          {clips.map((c) => (
            <li key={c.id} className="row column-row">
              <div className="row-top">
                <div>
                  <strong>{c.data.title}</strong>{" "}
                  {c.data.untrusted_external && <span className="tag sev-medium">Untrusted External</span>}
                </div>
                <button
                  type="button"
                  className="btn-danger"
                  onClick={() => void hubApi.deleteClip(c.id).then(loadClips)}
                >
                  Trash
                </button>
              </div>
              <div className="meta">
                <code>{c.data.source_url}</code>
              </div>
              <pre className="clip-preview">{c.data.sanitized_markdown.slice(0, 400)}</pre>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
