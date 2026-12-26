import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { NoteData, StoredRecord, VersionEntry } from "../types/hub";

interface NotesPanelProps {
  onError: (msg: string | null) => void;
}

export function NotesPanel({ onError }: NotesPanelProps) {
  const [notes, setNotes] = useState<StoredRecord<NoteData>[]>([]);
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [tagsRaw, setTagsRaw] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingVersion, setEditingVersion] = useState<number | undefined>(undefined);
  const [versionsFor, setVersionsFor] = useState<string | null>(null);
  const [versions, setVersions] = useState<VersionEntry[]>([]);

  async function loadNotes() {
    try {
      setNotes(await hubApi.listNotes());
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load notes");
    }
  }

  useEffect(() => {
    void loadNotes();
  }, []);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      const tags = tagsRaw
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      if (editingId) {
        await hubApi.updateNote(editingId, {
          title,
          body_markdown: body,
          tags,
          expected_version: editingVersion,
        });
      } else {
        await hubApi.createNote({ title, body_markdown: body, tags });
      }
      setTitle("");
      setBody("");
      setTagsRaw("");
      setEditingId(null);
      setEditingVersion(undefined);
      await loadNotes();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to save note");
    }
  }

  function startEdit(note: StoredRecord<NoteData>) {
    setEditingId(note.id);
    setEditingVersion(note.version);
    setTitle(note.data.title);
    setBody(note.data.body_markdown);
    setTagsRaw(note.data.tags.join(", "));
  }

  async function openHistory(recordId: string) {
    try {
      setVersionsFor(recordId);
      setVersions(await hubApi.listVersions(recordId));
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load version history");
    }
  }

  async function handleRollback(recordId: string, versionNumber: number) {
    try {
      await hubApi.rollbackRecord(recordId, versionNumber);
      setVersionsFor(null);
      await loadNotes();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Rollback failed");
    }
  }

  async function handleDelete(id: string) {
    try {
      await hubApi.deleteNote(id);
      await loadNotes();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to soft-delete note");
    }
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>{editingId ? "Edit Note (Versioned)" : "New Encrypted Note"}</h2>
        <p className="muted">Supports Markdown and <code>[[Backlinks]]</code>. Every edit snapshots the previous version.</p>
        <form className="stack" onSubmit={(e) => void handleSave(e)}>
          <input
            type="text"
            placeholder="Note title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
          />
          <textarea
            rows={6}
            placeholder="Write Markdown… Link related notes with [[Note Name]]"
            value={body}
            onChange={(e) => setBody(e.target.value)}
          />
          <input
            type="text"
            placeholder="Tags (comma-separated)"
            value={tagsRaw}
            onChange={(e) => setTagsRaw(e.target.value)}
          />
          <div className="header-actions">
            <button type="submit">{editingId ? "Save New Version" : "Create Note"}</button>
            {editingId && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  setEditingId(null);
                  setEditingVersion(undefined);
                  setTitle("");
                  setBody("");
                  setTagsRaw("");
                }}
              >
                Cancel
              </button>
            )}
          </div>
        </form>
      </section>

      <section className="card">
        <h2>Notes ({notes.length})</h2>
        <ul className="list">
          {notes.map((n) => (
            <li key={n.id} className="row column-row">
              <div className="row-top">
                <div>
                  <strong>{n.data.title}</strong> <span className="tag">v{n.version}</span>
                  {n.data.tags.map((t) => (
                    <span key={t} className="tag">
                      #{t}
                    </span>
                  ))}
                </div>
                <div className="header-actions">
                  <button type="button" className="btn-secondary" onClick={() => startEdit(n)}>
                    Edit
                  </button>
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => void openHistory(n.id)}
                  >
                    History
                  </button>
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => void handleDelete(n.id)}
                  >
                    Trash
                  </button>
                </div>
              </div>
              <p className="body-preview">{n.data.body_markdown}</p>
              {n.data.backlinks.length > 0 && (
                <div className="meta">
                  Backlinks:{" "}
                  {n.data.backlinks.map((b) => (
                    <span key={b} className="tag">
                      [[{b}]]
                    </span>
                  ))}
                </div>
              )}
            </li>
          ))}
        </ul>

        {versionsFor && (
          <div className="history-box">
            <div className="card-header-row">
              <h3>Version History</h3>
              <button type="button" className="btn-secondary" onClick={() => setVersionsFor(null)}>
                Close
              </button>
            </div>
            {versions.length === 0 ? (
              <p className="muted">No previous snapshots yet.</p>
            ) : (
              <ul className="list">
                {versions.map((v) => (
                  <li key={v.version_id} className="row">
                    <div>
                      <strong>v{v.version_number}</strong> ·{" "}
                      {String(v.payload_preview.title ?? "Snapshot")}
                      <div className="meta">{new Date(v.created_at).toLocaleString()}</div>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleRollback(v.record_id, v.version_number)}
                    >
                      Rollback
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
