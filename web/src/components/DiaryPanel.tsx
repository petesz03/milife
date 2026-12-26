import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { DiaryEventKind, DiaryRecord } from "../types/hub";

interface DiaryPanelProps {
  onError: (msg: string | null) => void;
}

export function DiaryPanel({ onError }: DiaryPanelProps) {
  const [entries, setEntries] = useState<DiaryRecord[]>([]);
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [eventKind, setEventKind] = useState<DiaryEventKind>("journal");
  const [mood, setMood] = useState("");

  async function loadDiary() {
    try {
      setEntries(await hubApi.listDiary());
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load diary");
    }
  }

  useEffect(() => {
    void loadDiary();
  }, []);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      await hubApi.createDiary({
        title,
        body_markdown: body,
        event_kind: eventKind,
        mood: mood.trim() || undefined,
      });
      setTitle("");
      setBody("");
      setMood("");
      await loadDiary();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to save diary entry");
    }
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>Log Diary / Life Event</h2>
        <p className="muted">Append-preferred timeline. Entries older than 24h are marked historical (LLM edits require confirmation).</p>
        <form className="stack" onSubmit={(e) => void handleAdd(e)}>
          <input
            type="text"
            placeholder="Entry title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
          />
          <select value={eventKind} onChange={(e) => setEventKind(e.target.value as DiaryEventKind)}>
            <option value="journal">Journal</option>
            <option value="life_event">Life Event</option>
            <option value="milestone">Milestone</option>
            <option value="log">Quick Log</option>
          </select>
          <input
            type="text"
            placeholder="Mood (optional, e.g. calm, energized)"
            value={mood}
            onChange={(e) => setMood(e.target.value)}
          />
          <textarea
            rows={5}
            placeholder="What happened today?"
            value={body}
            onChange={(e) => setBody(e.target.value)}
          />
          <button type="submit">Append Entry</button>
        </form>
      </section>

      <section className="card">
        <h2>Timeline ({entries.length})</h2>
        <ul className="list">
          {entries.map((entry) => (
            <li key={entry.id} className="row column-row">
              <div className="row-top">
                <div>
                  <strong>{entry.data.title}</strong>{" "}
                  <span className="tag">{entry.data.event_kind}</span>
                  {entry.data.mood && <span className="tag">{entry.data.mood}</span>}
                  {entry.is_historical && <span className="tag sev-medium">Historical</span>}
                </div>
                <button
                  type="button"
                  className="btn-danger"
                  onClick={() => void hubApi.deleteDiary(entry.id).then(loadDiary)}
                >
                  Trash
                </button>
              </div>
              <div className="meta">{new Date(entry.data.event_time).toLocaleString()}</div>
              <p className="body-preview">{entry.data.body_markdown}</p>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
