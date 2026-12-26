import { useEffect, useRef, useState } from "react";
import { hubApi } from "../api/client";
import type { VoiceMemoSummary } from "../types/hub";

interface VoicePanelProps {
  onError: (msg: string | null) => void;
}

export function VoicePanel({ onError }: VoicePanelProps) {
  const [memos, setMemos] = useState<VoiceMemoSummary[]>([]);
  const [title, setTitle] = useState("");
  const [transcript, setTranscript] = useState("");
  const [recording, setRecording] = useState(false);
  const [audioB64, setAudioB64] = useState<string | null>(null);
  const recorderRef = useRef<MediaRecorder | null>(null);
  const chunksRef = useRef<Blob[]>([]);

  async function loadMemos() {
    try {
      setMemos(await hubApi.listVoiceMemos());
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load voice memos");
    }
  }

  useEffect(() => {
    void loadMemos();
  }, []);

  async function toggleRecording() {
    if (recording) {
      recorderRef.current?.stop();
      setRecording(false);
      return;
    }
    try {
      onError(null);
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const recorder = new MediaRecorder(stream);
      chunksRef.current = [];
      recorder.ondataavailable = (ev) => {
        if (ev.data.size > 0) chunksRef.current.push(ev.data);
      };
      recorder.onstop = () => {
        const blob = new Blob(chunksRef.current, { type: "audio/webm" });
        const reader = new FileReader();
        reader.onloadend = () => {
          const dataUrl = String(reader.result ?? "");
          const comma = dataUrl.indexOf(",");
          setAudioB64(comma >= 0 ? dataUrl.slice(comma + 1) : null);
        };
        reader.readAsDataURL(blob);
        for (const track of stream.getTracks()) track.stop();
      };
      recorder.start();
      recorderRef.current = recorder;
      setRecording(true);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Microphone permission denied or unavailable");
    }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      await hubApi.createVoiceMemo({
        title,
        transcript,
        audio_b64: audioB64 ?? undefined,
      });
      setTitle("");
      setTranscript("");
      setAudioB64(null);
      await loadMemos();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to save voice memo");
    }
  }

  async function handleTriage(id: string, target: "note" | "diary" | "task") {
    try {
      onError(null);
      await hubApi.triageVoiceMemo(id, target);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Triage failed");
    }
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>Quick Voice Capture</h2>
        <p className="muted">
          Audio &amp; transcripts are PQ-encrypted at rest. Local Whisper CPU transcription runs through the bounded 1-slot compute queue.
        </p>
        <form className="stack" onSubmit={(e) => void handleSave(e)}>
          <input
            type="text"
            placeholder="Memo title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
          />
          <div className="header-actions">
            <button
              type="button"
              className={recording ? "btn-danger" : "btn-secondary"}
              onClick={() => void toggleRecording()}
            >
              {recording ? "Stop Recording" : "Record Microphone"}
            </button>
            {audioB64 && <span className="tag sev-info">Audio captured</span>}
          </div>
          <textarea
            rows={4}
            placeholder="Transcript / quick note (optional if recording audio)"
            value={transcript}
            onChange={(e) => setTranscript(e.target.value)}
          />
          <button type="submit">Save Encrypted Memo</button>
        </form>
      </section>

      <section className="card">
        <h2>Voice Memos ({memos.length})</h2>
        <ul className="list">
          {memos.map((m) => (
            <li key={m.id} className="row column-row">
              <div className="row-top">
                <div>
                  <strong>{m.title}</strong>{" "}
                  <span className="tag">{m.transcription_status}</span>
                  {m.has_audio && (
                    <span className="tag">{Math.round(m.audio_size_bytes / 1024)} KB audio</span>
                  )}
                </div>
                <button
                  type="button"
                  className="btn-danger"
                  onClick={() => void hubApi.deleteVoiceMemo(m.id).then(loadMemos)}
                >
                  Trash
                </button>
              </div>
              {m.transcript && <p className="body-preview">{m.transcript}</p>}
              <div className="header-actions">
                {m.has_audio && (
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => void hubApi.transcribeVoiceMemo(m.id).then(loadMemos)}
                  >
                    Transcribe (Whisper)
                  </button>
                )}
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => void handleTriage(m.id, "note")}
                >
                  → Note
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => void handleTriage(m.id, "diary")}
                >
                  → Diary
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => void handleTriage(m.id, "task")}
                >
                  → Task
                </button>
              </div>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
