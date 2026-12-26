import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { CalendarEventData, StoredRecord } from "../types/hub";

interface CalendarPanelProps {
  onError: (msg: string | null) => void;
}

export function CalendarPanel({ onError }: CalendarPanelProps) {
  const [events, setEvents] = useState<StoredRecord<CalendarEventData>[]>([]);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [startLocal, setStartLocal] = useState("");
  const [endLocal, setEndLocal] = useState("");
  const [location, setLocation] = useState("");
  const [rrule, setRrule] = useState("");

  async function loadEvents() {
    try {
      setEvents(await hubApi.listCalendarEvents());
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load calendar");
    }
  }

  useEffect(() => {
    void loadEvents();
  }, []);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    try {
      onError(null);
      const startIso = new Date(startLocal).toISOString();
      const endIso = new Date(endLocal || startLocal).toISOString();
      await hubApi.createCalendarEvent({
        title,
        description,
        start_at: startIso,
        end_at: endIso,
        location: location.trim() || undefined,
        rrule: rrule.trim() || undefined,
      });
      setTitle("");
      setDescription("");
      setLocation("");
      setRrule("");
      await loadEvents();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Failed to create event");
    }
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>New Calendar Event</h2>
        <form className="stack" onSubmit={(e) => void handleAdd(e)}>
          <input
            type="text"
            placeholder="Event title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
          />
          <input
            type="datetime-local"
            value={startLocal}
            onChange={(e) => setStartLocal(e.target.value)}
            required
          />
          <input
            type="datetime-local"
            value={endLocal}
            onChange={(e) => setEndLocal(e.target.value)}
            required
          />
          <input
            type="text"
            placeholder="Location (optional)"
            value={location}
            onChange={(e) => setLocation(e.target.value)}
          />
          <input
            type="text"
            placeholder="Recurrence RRULE (e.g. FREQ=WEEKLY;BYDAY=MO)"
            value={rrule}
            onChange={(e) => setRrule(e.target.value)}
          />
          <textarea
            rows={3}
            placeholder="Description"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
          <button type="submit">Add Event</button>
        </form>
      </section>

      <section className="card">
        <div className="card-header-row">
          <h2>Upcoming Events ({events.length})</h2>
          <a className="badge" href="/api/v1/calendar/export.ics" download="milife.ics">
            Export .ics
          </a>
        </div>
        <ul className="list">
          {events.map((ev) => (
            <li key={ev.id} className="row column-row">
              <div className="row-top">
                <div>
                  <strong>{ev.data.title}</strong>
                  {ev.data.rrule && <span className="tag">{ev.data.rrule}</span>}
                </div>
                <button
                  type="button"
                  className="btn-danger"
                  onClick={() => void hubApi.deleteCalendarEvent(ev.id).then(loadEvents)}
                >
                  Trash
                </button>
              </div>
              <div className="meta">
                {new Date(ev.data.start_at).toLocaleString()} →{" "}
                {new Date(ev.data.end_at).toLocaleString()}
                {ev.data.location ? ` · ${ev.data.location}` : ""}
              </div>
              {ev.data.description && <p className="body-preview">{ev.data.description}</p>}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
