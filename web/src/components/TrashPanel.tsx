import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { TrashItem } from "../types/hub";

interface TrashPanelProps {
  onError: (msg: string | null) => void;
}

export function TrashPanel({ onError }: TrashPanelProps) {
  const [items, setItems] = useState<TrashItem[]>([]);

  async function loadTrash() {
    try {
      setItems(await hubApi.listTrash());
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load trash");
    }
  }

  useEffect(() => {
    void loadTrash();
  }, []);

  async function handleRestore(id: string) {
    try {
      onError(null);
      await hubApi.restoreRecord(id);
      await loadTrash();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to restore record");
    }
  }

  return (
    <section className="card full">
      <h2>Soft-Deleted Trash ({items.length})</h2>
      <p className="muted">
        Every deleted item keeps its encrypted pre-delete snapshot for 1-click recovery.
      </p>
      {items.length === 0 ? (
        <p className="muted">Trash is empty.</p>
      ) : (
        <ul className="list">
          {items.map((item) => (
            <li key={item.id} className="row">
              <div>
                <strong>
                  {String(
                    item.latest_preview?.title ?? item.latest_preview?.name ?? item.entity_type,
                  )}
                </strong>{" "}
                <span className="tag">{item.module}</span>{" "}
                <span className="tag">{item.entity_type}</span>
                <div className="meta">Deleted {new Date(item.deleted_at).toLocaleString()}</div>
              </div>
              <button type="button" onClick={() => void handleRestore(item.id)}>
                Restore
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
