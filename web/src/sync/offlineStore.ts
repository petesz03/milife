import type { SyncBatch } from "../types/hub";

const CURSOR_STORAGE_KEY = "milife.sync.cursor";

/**
 * Lightweight offline delta-sync cursor manager.
 * Phase 1 upgrades record storage to IndexedDB / OPFS for full offline reading.
 */
export const offlineSyncStore = {
  getCursor(): number {
    const raw = window.localStorage.getItem(CURSOR_STORAGE_KEY);
    const parsed = raw ? Number.parseInt(raw, 10) : 0;
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
  },

  applyBatch(batch: SyncBatch): number {
    const current = this.getCursor();
    const next = Math.max(current, batch.next_cursor);
    window.localStorage.setItem(CURSOR_STORAGE_KEY, String(next));
    return next;
  },
};
