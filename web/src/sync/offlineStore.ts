import type { SyncBatch, SyncChange } from "../types/hub";

const DB_NAME = "milife_offline_v1";
const DB_VERSION = 1;
const STORE_RECORDS = "records";
const STORE_META = "meta";
const CURSOR_KEY = "sync_cursor";

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = window.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_RECORDS)) {
        db.createObjectStore(STORE_RECORDS, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_META)) {
        db.createObjectStore(STORE_META, { keyPath: "key" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB open failed"));
  });
}

export interface OfflineSyncSnapshot {
  cursor: number;
  cachedRecords: number;
}

/**
 * IndexedDB-backed offline delta-sync cache for the desktop web app.
 * Applies incremental updates and removes tombstoned records without refetching unchanged data.
 */
export const offlineSyncStore = {
  async getSnapshot(): Promise<OfflineSyncSnapshot> {
    if (typeof window.indexedDB === "undefined") {
      return { cursor: 0, cachedRecords: 0 };
    }
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction([STORE_META, STORE_RECORDS], "readonly");
      const cursorReq = tx.objectStore(STORE_META).get(CURSOR_KEY);
      const countReq = tx.objectStore(STORE_RECORDS).count();

      let cursor = 0;
      let cachedRecords = 0;

      cursorReq.onsuccess = () => {
        const val = (cursorReq.result as { key: string; value: number } | undefined)?.value;
        cursor = typeof val === "number" && Number.isFinite(val) ? val : 0;
      };
      countReq.onsuccess = () => {
        cachedRecords = countReq.result;
      };
      tx.oncomplete = () => resolve({ cursor, cachedRecords });
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB read failed"));
    });
  },

  async applyBatch(batch: SyncBatch): Promise<OfflineSyncSnapshot> {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction([STORE_META, STORE_RECORDS], "readwrite");
      const recStore = tx.objectStore(STORE_RECORDS);
      const metaStore = tx.objectStore(STORE_META);

      for (const change of batch.changes as SyncChange[]) {
        if (change.meta.deleted_at) {
          recStore.delete(change.meta.id);
        } else {
          recStore.put({
            id: change.meta.id,
            module: change.meta.module,
            entity_type: change.meta.entity_type,
            version: change.meta.version,
            change_seq: change.meta.change_seq,
            ciphertext_envelope: change.ciphertext_envelope,
            updated_at: change.meta.updated_at,
          });
        }
      }

      metaStore.put({ key: CURSOR_KEY, value: batch.next_cursor });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB write failed"));
    });

    return this.getSnapshot();
  },
};
