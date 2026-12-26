import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { FileItemData, MediaItemData, StorageStatsResponse, StoredRecord } from "../types/hub";

interface FilesMediaPanelProps {
  onError: (msg: string | null) => void;
}

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => {
      const s = String(reader.result ?? "");
      const idx = s.indexOf(",");
      resolve(idx >= 0 ? s.slice(idx + 1) : s);
    };
    reader.onerror = () => reject(new Error("Failed to read file"));
    reader.readAsDataURL(file);
  });
}

export function FilesMediaPanel({ onError }: FilesMediaPanelProps) {
  const [files, setFiles] = useState<StoredRecord<FileItemData>[]>([]);
  const [media, setMedia] = useState<StoredRecord<MediaItemData>[]>([]);
  const [stats, setStats] = useState<StorageStatsResponse | null>(null);
  const [folder, setFolder] = useState("/");
  const [previewTier, setPreviewTier] = useState<"thumb_256" | "preview_1080">("thumb_256");

  async function loadAll() {
    try {
      const [f, m, s] = await Promise.all([
        hubApi.listFiles().catch(() => []),
        hubApi.listMedia().catch(() => []),
        hubApi.getStorageStats(),
      ]);
      setFiles(f);
      setMedia(m);
      setStats(s);
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load storage");
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      onError(null);
      const b64 = await fileToBase64(file);
      await hubApi.uploadFile({
        filename: file.name,
        folder,
        mime_type: file.type || "application/octet-stream",
        content_b64: b64,
      });
      await loadAll();
    } catch (err) {
      onError(err instanceof Error ? err.message : "File upload failed");
    }
  }

  async function handleMediaUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      onError(null);
      const b64 = await fileToBase64(file);
      const isVideo = file.type.startsWith("video/");
      await hubApi.uploadMedia({
        filename: file.name,
        media_kind: isVideo ? "video" : "photo",
        mime_type: file.type || "image/jpeg",
        content_b64: b64,
      });
      await loadAll();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Media upload failed");
    }
  }

  return (
    <div className="stack">
      {stats && (
        <section className="card full">
          <h2>Encrypted Storage &amp; LRU Preview Cache (200 GB SSD Budget)</h2>
          <div className="meta">
            Unique Deduplicated Blobs: <strong>{stats.unique_blobs}</strong> (
            {(stats.total_blob_bytes / (1024 * 1024)).toFixed(2)} MiB) · Cached Previews:{" "}
            <strong>{stats.preview_cache_entries}</strong> (
            {(stats.preview_cache_bytes / 1024).toFixed(1)} KiB /{" "}
            {(stats.preview_cache_quota_bytes / (1024 * 1024 * 1024)).toFixed(1)} GiB quota)
          </div>
          {stats.usage_warning && <div className="banner-error">{stats.usage_warning}</div>}
        </section>
      )}

      <div className="grid">
        <section className="card">
          <h2>Encrypted Files ({files.length})</h2>
          <div className="stack">
            <input
              type="text"
              placeholder="Target folder (e.g. /docs)"
              value={folder}
              onChange={(e) => setFolder(e.target.value)}
            />
            <input type="file" onChange={(e) => void handleFileUpload(e)} />
          </div>
          <ul className="list">
            {files.map((f) => (
              <li key={f.id} className="row">
                <div>
                  <strong>{f.data.filename}</strong> <span className="tag">{f.data.folder}</span>
                  <div className="meta">
                    {(f.data.size_bytes / 1024).toFixed(1)} KiB · BLAKE3{" "}
                    <code>{f.data.blake3_hash.slice(0, 12)}</code>
                  </div>
                </div>
                <div className="header-actions">
                  <a
                    className="badge"
                    href={`/api/v1/files/${f.id}/content`}
                    download={f.data.filename}
                  >
                    Download
                  </a>
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => void hubApi.deleteFile(f.id).then(loadAll)}
                  >
                    Trash
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </section>

        <section className="card">
          <div className="card-header-row">
            <h2>Photos &amp; Videos ({media.length})</h2>
            <select
              style={{ width: "auto" }}
              value={previewTier}
              onChange={(e) => setPreviewTier(e.target.value as "thumb_256" | "preview_1080")}
            >
              <option value="thumb_256">Fast Grid (256px)</option>
              <option value="preview_1080">Mobile HD (1080px)</option>
            </select>
          </div>
          <input type="file" accept="image/*,video/*" onChange={(e) => void handleMediaUpload(e)} />
          <ul className="list">
            {media.map((m) => (
              <li key={m.id} className="row column-row">
                <div className="row-top">
                  <div>
                    <strong>{m.data.filename}</strong>{" "}
                    <span className="tag">{m.data.media_kind}</span>
                  </div>
                  <div className="header-actions">
                    <a className="badge" href={`/api/v1/media/${m.id}/content`} target="_blank" rel="noreferrer">
                      Stream Original
                    </a>
                    <button
                      type="button"
                      className="btn-danger"
                      onClick={() => void hubApi.deleteMedia(m.id).then(loadAll)}
                    >
                      Trash
                    </button>
                  </div>
                </div>
                <img
                  src={`/api/v1/media/${m.id}/preview/${previewTier}`}
                  alt={m.data.filename}
                  style={{ width: "100%", maxHeight: "180px", objectFit: "cover", borderRadius: "8px" }}
                />
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
