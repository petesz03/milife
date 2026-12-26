import { useEffect, useState } from "react";
import { hubApi } from "../api/client";
import type { BackupStatusResponse, BackupTargetKind } from "../types/hub";

interface Props {
  onError: (msg: string | null) => void;
}

export function BackupsPanel({ onError }: Props) {
  const [status, setStatus] = useState<BackupStatusResponse | null>(null);
  const [targetKind, setTargetKind] = useState<BackupTargetKind>("local_encrypted_snapshot");
  const [repositoryTarget, setRepositoryTarget] = useState("/var/backups/milife");
  const [rcloneRemote, setRcloneRemote] = useState("");
  const [scheduleCron, setScheduleCron] = useState("0 3 * * *");
  const [keepDaily, setKeepDaily] = useState(7);
  const [keepWeekly, setKeepWeekly] = useState(4);
  const [repoPassword, setRepoPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  async function refresh() {
    try {
      onError(null);
      const data = await hubApi.getBackupStatus();
      setStatus(data);
      if (data.config) {
        setTargetKind(data.config.target_kind);
        setRepositoryTarget(data.config.repository_target);
        setRcloneRemote(data.config.rclone_remote ?? "");
        setScheduleCron(data.config.schedule_cron);
        setKeepDaily(data.config.retention_keep_daily);
        setKeepWeekly(data.config.retention_keep_weekly);
      }
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to load backup status");
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  async function handleSaveConfig(e: React.FormEvent) {
    e.preventDefault();
    try {
      setBusy(true);
      onError(null);
      await hubApi.updateBackupConfig({
        target_kind: targetKind,
        repository_target: repositoryTarget.trim(),
        rclone_remote: targetKind === "restic_rclone" ? rcloneRemote.trim() : undefined,
        schedule_cron: scheduleCron.trim(),
        retention_keep_daily: keepDaily,
        retention_keep_weekly: keepWeekly,
        repository_password: repoPassword.trim() || undefined,
      });
      setRepoPassword("");
      setActionMessage("Backup configuration saved (credentials PQ-sealed at rest).");
      await refresh();
    } catch (e) {
      onError(e instanceof Error ? e.message : "Failed to save backup config");
    } finally {
      setBusy(false);
    }
  }

  async function handleAction(kind: "run" | "verify" | "restore-drill") {
    try {
      setBusy(true);
      onError(null);
      const resp =
        kind === "run"
          ? await hubApi.runBackup()
          : kind === "verify"
            ? await hubApi.verifyBackup()
            : await hubApi.runRestoreDrill();
      setActionMessage(`${resp.run.run_kind}: ${resp.run.detail}`);
      await refresh();
    } catch (e) {
      onError(e instanceof Error ? e.message : `Backup ${kind} failed`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid">
      <section className="card">
        <h2>Optional Encrypted Backups</h2>
        <p className="muted">
          Snapshots SQLite atomically via <code>VACUUM INTO</code>, seals it with ML-KEM-1024 +
          X25519 + XChaCha20-Poly1305, bundles encrypted blobs, and optionally pushes via{" "}
          <code>restic</code> / <code>rclone</code> without shell interpolation.
        </p>

        <form className="stack" onSubmit={(e) => void handleSaveConfig(e)}>
          <label className="stack">
            <span>Backup Target Mode</span>
            <select
              value={targetKind}
              onChange={(e) => setTargetKind(e.target.value as BackupTargetKind)}
            >
              <option value="local_encrypted_snapshot">Local PQ-Encrypted Snapshot Folder</option>
              <option value="restic_local">Restic Local Repository</option>
              <option value="restic_rclone">Restic over Rclone Remote</option>
            </select>
          </label>

          <label className="stack">
            <span>Repository / Snapshot Directory</span>
            <input
              type="text"
              value={repositoryTarget}
              onChange={(e) => setRepositoryTarget(e.target.value)}
              placeholder="/var/backups/milife"
              required
            />
          </label>

          {targetKind === "restic_rclone" && (
            <label className="stack">
              <span>Rclone Remote (format: remote:bucket/path)</span>
              <input
                type="text"
                value={rcloneRemote}
                onChange={(e) => setRcloneRemote(e.target.value)}
                placeholder="crypt-b2:milife-vault"
                required
              />
            </label>
          )}

          <div className="row">
            <label className="stack">
              <span>Cron Schedule</span>
              <input
                type="text"
                value={scheduleCron}
                onChange={(e) => setScheduleCron(e.target.value)}
              />
            </label>
            <label className="stack">
              <span>Keep Daily</span>
              <input
                type="number"
                min={1}
                value={keepDaily}
                onChange={(e) => setKeepDaily(Number(e.target.value))}
              />
            </label>
            <label className="stack">
              <span>Keep Weekly</span>
              <input
                type="number"
                min={1}
                value={keepWeekly}
                onChange={(e) => setKeepWeekly(Number(e.target.value))}
              />
            </label>
          </div>

          <label className="stack">
            <span>
              Optional Repository Password{" "}
              {status?.config?.has_repository_password ? "(already sealed)" : ""}
            </span>
            <input
              type="password"
              value={repoPassword}
              onChange={(e) => setRepoPassword(e.target.value)}
              placeholder="Leave blank to keep existing"
            />
          </label>

          <button type="submit" disabled={busy}>
            Save Backup Config
          </button>
        </form>
      </section>

      <section className="card">
        <h2>Snapshot, Integrity &amp; Restore Drill</h2>
        <p className="muted">
          Run periodic restore drills to decrypt the latest backup into an isolated directory, check{" "}
          <code>PRAGMA integrity_check</code>, and prove records decrypt cleanly with your vault key.
        </p>
        <div className="row">
          <button
            type="button"
            disabled={busy || !status?.configured}
            onClick={() => void handleAction("run")}
          >
            Run Backup Now
          </button>
          <button
            type="button"
            disabled={busy || !status?.configured}
            onClick={() => void handleAction("verify")}
          >
            Verify BLAKE3 Checksums
          </button>
          <button
            type="button"
            disabled={busy || !status?.configured}
            onClick={() => void handleAction("restore-drill")}
          >
            Run Restore Drill
          </button>
        </div>

        {actionMessage && <p className="badge">{actionMessage}</p>}

        <h3>Recent Backup &amp; Drill Runs ({status?.recent_runs.length ?? 0})</h3>
        <ul className="list">
          {(status?.recent_runs ?? []).map((run) => (
            <li key={run.run_id} className="row">
              <div>
                <strong>{run.run_kind}</strong>{" "}
                <span className="tag">{run.status}</span>{" "}
                <span className="tag">{run.target_kind}</span>
                <div className="meta">{run.detail}</div>
                <div className="meta">
                  Manifest: <code>{run.manifest_blake3.slice(0, 16)}…</code> · Blobs:{" "}
                  {run.blob_count} · Records verified: {run.records_verified} ·{" "}
                  {new Date(run.finished_at).toLocaleString()}
                </div>
              </div>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
