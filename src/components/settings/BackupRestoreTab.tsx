import {
  AlertTriangle,
  Archive,
  Download,
  Eye,
  EyeOff,
  FolderSync,
  HardDriveUpload,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import type {
  BackupArchiveSummary,
  BackupConfigSummary,
  MissingPatchBinaryReport,
} from '../../../shared/types/index.ts';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import { formatFriendlyError } from '../../../shared/errorHints.ts';
import { getErrorMessage } from '../../../shared/utils.ts';
import { api } from '../../api.ts';
import { downloadBlob } from '../../utils/download.ts';
import { RestoreBackupModal } from './RestoreBackupModal.tsx';

function formatReasonLabel(reason: BackupArchiveSummary['reason']): string {
  switch (reason) {
    case 'scheduled':
      return 'Scheduled';
    case 'pre-restore':
      return 'Pre-Restore';
    case 'pre-clear':
      return 'Pre-Clear';
    default:
      return 'Manual';
  }
}

export function BackupRestoreTab({
  isAdmin,
  onNotify,
  onRefreshWorkspace,
  onGoToPatchStorage,
  onCreateSqliteBackup,
}: {
  isAdmin: boolean;
  onNotify: (msg: string, isError?: boolean) => void;
  onRefreshWorkspace?: () => Promise<void>;
  onGoToPatchStorage?: () => void;
  onCreateSqliteBackup?: () => Promise<void>;
}) {
  const [loading, setLoading] = useState(true);
  const [config, setConfig] = useState<BackupConfigSummary | null>(null);
  const [archives, setArchives] = useState<BackupArchiveSummary[]>([]);
  const [missingPatches, setMissingPatches] = useState<MissingPatchBinaryReport | null>(null);

  const [retentionCount, setRetentionCount] = useState(14);
  const [externalDir, setExternalDir] = useState('');
  const [alertOnFailure, setAlertOnFailure] = useState(true);
  const [newPassphrase, setNewPassphrase] = useState('');
  const [showPass, setShowPass] = useState(false);

  const [savingConfig, setSavingConfig] = useState(false);
  const [runningBackup, setRunningBackup] = useState(false);
  const [downloadingNow, setDownloadingNow] = useState(false);
  const [creatingSnapshot, setCreatingSnapshot] = useState(false);
  const [restoreModalTarget, setRestoreModalTarget] = useState<string | null>(null);
  const [restoreModalOpen, setRestoreModalOpen] = useState(false);

  const loadBackups = useCallback(async () => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const data = await api.getBackups();
      setConfig(data.config);
      setArchives(data.archives);
      setMissingPatches(data.missingPatches);
      setRetentionCount(data.config.retentionCount);
      setExternalDir(data.config.externalDir);
      setAlertOnFailure(data.config.alertOnFailure);
    } catch (err) {
      onNotify(formatFriendlyError(getErrorMessage(err), 'Could not load backup settings.'), true);
    } finally {
      setLoading(false);
    }
  }, [isAdmin, onNotify]);

  useEffect(() => {
    void loadBackups();
  }, [loadBackups]);

  if (!isAdmin) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-6 text-sm text-slate-600">
        Only Administrators can configure, download, or restore encrypted system backups.
      </div>
    );
  }

  const handleSaveConfig = async () => {
    setSavingConfig(true);
    try {
      const res = await api.updateBackupConfig({
        enabled: false,
        retentionCount,
        externalDir,
        alertOnFailure,
        ...(newPassphrase.trim() ? { passphrase: newPassphrase.trim() } : {}),
      });
      setConfig(res.config);
      setNewPassphrase('');
      onNotify('Backup retention & encryption settings saved.');
      await loadBackups();
    } catch (err) {
      onNotify(formatFriendlyError(getErrorMessage(err), 'Could not save backup settings.'), true);
    } finally {
      setSavingConfig(false);
    }
  };

  const handleRunNow = async () => {
    setRunningBackup(true);
    void import('../../utils/activityStore.ts').then((m) => m.triggerActivityStartPoll());
    try {
      const res = await api.runBackup(
        newPassphrase.trim() ? { passphrase: newPassphrase.trim() } : undefined
      );
      setConfig(res.config);
      setArchives(res.archives);
      void import('../../utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
      if (res.externalCopyError) {
        onNotify(`Backup saved locally, but external copy failed: ${res.externalCopyError}`, true);
      } else {
        onNotify(`Encrypted backup created (${formatByteSize(res.archive.sizeBytes)}).`);
      }
    } catch (err) {
      onNotify(formatFriendlyError(getErrorMessage(err), 'Could not create backup.'), true);
    } finally {
      setRunningBackup(false);
    }
  };

  const handleRunAndDownload = async () => {
    setDownloadingNow(true);
    void import('../../utils/activityStore.ts').then((m) => m.triggerActivityStartPoll());
    try {
      const res = await api.runAndDownloadBackup(
        newPassphrase.trim() ? { passphrase: newPassphrase.trim() } : undefined
      );
      downloadBlob(res.blob, res.filename);
      void import('../../utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
      if (res.warning) {
        onNotify(`Downloaded backup (external copy warning: ${res.warning})`, true);
      } else {
        onNotify(`Downloaded encrypted backup ${res.filename}.`);
      }
      await loadBackups();
    } catch (err) {
      onNotify(formatFriendlyError(getErrorMessage(err), 'Could not download backup.'), true);
    } finally {
      setDownloadingNow(false);
    }
  };

  const handleDownloadExisting = async (id: string) => {
    try {
      const res = await api.downloadBackup(id);
      downloadBlob(res.blob, res.filename);
      onNotify(`Downloaded ${res.filename}.`);
    } catch (err) {
      onNotify(formatFriendlyError(getErrorMessage(err), 'Could not download archive.'), true);
    }
  };

  const handleDeleteExisting = async (id: string) => {
    try {
      const res = await api.deleteBackup(id);
      setArchives(res.archives);
      onNotify(`Removed local backup ${res.filename}.`);
    } catch (err) {
      onNotify(formatFriendlyError(getErrorMessage(err), 'Could not delete local backup.'), true);
    }
  };

  return (
    <div className="space-y-4">
      {/* Compact Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-xl border border-slate-200 bg-white px-4 py-3">
          <div className="text-[11px] text-slate-500">Backup Mode</div>
          <div className="mt-1 flex items-center gap-1.5 text-sm font-semibold text-slate-900">
            <span className="text-slate-700">Manual On-Screen</span>
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white px-4 py-3">
          <div className="text-[11px] text-slate-500">Last Backup</div>
          <div className="mt-1 text-sm font-semibold text-slate-900 truncate">
            {config?.lastRunAt ? new Date(config.lastRunAt).toLocaleString() : 'Never yet'}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white px-4 py-3">
          <div className="text-[11px] text-slate-500">Saved Archives</div>
          <div className="mt-1 font-mono text-sm font-bold text-slate-900 tabular-nums">
            {archives.length}
          </div>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white px-4 py-3">
          <div className="text-[11px] text-slate-500">Missing Patch Files</div>
          <div className="mt-1 font-mono text-sm font-bold text-slate-900 tabular-nums">
            {missingPatches ? missingPatches.missingCount : 0}
          </div>
        </div>
      </div>

      {/* Missing Patch Installer Banner */}
      {missingPatches && missingPatches.missingCount > 0 && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs text-amber-900">
            <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
            <span>
              <strong>{missingPatches.missingCount}</strong> tracked patch installer file(s) are not currently on disk.
              Patch binaries are excluded from backups to keep files lightweight—you can re-download them anytime.
            </span>
          </div>
          {onGoToPatchStorage && (
            <button
              type="button"
              onClick={onGoToPatchStorage}
              className="px-3 py-1.5 rounded-lg bg-amber-700 text-white text-xs font-medium hover:bg-amber-800 whitespace-nowrap"
            >
              Open Patch Storage
            </button>
          )}
        </div>
      )}

      {/* Last Backup Status Alert */}
      {config?.lastStatus === 'warning' || config?.lastStatus === 'failed' ? (
        <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-2.5 text-xs text-amber-900 flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0 mt-0.5" />
          <span>{config.lastError || 'The most recent backup reported a warning.'}</span>
        </div>
      ) : null}

      {/* Quick Actions */}
      <div className="rounded-xl border border-slate-200 bg-white p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-blue-700" />
            <span>Encrypted Disaster Backup (.ppbackup)</span>
          </h3>
          <p className="text-xs text-slate-500">
            Includes your SQLite database, devices, updates, settings, audit logs, and encrypted credentials. Excludes downloaded patch installer binaries.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={runningBackup || (!config?.passphraseConfigured && !newPassphrase.trim())}
            onClick={handleRunNow}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50"
          >
            {runningBackup ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Archive className="w-3.5 h-3.5" />}
            <span>Back up now</span>
          </button>
          <button
            type="button"
            disabled={downloadingNow || (!config?.passphraseConfigured && !newPassphrase.trim())}
            onClick={handleRunAndDownload}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
          >
            {downloadingNow ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
            <span>Back up &amp; Download</span>
          </button>
          <button
            type="button"
            onClick={() => {
              setRestoreModalTarget(null);
              setRestoreModalOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800"
          >
            <HardDriveUpload className="w-3.5 h-3.5" />
            <span>Restore from file</span>
          </button>
        </div>
      </div>

      {/* Quick WAL-Safe SQLite Snapshot */}
      {onCreateSqliteBackup && (
        <div className="rounded-xl border border-slate-200 bg-white px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <h3 className="text-xs font-semibold text-slate-900">
              Quick SQLite Snapshot (WAL-Safe)
            </h3>
            <p className="text-[11px] text-slate-500">
              Creates a consistent unencrypted snapshot of the live SQLite database inside the server backup folder.
            </p>
          </div>
          <button
            type="button"
            disabled={creatingSnapshot}
            onClick={async () => {
              setCreatingSnapshot(true);
              try {
                await onCreateSqliteBackup();
              } finally {
                setCreatingSnapshot(false);
              }
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
          >
            {creatingSnapshot ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Download className="w-3.5 h-3.5" />}
            <span>{creatingSnapshot ? 'Creating…' : 'Create WAL Snapshot'}</span>
          </button>
        </div>
      )}

      {/* Backup Retention, Encryption & External Copy */}
      <div className="rounded-xl border border-slate-200 bg-white p-4 space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <FolderSync className="w-4 h-4 text-slate-700" />
              <span>Encryption, Retention &amp; External Copy</span>
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Backups run only when triggered on screen, rotate older archives by your retention count, and optionally mirror snapshots to another drive or NAS share.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="space-y-1.5">
            <label htmlFor="backup-passphrase" className="block font-medium text-slate-700">
              Backup Passphrase (12+ characters){' '}
              {config?.passphraseConfigured && (
                <span className="text-emerald-700 font-normal">
                  · {config.passphraseSource === 'env' ? 'Set via environment variable' : 'Saved'}
                </span>
              )}
            </label>
            <div className="relative">
              <input
                id="backup-passphrase"
                type={showPass ? 'text' : 'password'}
                value={newPassphrase}
                onChange={(e) => setNewPassphrase(e.target.value)}
                placeholder={
                  config?.passphraseConfigured
                    ? 'Leave blank to keep existing passphrase'
                    : 'Enter a strong passphrase and save it in a password manager'
                }
                className="w-full rounded-md border border-slate-300 px-3 py-1.5 pr-9 text-xs text-slate-900 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-600/30 focus-visible:border-blue-600"
              />
              <button
                type="button"
                onClick={() => setShowPass((v) => !v)}
                aria-label={showPass ? 'Hide passphrase' : 'Show passphrase'}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700"
              >
                {showPass ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              </button>
            </div>
            <p className="text-[11px] text-slate-500">
              Store a copy outside SeefPatchPulse—you will need this passphrase to restore after a reinstall or server loss.
            </p>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="backup-retention" className="block font-medium text-slate-700">
              Keep Latest Archives
            </label>
            <input
              id="backup-retention"
              type="number"
              min={3}
              max={100}
              value={retentionCount}
              onChange={(e) => setRetentionCount(Number(e.target.value) || 14)}
              className="w-full max-w-[160px] rounded-md border border-slate-300 px-2.5 py-1.5 text-xs text-slate-900 tabular-nums"
            />
          </div>

          <div className="md:col-span-2 space-y-1.5">
            <label htmlFor="backup-external-dir" className="block font-medium text-slate-700">
              Optional External Folder / Network Share
            </label>
            <input
              id="backup-external-dir"
              type="text"
              value={externalDir}
              onChange={(e) => setExternalDir(e.target.value)}
              placeholder="e.g. /mnt/nas/seefpatchpulse-backups or D:\\SeefPatchPulseBackups"
              className="w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900"
            />
            <p className="text-[11px] text-slate-500">
              Recommended so backups survive even if the SeefPatchPulse installation folder is deleted.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100">
          <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={alertOnFailure}
              onChange={(e) => setAlertOnFailure(e.target.checked)}
              className="rounded border-slate-300 text-blue-700 focus:ring-blue-600"
            />
            <span>Notify configured webhook if a scheduled backup fails</span>
          </label>
          <button
            type="button"
            disabled={savingConfig}
            onClick={handleSaveConfig}
            className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50"
          >
            {savingConfig && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>Save Backup Settings</span>
          </button>
        </div>
      </div>

      {/* Saved Backup Archives */}
      <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900">Saved Backup Archives</h3>
          <button
            type="button"
            onClick={() => void loadBackups()}
            className="inline-flex items-center gap-1 text-xs text-slate-600 hover:text-slate-900"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>
        {archives.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500">
            No encrypted backups saved yet. Set a Backup Passphrase above and click <strong>Back up now</strong> to create your first snapshot.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-4 py-2 font-medium">Created</th>
                  <th className="px-4 py-2 font-medium">Archive</th>
                  <th className="px-4 py-2 font-medium">Type</th>
                  <th className="px-4 py-2 font-medium">Location</th>
                  <th className="px-4 py-2 font-medium">Size</th>
                  <th className="px-4 py-2 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {archives.map((arc) => (
                  <tr key={arc.id} className="hover:bg-slate-50/70">
                    <td className="px-4 py-2.5 whitespace-nowrap text-slate-700">
                      {new Date(arc.createdAt).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-800 max-w-[260px] truncate" title={arc.filename}>
                      {arc.filename}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap text-slate-700">
                      {formatReasonLabel(arc.reason)}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap text-slate-600">
                      {arc.location === 'both'
                        ? 'Local + External'
                        : arc.location === 'external'
                          ? 'External'
                          : 'Local'}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap font-mono tabular-nums text-slate-700">
                      {formatByteSize(arc.sizeBytes)}
                    </td>
                    <td className="px-4 py-2.5 whitespace-nowrap text-right space-x-2">
                      <button
                        type="button"
                        onClick={() => void handleDownloadExisting(arc.id)}
                        className="inline-flex items-center gap-1 text-slate-700 hover:text-slate-900 font-medium"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Download</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setRestoreModalTarget(arc.id);
                          setRestoreModalOpen(true);
                        }}
                        className="inline-flex items-center gap-1 text-blue-700 hover:text-blue-900 font-medium"
                      >
                        <HardDriveUpload className="w-3.5 h-3.5" />
                        <span>Restore</span>
                      </button>
                      {arc.location !== 'external' && (
                        <button
                          type="button"
                          onClick={() => void handleDeleteExisting(arc.id)}
                          className="inline-flex items-center gap-1 text-red-600 hover:text-red-800 font-medium"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Delete</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {restoreModalOpen && (
        <RestoreBackupModal
          initialBackupId={restoreModalTarget}
          onClose={() => {
            setRestoreModalOpen(false);
            setRestoreModalTarget(null);
          }}
          onNotify={onNotify}
          onGoToPatchStorage={onGoToPatchStorage}
          onRestored={async () => {
            await loadBackups();
            if (onRefreshWorkspace) await onRefreshWorkspace();
          }}
        />
      )}
    </div>
  );
}
