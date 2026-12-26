import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  EyeOff,
  FileArchive,
  HardDriveUpload,
  Loader2,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useState, type ChangeEvent } from 'react';
import type {
  BackupPreviewResult,
  BackupRestoreMode,
  BackupRestoreResult,
} from '../../../shared/types/index.ts';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import { formatFriendlyError } from '../../../shared/errorHints.ts';
import { getErrorMessage } from '../../../shared/utils.ts';
import { api } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

export function RestoreBackupModal({
  initialBackupId,
  initialFilename,
  onClose,
  onRestored,
  onGoToPatchStorage,
  onNotify,
}: {
  initialBackupId?: string | null;
  initialFilename?: string | null;
  onClose: () => void;
  onRestored: (result: BackupRestoreResult) => Promise<void> | void;
  onGoToPatchStorage?: () => void;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  useDialogA11y(true, onClose);

  const [selectedBackupId, setSelectedBackupId] = useState<string>(initialBackupId || '');
  const [uploadedName, setUploadedName] = useState<string>(initialFilename || '');
  const [uploadedContent, setUploadedContent] = useState<string>('');
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);

  const [previewing, setPreviewing] = useState(false);
  const [preview, setPreview] = useState<BackupPreviewResult | null>(null);
  const [mode, setMode] = useState<BackupRestoreMode>('full');
  const [confirmText, setConfirmText] = useState('');
  const [restoring, setRestoring] = useState(false);
  const [restoreResult, setRestoreResult] = useState<BackupRestoreResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const hasSource = Boolean(selectedBackupId || uploadedContent);

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setPreview(null);
    setRestoreResult(null);
    if (file.size > 48 * 1024 * 1024) {
      setError('Backup file is larger than 48 MB.');
      return;
    }
    try {
      const text = await file.text();
      setSelectedBackupId('');
      setUploadedName(file.name);
      setUploadedContent(text);
    } catch {
      setError('Could not read the selected backup file.');
    }
  };

  const handlePreview = async () => {
    if (!hasSource) {
      setError('Choose a .ppbackup file to inspect first.');
      return;
    }
    if (!passphrase) {
      setError('Enter the Backup Passphrase to unlock and verify this backup.');
      return;
    }
    setPreviewing(true);
    setError(null);
    setPreview(null);
    try {
      const res = await api.previewBackup({
        backupId: selectedBackupId || undefined,
        archiveContent: uploadedContent || undefined,
        filename: uploadedName || undefined,
        passphrase,
      });
      setPreview(res.preview);
      setMode(res.preview.includesKeys ? 'full' : 'data-only');
    } catch (err) {
      setError(formatFriendlyError(getErrorMessage(err), 'Could not preview this backup.'));
    } finally {
      setPreviewing(false);
    }
  };

  const handleRestore = async () => {
    if (!preview) return;
    if (confirmText !== 'RESTORE') {
      setError('Type RESTORE in capital letters to confirm.');
      return;
    }
    setRestoring(true);
    setError(null);
    void import('../../utils/activityStore.ts').then((m) => m.triggerActivityStartPoll());
    try {
      const res = await api.restoreBackup({
        backupId: selectedBackupId || undefined,
        archiveContent: uploadedContent || undefined,
        filename: uploadedName || undefined,
        passphrase,
        mode,
        confirmText,
      });
      void import('../../utils/activityStore.ts').then((m) => m.refreshActivitySnapshot());
      setRestoreResult(res.result);
      await onRestored(res.result);
      onNotify?.(
        `Backup restored (${res.result.counts.assets} devices, ${res.result.counts.vaultEntries} saved secrets).`
      );
    } catch (err) {
      setError(formatFriendlyError(getErrorMessage(err), 'Restore failed. Your live data was not overwritten.'));
    } finally {
      setRestoring(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="restore-backup-title"
      className="fixed inset-0 z-[60] flex items-center justify-center bg-slate-900/50 backdrop-blur-[2px] p-4"
    >
      <div className="w-full max-w-xl rounded-xl border border-slate-200 bg-white shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <h2 id="restore-backup-title" className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <HardDriveUpload className="w-4 h-4 text-blue-700 shrink-0" />
              <span>Restore from Backup (.ppbackup)</span>
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Verify backup contents first before replacing any live data.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close restore modal"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 overflow-y-auto space-y-4 text-xs">
          {error && (
            <div className="rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-red-900 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {restoreResult ? (
            <div className="space-y-3">
              <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-3.5 flex items-start gap-2.5">
                <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <div className="font-semibold text-emerald-900">Backup restored successfully</div>
                  <p className="text-emerald-800 leading-relaxed">
                    Restored {restoreResult.counts.assets} device(s), {restoreResult.counts.updates} update(s),{' '}
                    {restoreResult.counts.credentials} credential profile(s), and{' '}
                    {restoreResult.counts.vaultEntries} encrypted secret(s).
                  </p>
                  {restoreResult.safetyBackupId && (
                    <p className="text-[11px] text-emerald-700">
                      Automatic pre-restore safety snapshot saved: {restoreResult.safetyBackupId}
                    </p>
                  )}
                  {restoreResult.safetyBackupError && (
                    <p className="text-[11px] text-amber-800">
                      Note: Pre-restore safety snapshot skipped ({restoreResult.safetyBackupError}).
                    </p>
                  )}
                  {restoreResult.reauthRecommended && (
                    <p className="text-[11px] text-amber-800">
                      Master keys were restored. If sign-in is required on your next action, sign in again with your restored account password.
                    </p>
                  )}
                </div>
              </div>

              {restoreResult.missingPatches.missingCount > 0 && (
                <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 space-y-2">
                  <div className="font-semibold text-amber-900">
                    {restoreResult.missingPatches.missingCount} patch installer file(s) need re-downloading
                  </div>
                  <p className="text-amber-800 leading-relaxed">
                    Because installer binaries are excluded from backups to keep them small, your patch records are restored—re-download any files you want stored locally again.
                  </p>
                  {onGoToPatchStorage && (
                    <button
                      type="button"
                      onClick={() => {
                        onClose();
                        onGoToPatchStorage();
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-amber-700 text-white font-medium hover:bg-amber-800"
                    >
                      Open Patch Storage
                    </button>
                  )}
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-1.5 rounded-lg bg-blue-700 text-white font-medium hover:bg-blue-800"
                >
                  Done
                </button>
              </div>
            </div>
          ) : (
            <>
              {selectedBackupId ? (
                <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <FileArchive className="w-4 h-4 text-blue-700 shrink-0" />
                    <span className="font-mono text-[11px] text-slate-800 truncate">{selectedBackupId}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setSelectedBackupId('');
                      setPreview(null);
                    }}
                    className="text-[11px] text-blue-700 hover:underline shrink-0"
                  >
                    Use a file instead
                  </button>
                </div>
              ) : (
                <div className="space-y-1.5">
                  <label htmlFor="restore-file-input" className="block font-medium text-slate-700">
                    Backup File (.ppbackup)
                  </label>
                  <input
                    id="restore-file-input"
                    type="file"
                    accept=".ppbackup,application/octet-stream,application/json"
                    onChange={handleFileChange}
                    className="block w-full text-xs text-slate-700 file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border-0 file:text-xs file:font-medium file:bg-slate-100 file:text-slate-800 hover:file:bg-slate-200"
                  />
                  {uploadedName && (
                    <div className="text-[11px] text-emerald-700">Selected: {uploadedName}</div>
                  )}
                </div>
              )}

              <div className="space-y-1.5">
                <label htmlFor="restore-passphrase" className="block font-medium text-slate-700">
                  Backup Passphrase
                </label>
                <div className="relative">
                  <input
                    id="restore-passphrase"
                    type={showPassphrase ? 'text' : 'password'}
                    value={passphrase}
                    onChange={(e) => {
                      setPassphrase(e.target.value);
                      setPreview(null);
                    }}
                    placeholder="Enter the passphrase used when creating this backup"
                    className="w-full rounded-md border border-slate-300 px-3 py-1.5 pr-9 text-xs text-slate-900 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-600/30 focus-visible:border-blue-600"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassphrase((v) => !v)}
                    aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700"
                  >
                    {showPassphrase ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>

              {!preview && (
                <div className="flex justify-end">
                  <button
                    type="button"
                    disabled={previewing || !hasSource || !passphrase}
                    onClick={handlePreview}
                    className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-slate-900 text-white font-medium hover:bg-slate-800 disabled:opacity-50"
                  >
                    {previewing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                    <span>{previewing ? 'Verifying…' : 'Preview & Verify Backup'}</span>
                  </button>
                </div>
              )}

              {preview && (
                <div className="space-y-4 border-t border-slate-200 pt-4">
                  <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-emerald-900 flex items-center gap-1.5">
                        <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                        Integrity verified ({preview.appVersion})
                      </span>
                      <span className="text-[11px] text-emerald-800 tabular-nums">
                        {formatByteSize(preview.sqliteBytes)} database · {new Date(preview.createdAt).toLocaleString()}
                      </span>
                    </div>
                    <div className="grid grid-cols-3 sm:grid-cols-4 gap-2 text-[11px]">
                      <div className="rounded bg-white px-2 py-1.5 border border-emerald-100">
                        <div className="text-slate-500">Devices</div>
                        <div className="font-mono font-bold text-slate-900 tabular-nums">{preview.counts.assets}</div>
                      </div>
                      <div className="rounded bg-white px-2 py-1.5 border border-emerald-100">
                        <div className="text-slate-500">Software</div>
                        <div className="font-mono font-bold text-slate-900 tabular-nums">{preview.counts.software}</div>
                      </div>
                      <div className="rounded bg-white px-2 py-1.5 border border-emerald-100">
                        <div className="text-slate-500">Updates</div>
                        <div className="font-mono font-bold text-slate-900 tabular-nums">{preview.counts.updates}</div>
                      </div>
                      <div className="rounded bg-white px-2 py-1.5 border border-emerald-100">
                        <div className="text-slate-500">Secrets</div>
                        <div className="font-mono font-bold text-slate-900 tabular-nums">{preview.counts.vaultEntries}</div>
                      </div>
                      <div className="rounded bg-white px-2 py-1.5 border border-emerald-100">
                        <div className="text-slate-500">Credentials</div>
                        <div className="font-mono font-bold text-slate-900 tabular-nums">{preview.counts.credentials}</div>
                      </div>
                      <div className="rounded bg-white px-2 py-1.5 border border-emerald-100">
                        <div className="text-slate-500">Deployments</div>
                        <div className="font-mono font-bold text-slate-900 tabular-nums">{preview.counts.deployments}</div>
                      </div>
                      <div className="rounded bg-white px-2 py-1.5 border border-emerald-100">
                        <div className="text-slate-500">Users</div>
                        <div className="font-mono font-bold text-slate-900 tabular-nums">{preview.counts.users}</div>
                      </div>
                      <div className="rounded bg-white px-2 py-1.5 border border-emerald-100">
                        <div className="text-slate-500">Audit Events</div>
                        <div className="font-mono font-bold text-slate-900 tabular-nums">{preview.counts.auditEvents}</div>
                      </div>
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="font-medium text-slate-800">Restore Mode</div>
                    <label className="flex items-start gap-2 rounded-lg border border-slate-200 p-2.5 cursor-pointer hover:bg-slate-50">
                      <input
                        type="radio"
                        name="restore-mode"
                        checked={mode === 'full'}
                        disabled={!preview.includesKeys}
                        onChange={() => setMode('full')}
                        className="mt-0.5"
                      />
                      <span>
                        <span className="font-medium text-slate-900 block">
                          Full Disaster Restore (Recommended)
                        </span>
                        <span className="text-[11px] text-slate-500 block mt-0.5">
                          Restores the database and encryption keys so all saved passwords &amp; SSH keys unlock immediately.
                        </span>
                      </span>
                    </label>
                    <label className="flex items-start gap-2 rounded-lg border border-slate-200 p-2.5 cursor-pointer hover:bg-slate-50">
                      <input
                        type="radio"
                        name="restore-mode"
                        checked={mode === 'data-only'}
                        onChange={() => setMode('data-only')}
                        className="mt-0.5"
                      />
                      <span>
                        <span className="font-medium text-slate-900 block">Data Only</span>
                        <span className="text-[11px] text-slate-500 block mt-0.5">
                          Replaces database records while keeping this server&apos;s current encryption keys.
                        </span>
                      </span>
                    </label>
                  </div>

                  <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-900">
                    <strong>Before you continue:</strong> SeefPatchPulse will automatically save a pre-restore safety snapshot before overwriting your live database.
                    {preview.excludedPatchBinaries > 0 && (
                      <> This archive excluded {preview.excludedPatchBinaries} downloaded patch installer file(s), which can be re-downloaded afterward.</>
                    )}
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="restore-confirm" className="block font-medium text-slate-700">
                      Type <span className="font-mono font-bold text-slate-900">RESTORE</span> to confirm
                    </label>
                    <input
                      id="restore-confirm"
                      type="text"
                      value={confirmText}
                      onChange={(e) => setConfirmText(e.target.value)}
                      placeholder="RESTORE"
                      className="w-full rounded-md border border-slate-300 px-3 py-1.5 font-mono text-xs text-slate-900 focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-600/30 focus-visible:border-blue-600"
                    />
                  </div>

                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={onClose}
                      className="px-3 py-1.5 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 font-medium"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      disabled={restoring || confirmText !== 'RESTORE'}
                      onClick={handleRestore}
                      className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded-lg bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-50"
                    >
                      {restoring ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <HardDriveUpload className="w-3.5 h-3.5" />}
                      <span>{restoring ? 'Restoring…' : 'Restore Backup'}</span>
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
