import { AlertTriangle, Download } from 'lucide-react';
import { useState } from 'react';
import type { WorkspacePayload } from '../../api.ts';

export function ClearAllDatabaseModal({
  onClose,
  onConfirm,
}: {
  onClose: () => void;
  onConfirm: () => Promise<void>;
}) {
  const [confirmInput, setConfirmInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  return (
    <div
      onClick={(e) => {
        if (!busy && e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl text-xs">
        <h3 className="text-base font-semibold text-slate-900">Export Excel &amp; Clear All</h3>
        <p className="text-slate-600 leading-relaxed">
          This will automatically download a full Excel backup (
          <span className="font-mono">.xlsx</span>) of all assets, hardware specs, software
          versions, updates, settings, and audit logs first. Only after the Excel export completes
          will the database be cleared.
        </p>
        <p className="text-[11px] text-slate-500">
          Vaulted secret values are never included in exports (metadata only). If the Excel export
          fails, no data will be deleted.
        </p>
        <div>
          <label className="block font-medium text-slate-700 mb-1">
            Type <span className="font-mono text-red-700">CLEAR ALL</span> to confirm
          </label>
          <input
            type="text"
            autoFocus
            disabled={busy}
            value={confirmInput}
            onChange={(e) => setConfirmInput(e.target.value)}
            placeholder="CLEAR ALL"
            className="w-full font-mono text-xs rounded-lg border border-slate-300 px-3 py-2"
          />
        </div>
        {error && (
          <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-800">
            {error}
          </div>
        )}
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 disabled:opacity-45"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy || confirmInput.trim() !== 'CLEAR ALL'}
            onClick={async () => {
              setBusy(true);
              setError(null);
              try {
                await onConfirm();
                onClose();
              } catch (err) {
                setError(
                  err instanceof Error
                    ? err.message
                    : 'Export or reset failed. Database was not cleared.'
                );
              } finally {
                setBusy(false);
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 font-medium rounded-lg bg-red-700 text-white hover:bg-red-800 disabled:opacity-45"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{busy ? 'Exporting & Clearing...' : 'Export Excel & Clear All'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}

export function DisableReadOnlyModal({
  workspace,
  onClose,
  onConfirm,
}: {
  workspace: WorkspacePayload;
  onClose: () => void;
  onConfirm: () => Promise<void>;
}) {
  const [ack, setAck] = useState(false);

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl text-xs">
        <h3 className="text-base font-semibold text-slate-900 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-600" />
          <span>Disable Read-Only Mode?</span>
        </h3>
        <p className="text-slate-600 leading-relaxed">
          Disabling Read-Only Inventory Mode unlocks <strong>Managed Mode</strong>, enabling
          Deployments, Configuration Backups, and Local Patch Storage modifications (collecting,
          uploading, replacing, and deleting staged files).
        </p>
        <div className="rounded border border-slate-200 bg-slate-50 p-3 space-y-1.5">
          <div className="font-semibold text-slate-800">Prerequisite Checklist</div>
          <div className="flex items-center justify-between">
            <span className="text-slate-600">Vaulted credential references</span>
            <span
              className={
                workspace.credentialRefs.length > 0
                  ? 'text-emerald-700 font-medium'
                  : 'text-amber-700 font-medium'
              }
            >
              {workspace.credentialRefs.length} configured
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-slate-600">Online site connectors</span>
            <span
              className={
                workspace.connectors.some((c) => c.status === 'Online')
                  ? 'text-emerald-700 font-medium'
                  : 'text-amber-700 font-medium'
              }
            >
              {workspace.connectors.filter((c) => c.status === 'Online').length} online
            </span>
          </div>
        </div>
        <label className="flex items-start gap-2 pt-1 text-slate-700">
          <input
            type="checkbox"
            checked={ack}
            onChange={(e) => setAck(e.target.checked)}
            className="mt-0.5"
          />
          <span>
            I understand this enables write operations and patch staging/deployment controls.
          </span>
        </label>
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50"
          >
            Keep Read-Only
          </button>
          <button
            type="button"
            disabled={!ack}
            onClick={onConfirm}
            className="px-4 py-2 font-medium rounded-lg bg-amber-600 text-white hover:bg-amber-700 disabled:opacity-45"
          >
            Enable Managed Mode
          </button>
        </div>
      </div>
    </div>
  );
}
