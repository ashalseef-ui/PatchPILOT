import { Download } from 'lucide-react';
import { useState } from 'react';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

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

  useDialogA11y(true, onClose, { disabled: busy });

  return (
    <div
      onClick={(e) => {
        if (!busy && e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="clear-all-modal-title"
        className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl text-xs"
      >
        <h3 id="clear-all-modal-title" className="text-base font-semibold text-slate-900">
          Export Excel &amp; Clear All
        </h3>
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
          <label htmlFor="clear-all-confirm-input" className="block font-medium text-slate-700 mb-1">
            Type <span className="font-mono text-red-700">CLEAR ALL</span> to confirm
          </label>
          <input
            id="clear-all-confirm-input"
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
          <div role="alert" className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-800">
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
