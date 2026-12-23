import { useState } from 'react';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

export function ExcludeAssetModal({
  target,
  onClose,
  onSubmit,
}: {
  target: { assetId: string; updateId: string } | null;
  onClose: () => void;
  onSubmit: (payload: {
    assetId: string;
    updateId: string;
    owner: string;
    reason: string;
    expiresAt: string;
  }) => Promise<void>;
}) {
  const [excludeOwner, setExcludeOwner] = useState('');
  const [excludeReason, setExcludeReason] = useState('');
  const [excludeExpires, setExcludeExpires] = useState(
    new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10)
  );

  useDialogA11y(Boolean(target), onClose);

  if (!target) return null;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-2 sm:p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="exclusion-modal-title"
        className="w-full max-w-md max-h-[94vh] max-h-[94dvh] overflow-y-auto rounded-lg bg-white border border-slate-200 p-4 space-y-2.5 shadow-xl text-xs"
      >
        <h3 id="exclusion-modal-title" className="text-base font-semibold text-slate-900">
          Create Compliant Exclusion
        </h3>
        <p className="text-slate-600">
          Exclusions are transparently excluded from compliance rates and require an owner,
          business justification, and expiration date.
        </p>
        <div>
          <label htmlFor="exclude-risk-owner" className="block font-medium text-slate-700 mb-1">Risk Owner *</label>
          <input
            id="exclude-risk-owner"
            value={excludeOwner}
            onChange={(e) => setExcludeOwner(e.target.value)}
            placeholder="e.g. App Platform Lead"
            className="w-full rounded-lg border border-slate-300 px-3 py-2"
          />
        </div>
        <div>
          <label htmlFor="exclude-reason" className="block font-medium text-slate-700 mb-1">
            Justification &amp; Compensating Controls *
          </label>
          <textarea
            id="exclude-reason"
            rows={3}
            value={excludeReason}
            onChange={(e) => setExcludeReason(e.target.value)}
            placeholder="Document technical blocker and compensating control..."
            className="w-full rounded-lg border border-slate-300 p-3"
          />
        </div>
        <div>
          <label htmlFor="exclude-expires" className="block font-medium text-slate-700 mb-1">Expiration Date *</label>
          <input
            id="exclude-expires"
            type="date"
            value={excludeExpires}
            onChange={(e) => setExcludeExpires(e.target.value)}
            className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
          />
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!excludeOwner.trim() || !excludeReason.trim() || !excludeExpires}
            onClick={async () => {
              if (!excludeOwner.trim() || !excludeReason.trim() || !excludeExpires) return;
              await onSubmit({
                assetId: target.assetId,
                updateId: target.updateId,
                owner: excludeOwner.trim(),
                reason: excludeReason.trim(),
                expiresAt: new Date(excludeExpires).toISOString(),
              });
              setExcludeOwner('');
              setExcludeReason('');
            }}
            className="px-4 py-2 font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
          >
            Approve &amp; Exclude
          </button>
        </div>
      </div>
    </div>
  );
}
