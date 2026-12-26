import { useState } from 'react';
import type { AssetType } from '../../../shared/types/index.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

interface CsvAssetRow {
  hostname: string;
  ip: string;
  assetType: AssetType;
  site?: string;
  department?: string;
  osOrFirmwareVersion?: string;
}

export function ImportCsvModal({
  onClose,
  onImportCsv,
  onNotify,
}: {
  onClose: () => void;
  onImportCsv: (rows: CsvAssetRow[]) => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [csvText, setCsvText] = useState('');
  const [busy, setBusy] = useState(false);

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
        aria-labelledby="import-csv-modal-title"
        className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl"
      >
        <h3 id="import-csv-modal-title" className="text-base font-semibold text-slate-900">
          Import Assets via CSV
        </h3>
        <p className="text-xs text-slate-600">
          Format:{' '}
          <span className="font-mono">hostname,ip,assetType,site,department,osOrFirmware</span>.
          Imported assets stay Unscanned until you run a manual scan.
        </p>
        <label htmlFor="import-csv-textarea" className="sr-only">
          CSV asset rows
        </label>
        <textarea
          id="import-csv-textarea"
          rows={5}
          value={csvText}
          onChange={(e) => setCsvText(e.target.value)}
          placeholder="wks-acc-01,192.168.10.20,Windows Desktop,HQ,Accounting,Windows 11 Pro"
          className="w-full rounded-lg border border-slate-300 p-3 font-mono text-xs"
        />
        <div className="flex justify-end gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700 disabled:opacity-45"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={busy || !csvText.trim()}
            onClick={async () => {
              if (busy) return;
              const lines = csvText
                .split('\n')
                .map((l) => l.trim())
                .filter(Boolean);
              const rows = lines
                .map((line, idx) => {
                  const [hostname, ip, assetType, site, department, osOrFirmwareVersion] = line
                    .split(',')
                    .map((s) => s.trim());
                  if (
                    idx === 0 &&
                    hostname.toLowerCase() === 'hostname' &&
                    (ip || '').toLowerCase().startsWith('ip')
                  ) {
                    return null;
                  }
                  if (!hostname || !ip) return null;
                  return {
                    hostname,
                    ip,
                    assetType: (assetType as AssetType) || 'Windows Desktop',
                    site,
                    department,
                    osOrFirmwareVersion,
                  };
                })
                .filter((r): r is NonNullable<typeof r> => r !== null);
              if (rows.length === 0) {
                onNotify?.('No valid rows found (each row requires hostname,ip).', true);
                return;
              }
              setBusy(true);
              try {
                await onImportCsv(rows);
                onClose();
              } catch (err) {
                onNotify?.(err instanceof Error ? err.message : 'CSV import failed', true);
              } finally {
                setBusy(false);
              }
            }}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
          >
            {busy ? 'Importing...' : 'Import CSV'}
          </button>
        </div>
      </div>
    </div>
  );
}
