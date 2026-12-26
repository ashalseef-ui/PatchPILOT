import { useState } from 'react';
import type { Severity, UpdateItem, UpdateType } from '../../../shared/types/index.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

export function ImportUpdateModal({
  open,
  onClose,
  onImportUpdate,
}: {
  open: boolean;
  onClose: () => void;
  onImportUpdate: (payload: Partial<UpdateItem>) => Promise<void>;
}) {
  const [extId, setExtId] = useState('');
  const [title, setTitle] = useState('');
  const [uType, setUType] = useState<UpdateType>('Application Update');
  const [vendor, setVendor] = useState('');
  const [sev, setSev] = useState<Severity>('Important');
  const [cvss, setCvss] = useState('7.5');
  const [targetVer, setTargetVer] = useState('');
  const [cvesInput, setCvesInput] = useState('');
  const [importKev, setImportKev] = useState(false);
  const [importRansomware, setImportRansomware] = useState(false);
  const [importEpssPct, setImportEpssPct] = useState('');
  const [importDownloadUrl, setImportDownloadUrl] = useState('');
  const [importing, setImporting] = useState(false);

  useDialogA11y(open, onClose, { disabled: importing });

  if (!open) return null;

  return (
    <div
      onClick={(e) => {
        if (!importing && e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="import-update-modal-title"
        className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl"
      >
        <h3 id="import-update-modal-title" className="text-base font-semibold text-slate-900">
          Import Update Catalog Metadata
        </h3>
        <div className="space-y-2.5 text-xs">
          <input
            aria-label="Update ID"
            value={extId}
            onChange={(e) => setExtId(e.target.value)}
            placeholder="Update ID (e.g. FIREFOX-133.0.3)"
            className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
          />
          <input
            aria-label="Update title"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Update Title"
            className="w-full rounded-lg border border-slate-300 px-3 py-2"
          />
          <div className="grid grid-cols-2 gap-2">
            <select
              aria-label="Update type"
              value={uType}
              onChange={(e) => setUType(e.target.value as UpdateType)}
              className="rounded-lg border border-slate-300 px-2.5 py-2"
            >
              <option value="OS Patch">OS Patch</option>
              <option value="Application Update">Application Update</option>
              <option value="Driver">Driver</option>
              <option value="Firmware">Firmware</option>
            </select>
            <select
              aria-label="Severity"
              value={sev}
              onChange={(e) => setSev(e.target.value as Severity)}
              className="rounded-lg border border-slate-300 px-2.5 py-2"
            >
              <option value="Critical">Critical</option>
              <option value="Important">Important</option>
              <option value="Moderate">Moderate</option>
              <option value="Low">Low</option>
            </select>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <input
              aria-label="Vendor"
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
              placeholder="Vendor"
              className="rounded-lg border border-slate-300 px-3 py-2"
            />
            <input
              aria-label="CVSS score"
              value={cvss}
              onChange={(e) => setCvss(e.target.value)}
              placeholder="CVSS (e.g. 8.1)"
              className="rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          </div>
          <input
            aria-label="Target version"
            value={targetVer}
            onChange={(e) => setTargetVer(e.target.value)}
            placeholder="Target Version"
            className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
          />
          <div className="grid grid-cols-2 gap-2">
            <input
              aria-label="CVEs (comma-separated)"
              value={cvesInput}
              onChange={(e) => setCvesInput(e.target.value)}
              placeholder="CVEs (comma-separated)"
              className="rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
            <input
              aria-label="EPSS percentage"
              value={importEpssPct}
              onChange={(e) => setImportEpssPct(e.target.value)}
              placeholder="EPSS % (optional)"
              className="rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          </div>
          <input
            type="url"
            aria-label="Direct vendor HTTPS download URL"
            value={importDownloadUrl}
            onChange={(e) => setImportDownloadUrl(e.target.value)}
            placeholder="Direct Vendor HTTPS Download URL (optional, for auto-download)"
            className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
          />
          <div className="flex flex-wrap items-center gap-4 pt-1">
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={importKev || importRansomware}
                onChange={(e) => setImportKev(e.target.checked)}
              />
              <span>Active Exploitation (KEV)</span>
            </label>
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={importRansomware}
                onChange={(e) => setImportRansomware(e.target.checked)}
              />
              <span>Ransomware-Linked</span>
            </label>
          </div>
        </div>
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            disabled={importing}
            onClick={onClose}
            className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700 disabled:opacity-45"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={importing || !extId.trim() || !title.trim()}
            onClick={async () => {
              if (importing || !extId.trim() || !title.trim()) return;
              setImporting(true);
              try {
                const parsedCves = cvesInput
                  .split(/[,\s]+/)
                  .map((c) => c.trim().toUpperCase())
                  .filter(Boolean);
                const epssNum = Number.parseFloat(importEpssPct);
                const epssScore =
                  importEpssPct.trim() && Number.isFinite(epssNum)
                    ? Math.min(1, Math.max(0, epssNum / 100))
                    : null;
                await onImportUpdate({
                  externalId: extId.trim(),
                  title: title.trim(),
                  updateType: uType,
                  vendor: vendor || 'Custom Vendor',
                  severity: sev,
                  cvssScore: Number(cvss) || 7.0,
                  targetVersion: targetVer || '1.0.0',
                  cves: parsedCves,
                  knownExploited: importKev || importRansomware,
                  knownRansomwareCampaign: importRansomware,
                  epssScore,
                  downloadUrl: importDownloadUrl.trim() || null,
                });
                setExtId('');
                setTitle('');
                setVendor('');
                setCvss('7.5');
                setTargetVer('');
                setCvesInput('');
                setImportKev(false);
                setImportRansomware(false);
                setImportEpssPct('');
                setImportDownloadUrl('');
                onClose();
              } finally {
                setImporting(false);
              }
            }}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
          >
            {importing ? 'Importing...' : 'Import Metadata'}
          </button>
        </div>
      </div>
    </div>
  );
}
