import { useState } from 'react';
import type { Asset, AssetType, ConnectionMethod } from '../../../shared/types/index.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

const ASSET_TYPES: AssetType[] = [
  'Windows Desktop',
  'Windows Laptop',
  'Windows Server',
  'macOS Laptop',
  'macOS Desktop',
  'Linux Server',
  'Virtual Machine',
  'Mobile Device',
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
  'UPS',
  'Backup Appliance',
];

const CONNECTION_METHODS: ConnectionMethod[] = [
  'WMI / CIM',
  'AD / WinRM',
  'SSH',
  'Local Host Agent',
  'Vendor REST API',
  'SNMPv3',
  'Manual / CSV',
];

export function RegisterAssetModal({
  existingGroups,
  onClose,
  onCreateAsset,
  onNotify,
}: {
  existingGroups: string[];
  onClose: () => void;
  onCreateAsset: (payload: Partial<Asset>) => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [hostname, setHostname] = useState('');
  const [ip, setIp] = useState('');
  const [assetType, setAssetType] = useState<AssetType>('Windows Desktop');
  const [groupTag, setGroupTag] = useState('');
  const [site, setSite] = useState('Primary Site');
  const [connectionMethod, setConnectionMethod] = useState<ConnectionMethod>('WMI / CIM');
  const [osOrFirmware, setOsOrFirmware] = useState('');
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
        aria-labelledby="register-asset-modal-title"
        className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl"
      >
        <h3 id="register-asset-modal-title" className="text-base font-semibold text-slate-900">
          Add Infrastructure Asset
        </h3>
        <p className="text-xs text-slate-500">
          Run a scan on each device to capture hardware, registry, and on-device software versions.
          Credentials are requested only when making changes.
        </p>
        <div className="space-y-3 text-xs">
          <div>
            <label htmlFor="reg-asset-hostname" className="block font-medium text-slate-700 mb-1">Hostname *</label>
            <input
              id="reg-asset-hostname"
              value={hostname}
              onChange={(e) => {
                const val = e.target.value;
                setHostname(val);
                if (['localhost', '127.0.0.1', '::1'].includes(val.trim().toLowerCase())) {
                  setConnectionMethod('Local Host Agent');
                }
              }}
              placeholder="e.g. wks-finance-01 or localhost"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          </div>
          <div>
            <label htmlFor="reg-asset-ip" className="block font-medium text-slate-700 mb-1">IP / DNS Target *</label>
            <input
              id="reg-asset-ip"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="e.g. 192.168.1.50"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="reg-asset-group" className="block font-medium text-slate-700 mb-1">Asset Group</label>
              <input
                id="reg-asset-group"
                list="add-group-suggestions"
                value={groupTag}
                onChange={(e) => setGroupTag(e.target.value)}
                placeholder="e.g. Finance PCs"
                className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
              />
              <datalist id="add-group-suggestions">
                {existingGroups.map((g) => (
                  <option key={g} value={g} />
                ))}
              </datalist>
            </div>
            <div>
              <label htmlFor="reg-asset-site" className="block font-medium text-slate-700 mb-1">Site</label>
              <input
                id="reg-asset-site"
                value={site}
                onChange={(e) => setSite(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
              />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="reg-asset-type" className="block font-medium text-slate-700 mb-1">Asset Type</label>
              <select
                id="reg-asset-type"
                value={assetType}
                onChange={(e) => setAssetType(e.target.value as AssetType)}
                className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
              >
                {ASSET_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="reg-asset-method" className="block font-medium text-slate-700 mb-1">Method</label>
              <select
                id="reg-asset-method"
                value={connectionMethod}
                onChange={(e) => setConnectionMethod(e.target.value as ConnectionMethod)}
                className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
              >
                {CONNECTION_METHODS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="reg-asset-os" className="block font-medium text-slate-700 mb-1">
              OS / Firmware (optional)
            </label>
            <input
              id="reg-asset-os"
              value={osOrFirmware}
              onChange={(e) => setOsOrFirmware(e.target.value)}
              placeholder="Populated automatically after manual scan"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
            />
          </div>
        </div>
        <div className="flex justify-end gap-2 pt-2">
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
            disabled={busy || !hostname.trim() || !ip.trim()}
            onClick={async () => {
              if (busy || !hostname.trim() || !ip.trim()) return;
              setBusy(true);
              try {
                await onCreateAsset({
                  hostname: hostname.trim(),
                  ipAddresses: [ip.trim()],
                  assetType,
                  connectionMethod,
                  site,
                  groupTag: groupTag.trim() || undefined,
                  osOrFirmwareVersion: osOrFirmware || 'Unscanned',
                });
                onClose();
              } catch (err) {
                onNotify?.(err instanceof Error ? err.message : 'Failed to save asset', true);
              } finally {
                setBusy(false);
              }
            }}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
          >
            {busy ? 'Saving...' : 'Save Asset'}
          </button>
        </div>
      </div>
    </div>
  );
}
