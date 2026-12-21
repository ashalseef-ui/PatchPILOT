import { AlertTriangle, Cpu, Download, Search, Trash2 } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type {
  Asset,
  AssetDriverInfo,
  AssetUpdate,
  CredentialRef,
  Criticality,
  EnvironmentType,
  InstalledSoftware,
  SoftwareSourceCategory,
  UpdateItem,
} from '../../shared/types.ts';
import {
  getProtectedPackageReason,
  getUninstallCommandPreview,
  type UninstallBatchOutcome,
} from '../../shared/uninstall.ts';
import {
  MissingUpdatesBanner,
  collectMissingUpdatesForCategory,
} from './MissingUpdatesBanner.tsx';
import { StatusBadge } from './StatusBadge.tsx';

export { AssetHardwareTab } from './AssetHardwareTab.tsx';

export function AssetDriversTab({
  asset,
  assetUpdates = [],
  updates = [],
  onSelectUpdate,
}: {
  asset: Asset;
  assetUpdates?: AssetUpdate[];
  updates?: UpdateItem[];
  onSelectUpdate?: (update: UpdateItem) => void;
}) {
  const [query, setQuery] = useState('');
  const [classFilter, setClassFilter] = useState('ALL');
  const drivers = useMemo(() => asset.hardware?.drivers ?? [], [asset.hardware?.drivers]);

  const driverAssessments = useMemo(() => {
    return assetUpdates
      .map((au) => ({
        au,
        upd: updates.find((u) => u.id === au.updateId),
      }))
      .filter((entry): entry is { au: AssetUpdate; upd: UpdateItem } =>
        Boolean(entry.upd && entry.upd.updateType === 'Driver')
      );
  }, [assetUpdates, updates]);

  const missingDrivers = useMemo(
    () => collectMissingUpdatesForCategory(asset, 'Driver', assetUpdates, updates),
    [asset, assetUpdates, updates]
  );

  const deviceClasses = useMemo(
    () =>
      Array.from(
        new Set(drivers.map((d) => (d.deviceClass || 'Other').trim()).filter(Boolean))
      ).sort(),
    [drivers]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return drivers
      .filter((d) => {
        const cls = (d.deviceClass || 'Other').trim();
        if (classFilter !== 'ALL' && cls !== classFilter) return false;
        if (q) {
          return (
            d.deviceName.toLowerCase().includes(q) ||
            (d.deviceClass || '').toLowerCase().includes(q) ||
            (d.provider || '').toLowerCase().includes(q) ||
            (d.driverVersion || '').toLowerCase().includes(q) ||
            (d.signer || '').toLowerCase().includes(q) ||
            (d.infName || '').toLowerCase().includes(q) ||
            (d.hardwareId || '').toLowerCase().includes(q)
          );
        }
        return true;
      })
      .sort((a, b) => a.deviceName.localeCompare(b.deviceName));
  }, [drivers, query, classFilter]);

  const findAssessmentForDriver = (d: AssetDriverInfo) => {
    const devLower = d.deviceName.toLowerCase();
    return driverAssessments.find(({ au, upd }) => {
      if (au.detectedVersion && d.driverVersion && au.detectedVersion === d.driverVersion) {
        const matchProd = upd.affectedProducts.some((p) => {
          const pl = p.trim().toLowerCase();
          return pl.length >= 3 && (devLower.includes(pl) || pl.includes(devLower));
        });
        if (matchProd || au.evidence.toLowerCase().includes(devLower)) return true;
      }
      return upd.affectedProducts.some((p) => {
        const pl = p.trim().toLowerCase();
        return pl.length >= 4 && (devLower.includes(pl) || pl.includes(devLower));
      });
    });
  };

  const exportCsv = () => {
    const esc = (v: unknown) => {
      let s = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
      return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const headers = [
      'Device Name',
      'Class',
      'Provider',
      'Driver Version',
      'Driver Date',
      'Signer',
      'INF',
      'Hardware ID',
    ];
    const lines = [
      headers.join(','),
      ...filtered.map((d) =>
        [
          d.deviceName,
          d.deviceClass || '',
          d.provider || '',
          d.driverVersion || '',
          d.driverDate || '',
          d.signer || '',
          d.infName || '',
          d.hardwareId || '',
        ]
          .map(esc)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${asset.hostname}-drivers-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="space-y-3 text-xs">
      <MissingUpdatesBanner
        title="Missing / Available Drivers"
        emptyLabel="driver updates"
        items={missingDrivers}
        scannedAt={asset.pendingUpdatesScannedAt}
        note={asset.pendingUpdatesNote}
        onSelectUpdate={onSelectUpdate}
      />

      {driverAssessments.length > 0 && (
        <div className="rounded-lg border border-blue-200 bg-blue-50/70 p-3 space-y-2">
          <div className="font-semibold text-blue-950 flex items-center gap-1.5">
            <Cpu className="w-4 h-4 text-blue-700" />
            <span>Assessed Driver Updates ({driverAssessments.length})</span>
          </div>
          <div className="space-y-1.5">
            {driverAssessments.map(({ au, upd }) => (
              <div
                key={au.id}
                className="flex flex-wrap items-center justify-between gap-2 bg-white border border-blue-200/80 rounded px-2.5 py-1.5"
              >
                <div className="min-w-0">
                  {onSelectUpdate ? (
                    <button
                      type="button"
                      onClick={() => onSelectUpdate(upd)}
                      className="font-semibold text-blue-700 hover:underline text-left"
                    >
                      <span className="font-mono">{upd.externalId}</span> — {upd.title}
                    </button>
                  ) : (
                    <span className="font-semibold text-slate-900">
                      <span className="font-mono">{upd.externalId}</span> — {upd.title}
                    </span>
                  )}
                  <div className="text-[11px] font-mono text-slate-600 tabular-nums">
                    Installed: {au.detectedVersion ?? 'N/A'} → Target:{' '}
                    {au.targetVersion ?? upd.targetVersion}
                  </div>
                </div>
                <StatusBadge label={au.status} compact />
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by device class"
            value={classFilter}
            onChange={(e) => setClassFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
          >
            <option value="ALL">All Device Classes ({drivers.length})</option>
            {deviceClasses.map((cls) => (
              <option key={cls} value={cls}>
                {cls}
              </option>
            ))}
          </select>
        </div>
        <button
          type="button"
          disabled={filtered.length === 0}
          onClick={exportCsv}
          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-45"
        >
          <Download className="w-3 h-3" />
          <span>Export Drivers CSV</span>
        </button>
      </div>

      <div className="relative">
        <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search device name, class, provider, driver version, INF, or hardware ID..."
          className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-300"
        />
      </div>

      {drivers.length === 0 ? (
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-6 text-center text-slate-600 space-y-1">
          <div className="font-semibold text-slate-800">No signed device drivers collected yet</div>
          <p>
            Run a Manual Read-Only Scan on this Windows workstation or server to collect signed PnP
            drivers (`Win32_PnPSignedDriver`), versions, signers, and INF files.
          </p>
        </div>
      ) : (
        <div className="border border-slate-200 rounded-lg overflow-hidden">
          <div className="overflow-x-auto max-h-[54vh]">
            <table className="w-full text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 sticky top-0">
                <tr>
                  <th className="px-3 py-2 font-medium">Device / INF</th>
                  <th className="px-3 py-2 font-medium">Class</th>
                  <th className="px-3 py-2 font-medium">Provider / Signer</th>
                  <th className="px-3 py-2 font-medium">Driver Version / Date</th>
                  <th className="px-3 py-2 font-medium text-right">Update Check</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filtered.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                      No matching drivers for this filter.
                    </td>
                  </tr>
                ) : (
                  filtered.map((d, idx) => {
                    const assessed = findAssessmentForDriver(d);
                    return (
                      <tr key={`${d.deviceName}-${d.infName || idx}`} className="hover:bg-slate-50">
                        <td className="px-3 py-2 align-top">
                          <div className="font-medium text-slate-900">{d.deviceName}</div>
                          {(d.infName || d.hardwareId) && (
                            <div className="font-mono text-[10px] text-slate-500 truncate max-w-[240px]">
                              {d.infName || ''}
                              {d.infName && d.hardwareId ? ' · ' : ''}
                              {d.hardwareId || ''}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2 align-top text-slate-700 whitespace-nowrap">
                          {d.deviceClass || 'Other'}
                        </td>
                        <td className="px-3 py-2 align-top">
                          <div className="text-slate-800">{d.provider || 'Unknown'}</div>
                          {d.signer && (
                            <div className="text-[10px] text-slate-500 truncate max-w-[180px]">
                              Signed: {d.signer}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2 align-top font-mono text-[11px] tabular-nums whitespace-nowrap">
                          <div className="text-slate-900">{d.driverVersion || 'N/A'}</div>
                          <div className="text-[10px] text-slate-500">{d.driverDate || '—'}</div>
                        </td>
                        <td className="px-3 py-2 align-top text-right whitespace-nowrap">
                          {assessed ? (
                            <div className="inline-flex flex-col items-end gap-0.5">
                              <StatusBadge label={assessed.au.status} compact />
                              <span className="font-mono text-[10px] text-slate-500">
                                → {assessed.au.targetVersion ?? assessed.upd.targetVersion}
                              </span>
                            </div>
                          ) : (
                            <span className="text-[11px] text-slate-400">No advisory</span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

export function AssetSoftwareTab({
  asset,
  software,
  assetUpdates = [],
  updates = [],
  canOperate = false,
  readOnlyMode = false,
  onOpenSettings,
  onEnableManagedMode,
  onSelectUpdate,
  onUninstallSoftware,
}: {
  asset: Asset;
  software: InstalledSoftware[];
  assetUpdates?: AssetUpdate[];
  updates?: UpdateItem[];
  canOperate?: boolean;
  readOnlyMode?: boolean;
  onOpenSettings?: () => void;
  onEnableManagedMode?: () => Promise<void>;
  onSelectUpdate?: (update: UpdateItem) => void;
  onUninstallSoftware?: (
    items: InstalledSoftware[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
}) {
  const missingSoftware = useMemo(
    () => collectMissingUpdatesForCategory(asset, 'Software', assetUpdates, updates),
    [asset, assetUpdates, updates]
  );
  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | SoftwareSourceCategory>('ALL');
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [confirmTargets, setConfirmTargets] = useState<InstalledSoftware[]>([]);
  const [uninstallReason, setUninstallReason] = useState('');
  const [uninstalling, setUninstalling] = useState(false);
  const [enablingManaged, setEnablingManaged] = useState(false);
  const [actionOutcome, setActionOutcome] = useState<{
    kind: 'success' | 'error' | 'info';
    title: string;
    detail?: string | null;
  } | null>(null);

  useEffect(() => {
    setSelectedIds([]);
    setConfirmTargets([]);
    setActionOutcome(null);
  }, [asset.id]);

  useEffect(() => {
    const valid = new Set(software.map((s) => s.id));
    setSelectedIds((prev) => {
      const next = prev.filter((id) => valid.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [software]);

  const counts = useMemo(() => {
    const map: Record<string, number> = {
      ALL: software.length,
      Registry: 0,
      'Package Manager': 0,
      'On-Device': 0,
      Runtime: 0,
    };
    for (const s of software) {
      const cat = s.sourceCategory || 'On-Device';
      map[cat] = (map[cat] || 0) + 1;
    }
    return map;
  }, [software]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return software
      .filter((s) => {
        const cat = s.sourceCategory || 'On-Device';
        if (sourceFilter !== 'ALL' && cat !== sourceFilter) return false;
        if (
          q &&
          !s.name.toLowerCase().includes(q) &&
          !s.version.toLowerCase().includes(q) &&
          !s.vendor.toLowerCase().includes(q) &&
          !s.source.toLowerCase().includes(q) &&
          !(s.installPath || '').toLowerCase().includes(q)
        ) {
          return false;
        }
        return true;
      })
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [software, query, sourceFilter]);

  const selectableFiltered = useMemo(
    () => filtered.filter((s) => !getProtectedPackageReason(s.name)),
    [filtered]
  );

  const allVisibleSelectableChecked =
    selectableFiltered.length > 0 &&
    selectableFiltered.every((s) => selectedIds.includes(s.id));

  const selectedSoftwareRows = useMemo(
    () => software.filter((s) => selectedIds.includes(s.id)),
    [software, selectedIds]
  );

  const openConfirmFor = (items: InstalledSoftware[]) => {
    if (items.length === 0) return;
    setConfirmTargets(items);
    if (items.length === 1) {
      setUninstallReason(`Uninstall ${items[0].name} (${items[0].version}) from ${asset.hostname}`);
    } else {
      setUninstallReason(
        `Uninstall ${items.length} selected packages (${items.map((i) => i.name).slice(0, 3).join(', ')}${items.length > 3 ? '...' : ''}) from ${asset.hostname}`
      );
    }
  };

  const exportCsv = () => {
    const esc = (v: unknown) => {
      let s = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(s)) {
        s = `'${s}`;
      }
      return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const headers = ['Name', 'Version', 'Vendor / Publisher', 'Category', 'Source', 'Arch', 'Size (MB)', 'Install Path'];
    const lines = [
      headers.join(','),
      ...filtered.map((s) =>
        [
          s.name,
          s.version,
          s.vendor,
          s.sourceCategory || 'On-Device',
          s.source,
          s.architecture || '',
          s.sizeMb ?? '',
          s.installPath || '',
        ]
          .map(esc)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${asset.hostname}-software-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="space-y-3 text-xs">
      <MissingUpdatesBanner
        title="Missing / Available Software Updates"
        emptyLabel="software updates"
        items={missingSoftware}
        scannedAt={asset.pendingUpdatesScannedAt}
        note={asset.pendingUpdatesNote}
        onSelectUpdate={onSelectUpdate}
      />

      {readOnlyMode && onUninstallSoftware && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-amber-950 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
            <span>
              <strong>Read-Only Inventory Mode is active.</strong> Switch to Managed Mode to
              execute software uninstalls on this host.
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {onEnableManagedMode && (
              <button
                type="button"
                disabled={enablingManaged}
                onClick={async () => {
                  setEnablingManaged(true);
                  try {
                    await onEnableManagedMode();
                  } finally {
                    setEnablingManaged(false);
                  }
                }}
                className="px-2.5 py-1 rounded bg-emerald-700 text-white font-medium hover:bg-emerald-800 whitespace-nowrap disabled:opacity-50"
              >
                {enablingManaged ? 'Enabling...' : 'Enable Managed Mode'}
              </button>
            )}
            {onOpenSettings && (
              <button
                type="button"
                onClick={onOpenSettings}
                className="px-2.5 py-1 rounded border border-amber-300 bg-white text-amber-900 font-medium hover:bg-amber-100 whitespace-nowrap"
              >
                Open Settings
              </button>
            )}
          </div>
        </div>
      )}

      {actionOutcome && (
        <div
          className={`rounded-lg border px-3 py-2.5 flex items-start justify-between gap-2 ${
            actionOutcome.kind === 'error'
              ? 'border-red-300 bg-red-50 text-red-950'
              : actionOutcome.kind === 'info'
                ? 'border-blue-200 bg-blue-50 text-blue-950'
                : 'border-emerald-200 bg-emerald-50 text-emerald-950'
          }`}
        >
          <div className="space-y-1 min-w-0">
            <div className="font-semibold">{actionOutcome.title}</div>
            {actionOutcome.detail && (
              <div className="font-mono text-[11px] break-words whitespace-pre-wrap opacity-90">
                {actionOutcome.detail}
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setActionOutcome(null)}
            className="text-[11px] font-semibold shrink-0 hover:underline"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'Registry', 'Package Manager', 'On-Device', 'Runtime'] as const).map((cat) => (
            <button
              key={cat}
              onClick={() => setSourceFilter(cat)}
              className={`px-2.5 py-1 rounded border text-[11px] font-medium ${
                sourceFilter === cat
                  ? 'border-blue-600 bg-blue-50 text-blue-800'
                  : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
              }`}
            >
              {cat === 'ALL' ? 'All Sources' : cat} ({counts[cat] || 0})
            </button>
          ))}
        </div>
        <button
          disabled={filtered.length === 0}
          onClick={exportCsv}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-45"
        >
          <Download className="w-3 h-3" />
          <span>Export CSV</span>
        </button>
      </div>

      <div className="relative">
        <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search software name, exact version, publisher, source, or install path..."
          className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-300"
        />
      </div>

      {canOperate && onUninstallSoftware && selectedIds.length > 0 && (
        <div className="rounded-lg border border-blue-200 bg-blue-50 px-3 py-2 flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-blue-950 tabular-nums">
            {selectedIds.length} package(s) selected
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => openConfirmFor(selectedSoftwareRows)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800"
            >
              <Trash2 className="w-3 h-3" />
              <span>
                {readOnlyMode
                  ? `Preview Uninstall (${selectedIds.length})`
                  : `Uninstall Selected (${selectedIds.length})`}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSelectedIds([])}
              className="px-2 py-1 text-slate-600 hover:text-slate-900"
            >
              Clear
            </button>
          </div>
        </div>
      )}

      <div className="border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto max-h-[52vh]">
          <table className="w-full text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 sticky top-0">
              <tr>
                {canOperate && onUninstallSoftware && (
                  <th className="px-3 py-2 w-8">
                    <input
                      type="checkbox"
                      aria-label="Select all uninstallable software"
                      disabled={selectableFiltered.length === 0}
                      checked={allVisibleSelectableChecked}
                      onChange={() => {
                        if (allVisibleSelectableChecked) {
                          const visIds = new Set(selectableFiltered.map((s) => s.id));
                          setSelectedIds((prev) => prev.filter((id) => !visIds.has(id)));
                        } else {
                          setSelectedIds((prev) =>
                            Array.from(new Set([...prev, ...selectableFiltered.map((s) => s.id)]))
                          );
                        }
                      }}
                    />
                  </th>
                )}
                <th className="px-3 py-2 font-medium">Software / Package</th>
                <th className="px-3 py-2 font-medium">Exact Version</th>
                <th className="px-3 py-2 font-medium">Source</th>
                <th className="px-3 py-2 font-medium">Publisher</th>
                {onUninstallSoftware && (
                  <th className="px-3 py-2 font-medium text-right">Action</th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td
                    colSpan={(onUninstallSoftware ? 5 : 4) + (canOperate && onUninstallSoftware ? 1 : 0)}
                    className="px-4 py-8 text-center text-slate-500"
                  >
                    No matching software entries collected for this filter.
                  </td>
                </tr>
              ) : (
                filtered.map((sw) => {
                  const protectedReason = getProtectedPackageReason(sw.name);
                  const checked = selectedIds.includes(sw.id);
                  return (
                    <tr
                      key={sw.id}
                      className={`hover:bg-slate-50 ${checked ? 'bg-blue-50/40' : ''}`}
                    >
                      {canOperate && onUninstallSoftware && (
                        <td className="px-3 py-2 align-top">
                          <input
                            type="checkbox"
                            aria-label={`Select ${sw.name}`}
                            disabled={Boolean(protectedReason)}
                            title={protectedReason || `Select ${sw.name}`}
                            checked={checked}
                            onChange={() =>
                              setSelectedIds((prev) =>
                                prev.includes(sw.id)
                                  ? prev.filter((x) => x !== sw.id)
                                  : [...prev, sw.id]
                              )
                            }
                          />
                        </td>
                      )}
                      <td className="px-3 py-2 align-top">
                        <div className="font-medium text-slate-900">{sw.name}</div>
                        {sw.installPath && (
                          <div className="font-mono text-[10px] text-slate-500 truncate max-w-[220px]">
                            {sw.installPath}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 align-top font-mono text-[11px] text-slate-900 tabular-nums whitespace-nowrap">
                        <div>{sw.version}</div>
                        <div className="text-[10px] text-slate-500">
                          {sw.architecture || ''}
                          {sw.architecture && sw.sizeMb ? ' · ' : ''}
                          {sw.sizeMb ? `${sw.sizeMb} MB` : ''}
                        </div>
                      </td>
                      <td className="px-3 py-2 align-top">
                        <span className="inline-flex rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-medium text-slate-700 whitespace-nowrap">
                          {sw.sourceCategory || 'On-Device'}
                        </span>
                        <div className="font-mono text-[10px] text-slate-500 mt-0.5">
                          {sw.source}
                        </div>
                      </td>
                      <td className="px-3 py-2 align-top text-[11px] text-slate-600">
                        {sw.vendor}
                      </td>
                      {onUninstallSoftware && (
                        <td className="px-3 py-2 align-top text-right whitespace-nowrap">
                          {protectedReason ? (
                            <span
                              title={protectedReason}
                              className="text-[10px] text-slate-400"
                            >
                              Protected
                            </span>
                          ) : !canOperate ? (
                            <span className="text-[10px] text-slate-400">Read-only role</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => openConfirmFor([sw])}
                              className={`inline-flex items-center gap-1 px-2 py-1 rounded border text-[11px] font-medium ${
                                readOnlyMode
                                  ? 'border-amber-200 bg-amber-50 text-amber-800 hover:bg-amber-100'
                                  : 'border-red-200 bg-white text-red-700 hover:bg-red-50'
                              }`}
                            >
                              <Trash2 className="w-3 h-3" />
                              <span>{readOnlyMode ? 'Preview' : 'Uninstall'}</span>
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {confirmTargets.length > 0 && onUninstallSoftware && (
        <div className="rounded-lg border border-red-200 bg-red-50/70 p-3.5 space-y-2.5 text-xs">
          <div className="font-semibold text-red-950">
            {confirmTargets.length === 1
              ? `Confirm Uninstall: ${confirmTargets[0].name} (${confirmTargets[0].version}) on ${asset.hostname}`
              : `Confirm Uninstall: ${confirmTargets.length} packages on ${asset.hostname}`}
          </div>
          <div className="space-y-1 max-h-32 overflow-y-auto">
            {confirmTargets.map((item) => (
              <div
                key={item.id}
                className="font-mono text-[11px] text-slate-800 bg-white border border-red-200 rounded px-2.5 py-1.5"
              >
                {getUninstallCommandPreview(asset, item.name, item.sourceCategory)}
              </div>
            ))}
          </div>
          <input
            value={uninstallReason}
            onChange={(e) => setUninstallReason(e.target.value)}
            placeholder="Reason for removal..."
            className="w-full rounded border border-red-200 bg-white px-2.5 py-1.5"
          />
          {readOnlyMode && (
            <div className="rounded border border-amber-200 bg-amber-50 px-2.5 py-2 text-amber-950 flex flex-wrap items-center justify-between gap-2">
              <span>
                {onEnableManagedMode
                  ? 'Read-Only Mode is active. Click below to switch to Managed Mode and remove this software, or open Settings.'
                  : 'Read-Only Mode is active. An Administrator must enable Managed Mode in Settings to execute removal.'}
              </span>
              {onOpenSettings && (
                <button
                  type="button"
                  onClick={onOpenSettings}
                  className="px-2.5 py-1 rounded border border-amber-300 bg-white text-amber-900 font-medium hover:bg-amber-100"
                >
                  Open Settings
                </button>
              )}
            </div>
          )}
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setConfirmTargets([])}
              className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={
                (readOnlyMode && !onEnableManagedMode) ||
                uninstalling ||
                enablingManaged ||
                !uninstallReason.trim()
              }
              onClick={async () => {
                setUninstalling(true);
                setActionOutcome(null);
                try {
                  if (readOnlyMode && onEnableManagedMode) {
                    await onEnableManagedMode();
                  }
                  const outcome = await onUninstallSoftware(confirmTargets, uninstallReason.trim());
                  if (outcome?.cancelled) {
                    return;
                  }
                  if (outcome) {
                    const failedSet = new Set(outcome.failedPackageNames);
                    const succeededIds = new Set(
                      confirmTargets.filter((t) => !failedSet.has(t.name)).map((t) => t.id)
                    );
                    setSelectedIds((prev) => prev.filter((id) => !succeededIds.has(id)));
                    const parts = [
                      outcome.completedCount > 0 ? `${outcome.completedCount} removed` : null,
                      outcome.runningCount > 0 ? `${outcome.runningCount} queued to connector` : null,
                      outcome.pendingApprovalCount > 0
                        ? `${outcome.pendingApprovalCount} pending approval`
                        : null,
                      outcome.failedCount > 0 ? `${outcome.failedCount} failed` : null,
                    ].filter(Boolean);
                    setActionOutcome({
                      kind:
                        outcome.failedCount > 0 &&
                        outcome.completedCount === 0 &&
                        outcome.runningCount === 0
                          ? 'error'
                          : outcome.runningCount > 0 || outcome.pendingApprovalCount > 0
                            ? 'info'
                            : 'success',
                      title: `Uninstall result: ${parts.join(' · ') || 'Completed'}`,
                      detail: outcome.firstError,
                    });
                  } else {
                    const removedIds = new Set(confirmTargets.map((t) => t.id));
                    setSelectedIds((prev) => prev.filter((id) => !removedIds.has(id)));
                  }
                  setConfirmTargets([]);
                } catch (err) {
                  setActionOutcome({
                    kind: 'error',
                    title: 'Uninstall request failed',
                    detail: err instanceof Error ? err.message : 'Unable to execute uninstall.',
                  });
                } finally {
                  setUninstalling(false);
                }
              }}
              className="px-3 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800 disabled:opacity-45"
            >
              {readOnlyMode
                ? onEnableManagedMode
                  ? uninstalling
                    ? 'Enabling & Removing...'
                    : confirmTargets.length === 1
                      ? 'Enable Managed Mode & Uninstall'
                      : `Enable Managed Mode & Uninstall (${confirmTargets.length})`
                  : 'Locked (Read-Only Mode)'
                : uninstalling
                  ? 'Removing...'
                  : confirmTargets.length === 1
                    ? 'Confirm Uninstall'
                    : `Confirm Uninstall (${confirmTargets.length})`}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export function AssetMetadataEditor({
  asset,
  existingGroups,
  existingSubGroups = [],
  credentialRefs = [],
  onSave,
}: {
  asset: Asset;
  existingGroups: string[];
  existingSubGroups?: string[];
  credentialRefs?: CredentialRef[];
  onSave: (patch: {
    groupTag?: string;
    subGroupTag?: string;
    site?: string;
    department?: string;
    owner?: string;
    environment?: EnvironmentType;
    criticality?: Criticality;
    tags?: string[];
    internetFacing?: boolean;
    credentialRefId?: string | null;
  }) => Promise<void>;
}) {
  const [groupTag, setGroupTag] = useState(asset.groupTag || '');
  const [subGroupTag, setSubGroupTag] = useState(asset.subGroupTag || '');
  const [site, setSite] = useState(asset.site);
  const [department, setDepartment] = useState(asset.department);
  const [owner, setOwner] = useState(asset.owner);
  const [environment, setEnvironment] = useState<EnvironmentType>(asset.environment);
  const [criticality, setCriticality] = useState<Criticality>(asset.criticality);
  const [tagsText, setTagsText] = useState((asset.tags || []).join(', '));
  const [internetFacing, setInternetFacing] = useState(Boolean(asset.internetFacing));
  const [credentialRefId, setCredentialRefId] = useState(asset.credentialRefId || '');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setCredentialRefId(asset.credentialRefId || '');
  }, [asset.credentialRefId]);

  return (
    <section className="rounded-lg border border-slate-200 p-4 space-y-3 text-xs bg-white">
      <div className="font-semibold text-slate-900">
        Asset Grouping &amp; Classification (Inventory Only)
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Asset Group</label>
          <input
            list="drawer-group-list"
            value={groupTag}
            onChange={(e) => setGroupTag(e.target.value)}
            placeholder="e.g. Workstations"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
          <datalist id="drawer-group-list">
            {existingGroups.map((g) => (
              <option key={g} value={g} />
            ))}
          </datalist>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Sub-Group</label>
          <input
            list="drawer-subgroup-list"
            value={subGroupTag}
            onChange={(e) => setSubGroupTag(e.target.value)}
            placeholder="e.g. Finance / Win11"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
          <datalist id="drawer-subgroup-list">
            {existingSubGroups.map((sg) => (
              <option key={sg} value={sg} />
            ))}
          </datalist>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Site</label>
          <input
            value={site}
            onChange={(e) => setSite(e.target.value)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Department</label>
          <input
            value={department}
            onChange={(e) => setDepartment(e.target.value)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Owner</label>
          <input
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Environment</label>
          <select
            value={environment}
            onChange={(e) => setEnvironment(e.target.value as EnvironmentType)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5 bg-white"
          >
            <option value="Production">Production</option>
            <option value="Staging">Staging</option>
            <option value="Corporate">Corporate</option>
            <option value="Lab">Lab</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Criticality</label>
          <select
            value={criticality}
            onChange={(e) => setCriticality(e.target.value as Criticality)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5 bg-white"
          >
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>
        <div className="sm:col-span-2">
          <label className="block text-[11px] text-slate-500 mb-1">
            Bound Credential Profile (Vault Ref)
          </label>
          <select
            value={credentialRefId}
            onChange={(e) => setCredentialRefId(e.target.value)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5 bg-white"
          >
            <option value="">Unassigned (use discovery defaults)</option>
            {credentialRefs.map((cr) => (
              <option key={cr.id} value={cr.id}>
                {cr.name} — {cr.protocol}
                {cr.username ? ` (${cr.username})` : ''}
              </option>
            ))}
          </select>
          {credentialRefs.length > 0 && !credentialRefId && (
            <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
              {credentialRefs.length} credential{credentialRefs.length === 1 ? '' : 's'} available
              in the vault — select one above and click Save to bind this device.
            </p>
          )}
        </div>
        <div className="sm:col-span-2">
          <label className="block text-[11px] text-slate-500 mb-1">Tags (comma-separated)</label>
          <input
            value={tagsText}
            onChange={(e) => setTagsText(e.target.value)}
            placeholder="e.g. floor-2, finance, windows-11"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono"
          />
        </div>
        <label className="sm:col-span-2 flex items-center gap-2 rounded border border-slate-200 px-2.5 py-2 bg-slate-50 cursor-pointer">
          <input
            type="checkbox"
            checked={internetFacing}
            onChange={(e) => setInternetFacing(e.target.checked)}
          />
          <span className="text-slate-800">
            <span className="font-medium">Internet-Facing / DMZ Exposure</span>
            <span className="text-slate-500 ml-1">
              — adds +4 priority risk weight when exposed to open CVEs
            </span>
          </span>
        </label>
      </div>
      <div className="flex justify-end">
        <button
          disabled={saving}
          onClick={async () => {
            setSaving(true);
            try {
              await onSave({
                groupTag: groupTag.trim(),
                subGroupTag: subGroupTag.trim(),
                site: site.trim(),
                department: department.trim(),
                owner: owner.trim(),
                environment,
                criticality,
                internetFacing,
                credentialRefId: credentialRefId || null,
                tags: tagsText
                  .split(',')
                  .map((t) => t.trim())
                  .filter(Boolean),
              });
            } finally {
              setSaving(false);
            }
          }}
          className="px-3.5 py-1.5 rounded-lg bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-50"
        >
          {saving ? 'Saving...' : 'Save Grouping & Metadata'}
        </button>
      </div>
    </section>
  );
}
