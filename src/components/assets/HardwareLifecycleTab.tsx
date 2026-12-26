import { Download, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { summarizeFleetHardwareLifecycle } from '../../../shared/hardwareLifecycle.ts';
import type { Asset } from '../../../shared/types/index.ts';
import { escapeCsvCell } from '../../../shared/utils.ts';
import type { WorkspacePayload } from '../../api.ts';
import { downloadBlob } from '../../utils/download.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

type LifecycleFilter =
  | 'all'
  | 'action_required'
  | 'warranty'
  | 'bios'
  | 'disk_os';

export function HardwareLifecycleTab({
  workspace,
  onSelectAsset,
}: {
  workspace: WorkspacePayload;
  onSelectAsset: (asset: Asset) => void;
}) {
  const [filter, setFilter] = useState<LifecycleFilter>('all');
  const [search, setSearch] = useState('');

  const hasActiveFilters = filter !== 'all' || search.length > 0;
  const resetFilters = () => {
    setFilter('all');
    setSearch('');
  };

  const fleet = useMemo(
    () => summarizeFleetHardwareLifecycle(workspace.assets),
    [workspace.assets]
  );

  const assetMap = useMemo(
    () => new Map(workspace.assets.map((a) => [a.id, a])),
    [workspace.assets]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return fleet.assessments
      .filter((row) => {
        if (filter === 'action_required') {
          if (row.overallHealth === 'Healthy') return false;
        } else if (filter === 'warranty') {
          if (row.warrantyStatus !== 'Expired' && row.warrantyStatus !== 'Expiring Soon') {
            return false;
          }
        } else if (filter === 'bios') {
          if (row.biosHealth !== 'Outdated' && row.biosHealth !== 'Aging') return false;
        } else if (filter === 'disk_os') {
          if (
            row.diskHealth !== 'Low Space' &&
            row.diskHealth !== 'SMART Warning' &&
            row.osSupportStatus !== 'End of Life' &&
            row.osSupportStatus !== 'End of Support Soon'
          ) {
            return false;
          }
        }
        if (!q) return true;
        return (
          row.hostname.toLowerCase().includes(q) ||
          row.site.toLowerCase().includes(q) ||
          row.manufacturer.toLowerCase().includes(q) ||
          row.model.toLowerCase().includes(q) ||
          row.serialNumber.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const rank = (h: string) =>
          h === 'Action Required' ? 0 : h === 'Attention Needed' ? 1 : 2;
        return (
          rank(a.overallHealth) - rank(b.overallHealth) ||
          a.hostname.localeCompare(b.hostname)
        );
      });
  }, [fleet.assessments, filter, search]);

  const handleExportCsv = () => {
    const header = [
      'Hostname',
      'Site',
      'Type',
      'Manufacturer',
      'Model',
      'Serial Number',
      'Overall Health',
      'Warranty Status',
      'Warranty End Date',
      'Purchase Date',
      'Age (Years)',
      'OS Support Status',
      'EoL Date',
      'BIOS Version',
      'BIOS Release Date',
      'BIOS Health',
      'Disk Health',
      'Min Free Disk (GB)',
      'Max Disk Used (%)',
      'Notes',
    ].join(',');
    const lines = filtered.map((r) =>
      [
        r.hostname,
        r.site,
        r.assetType,
        r.manufacturer,
        r.model,
        r.serialNumber,
        r.overallHealth,
        r.warrantyStatus,
        r.warrantyEndDate ?? '',
        r.purchaseDate ?? '',
        r.ageYears ?? '',
        r.osSupportStatus,
        r.eolDate ?? '',
        r.biosVersion ?? '',
        r.biosReleaseDate ?? '',
        r.biosHealth,
        r.diskHealth,
        r.minDiskFreeGb ?? '',
        r.maxDiskUsedPct ?? '',
        r.reasons.join('; '),
      ]
        .map((v) => escapeCsvCell(v))
        .join(',')
    );
    const csv = [header, ...lines].join('\n');
    downloadBlob(
      new Blob([csv], { type: 'text/csv;charset=utf-8;' }),
      `seefpatchpulse-hardware-lifecycle-${new Date().toISOString().slice(0, 10)}.csv`
    );
  };

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        <div className="rounded-lg border border-slate-200 bg-white p-3">
          <div className="text-[11px] text-slate-500">Expired Warranty</div>
          <div
            className={`text-xl font-bold mt-0.5 tabular-nums ${
              fleet.warrantyExpiredCount > 0 ? 'text-red-700' : 'text-slate-900'
            }`}
          >
            {fleet.warrantyExpiredCount}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
            {fleet.warrantyUnsetCount} without date
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-3">
          <div className="text-[11px] text-slate-500">Expiring Within 90 Days</div>
          <div
            className={`text-xl font-bold mt-0.5 tabular-nums ${
              fleet.warrantyExpiringSoonCount > 0 ? 'text-amber-700' : 'text-slate-900'
            }`}
          >
            {fleet.warrantyExpiringSoonCount}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
            {fleet.warrantyActiveCount} active warranties
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-3">
          <div className="text-[11px] text-slate-500">Outdated BIOS (&ge; 5 yrs)</div>
          <div
            className={`text-xl font-bold mt-0.5 tabular-nums ${
              fleet.biosOutdatedCount > 0 ? 'text-amber-700' : 'text-slate-900'
            }`}
          >
            {fleet.biosOutdatedCount}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Based on BIOS release date
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-3">
          <div className="text-[11px] text-slate-500">Disk &amp; OS Attention</div>
          <div
            className={`text-xl font-bold mt-0.5 tabular-nums ${
              fleet.lowDiskOrSmartCount + fleet.osNearEolOrEolCount > 0
                ? 'text-red-700'
                : 'text-emerald-700'
            }`}
          >
            {fleet.lowDiskOrSmartCount + fleet.osNearEolOrEolCount}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
            {fleet.lowDiskOrSmartCount} disk · {fleet.osNearEolOrEolCount} OS EoL
          </div>
        </div>
      </div>

      <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="px-3.5 py-2.5 border-b border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            {(
              [
                ['all', 'All'],
                ['action_required', 'Attention / Action'],
                ['warranty', 'Warranty Expiring'],
                ['bios', 'Aging / Outdated BIOS'],
                ['disk_os', 'Disk & OS EoL'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(key)}
                className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                  filter === key
                    ? 'bg-blue-700 text-white'
                    : 'bg-white border border-slate-200 text-slate-700 hover:bg-slate-50'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                aria-label="Filter hardware lifecycle hosts"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search hostname, serial, model…"
                className="pl-7 pr-2.5 py-1 text-xs rounded-md border border-slate-300 bg-white w-52"
              />
            </div>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="px-2.5 py-1 rounded-md border border-blue-300 bg-blue-50 text-xs font-medium text-blue-800 hover:bg-blue-100 whitespace-nowrap"
              >
                Reset Filters
              </button>
            )}
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {filtered.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500 space-y-2">
            <div>
              {workspace.assets.length === 0
                ? 'No endpoints enrolled yet. Discover devices first to inspect hardware lifecycle.'
                : 'No endpoints match the selected lifecycle filter.'}
            </div>
            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Reset Filters
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3.5 py-2 font-medium">Endpoint</th>
                  <th scope="col" className="px-3.5 py-2 font-medium">Hardware / Serial</th>
                  <th scope="col" className="px-3.5 py-2 font-medium">Warranty</th>
                  <th scope="col" className="px-3.5 py-2 font-medium">BIOS Age</th>
                  <th scope="col" className="px-3.5 py-2 font-medium">Disk &amp; OS</th>
                  <th scope="col" className="px-3.5 py-2 font-medium">Lifecycle</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filtered.map((row) => {
                  const asset = assetMap.get(row.assetId);
                  return (
                    <tr key={row.assetId} className="hover:bg-slate-50/70">
                      <td className="px-3.5 py-2.5 align-top">
                        {asset ? (
                          <button
                            type="button"
                            onClick={() => onSelectAsset(asset)}
                            className="font-mono font-semibold text-blue-700 hover:underline text-left"
                          >
                            {row.hostname}
                          </button>
                        ) : (
                          <span className="font-mono font-semibold text-slate-900">
                            {row.hostname}
                          </span>
                        )}
                        <div className="text-[11px] text-slate-500">{row.site}</div>
                      </td>
                      <td className="px-3.5 py-2.5 align-top">
                        <div className="text-slate-900 font-medium">
                          {row.manufacturer} {row.model}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500">
                          {row.serialNumber}
                          {row.ageYears !== null ? ` · ${row.ageYears}y old` : ''}
                        </div>
                      </td>
                      <td className="px-3.5 py-2.5 align-top tabular-nums">
                        <StatusBadge label={row.warrantyStatus} compact />
                        {row.warrantyEndDate && (
                          <div className="font-mono text-[11px] text-slate-500 mt-1">
                            {row.warrantyEndDate}
                          </div>
                        )}
                      </td>
                      <td className="px-3.5 py-2.5 align-top tabular-nums">
                        <div className="font-medium text-slate-800">{row.biosHealth}</div>
                        <div className="font-mono text-[11px] text-slate-500">
                          {row.biosVersion || 'N/A'}
                          {row.biosAgeYears !== null ? ` · ${row.biosAgeYears}y` : ''}
                        </div>
                      </td>
                      <td className="px-3.5 py-2.5 align-top tabular-nums">
                        <div className="text-slate-800">
                          {row.diskHealth}
                          {row.minDiskFreeGb !== null ? ` (${row.minDiskFreeGb} GB free)` : ''}
                        </div>
                        <div className="text-[11px] text-slate-500">OS: {row.osSupportStatus}</div>
                      </td>
                      <td className="px-3.5 py-2.5 align-top">
                        <StatusBadge label={row.overallHealth} compact />
                        {row.reasons.length > 0 && (
                          <div className="text-[11px] text-slate-600 mt-1 max-w-xs">
                            {row.reasons.join(' · ')}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
