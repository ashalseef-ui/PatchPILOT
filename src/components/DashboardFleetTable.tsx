import { ArrowUpDown, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { Asset } from '../../shared/types.ts';
import type { FleetMatrixRow } from '../utils/dashboardAnalytics.ts';
import { StatusBadge } from './StatusBadge.tsx';
import { MicroMeter } from './ui/DashboardCharts.tsx';

type SortKey = 'hostname' | 'ramGb' | 'diskUsedPct' | 'softwareCount' | 'openCriticalCount' | 'lastScanAgeHours';

export function DashboardFleetTable({
  rows,
  onSelectAsset,
  onOpenAllAssets,
}: {
  rows: FleetMatrixRow[];
  onSelectAsset: (asset: Asset) => void;
  onOpenAllAssets: () => void;
}) {
  const [search, setSearch] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('diskUsedPct');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir(key === 'hostname' ? 'asc' : 'desc');
    }
  };

  const visibleRows = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = q
      ? rows.filter(
          (r) =>
            r.asset.hostname.toLowerCase().includes(q) ||
            r.asset.ipAddresses.some((ip) => ip.includes(q)) ||
            r.osLabel.toLowerCase().includes(q) ||
            (r.asset.groupTag || '').toLowerCase().includes(q) ||
            r.asset.site.toLowerCase().includes(q)
        )
      : rows;

    return [...filtered]
      .sort((a, b) => {
        let cmp = 0;
        if (sortKey === 'hostname') cmp = a.asset.hostname.localeCompare(b.asset.hostname);
        else if (sortKey === 'ramGb') cmp = a.ramGb - b.ramGb;
        else if (sortKey === 'diskUsedPct') cmp = (a.worstVolumePct ?? -1) - (b.worstVolumePct ?? -1);
        else if (sortKey === 'softwareCount') cmp = a.softwareCount - b.softwareCount;
        else if (sortKey === 'openCriticalCount') cmp = a.openCriticalCount - b.openCriticalCount;
        else if (sortKey === 'lastScanAgeHours') {
          cmp = (a.lastScanAgeHours ?? Number.POSITIVE_INFINITY) - (b.lastScanAgeHours ?? Number.POSITIVE_INFINITY);
        }
        return sortDir === 'asc' ? cmp : -cmp;
      })
      .slice(0, 15);
  }, [rows, search, sortKey, sortDir]);

  const HeaderBtn = ({
    label,
    col,
    align = 'left',
  }: {
    label: string;
    col: SortKey;
    align?: 'left' | 'right';
  }) => (
    <button
      type="button"
      onClick={() => toggleSort(col)}
      className={`inline-flex items-center gap-1 font-semibold uppercase tracking-wide text-[10px] hover:text-slate-900 transition-colors ${
        sortKey === col ? 'text-blue-700' : 'text-slate-500'
      } ${align === 'right' ? 'ml-auto' : ''}`}
    >
      <span>{label}</span>
      <ArrowUpDown className="w-3 h-3 opacity-60" />
    </button>
  );

  return (
    <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
      <div className="px-4 py-3 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">Asset Health Matrix</h3>
          <p className="text-[11px] text-slate-500 tabular-nums">
            Showing top {visibleRows.length} of {rows.length} scoped asset(s) · Click any row to inspect hardware &amp; software
          </p>
        </div>
        <div className="flex items-center gap-2 w-full sm:w-auto">
          <div className="relative flex-1 sm:flex-initial">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" aria-hidden="true" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search host, IP, OS…"
              aria-label="Filter asset health matrix"
              className="pl-8 pr-3 py-1.5 rounded-md border border-slate-300 text-xs w-full sm:w-48"
            />
          </div>
          <button
            type="button"
            onClick={onOpenAllAssets}
            className="px-2.5 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
          >
            Full Table
          </button>
        </div>
      </div>

      {visibleRows.length === 0 ? (
        <div className="p-8 text-center text-xs text-slate-500">
          {rows.length === 0
            ? 'No assets match the active dashboard scope.'
            : 'No assets match the matrix search filter.'}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200">
              <tr>
                <th
                  className="px-4 py-2.5"
                  aria-sort={sortKey === 'hostname' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
                >
                  <HeaderBtn label="Hostname" col="hostname" />
                </th>
                <th className="px-3 py-2.5 text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                  OS / Build
                </th>
                <th className="px-3 py-2.5 text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                  Group / Site
                </th>
                <th
                  className="px-3 py-2.5 text-right"
                  aria-sort={sortKey === 'ramGb' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
                >
                  <HeaderBtn label="RAM" col="ramGb" align="right" />
                </th>
                <th
                  className="px-3 py-2.5 text-right"
                  aria-sort={sortKey === 'diskUsedPct' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
                >
                  <HeaderBtn label="Peak Vol" col="diskUsedPct" align="right" />
                </th>
                <th
                  className="px-3 py-2.5 text-right"
                  aria-sort={sortKey === 'softwareCount' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
                >
                  <HeaderBtn label="Software" col="softwareCount" align="right" />
                </th>
                <th
                  className="px-3 py-2.5 text-right"
                  aria-sort={sortKey === 'openCriticalCount' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
                >
                  <HeaderBtn label="Crit. CVEs" col="openCriticalCount" align="right" />
                </th>
                <th
                  className="px-3 py-2.5 text-right"
                  aria-sort={sortKey === 'lastScanAgeHours' ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}
                >
                  <HeaderBtn label="Last Scan" col="lastScanAgeHours" align="right" />
                </th>
                <th className="px-4 py-2.5 text-right text-[10px] font-semibold uppercase tracking-wide text-slate-500">
                  Health
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {visibleRows.map((row) => (
                <tr
                  key={row.asset.id}
                  tabIndex={0}
                  onClick={() => onSelectAsset(row.asset)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onSelectAsset(row.asset);
                    }
                  }}
                  aria-label={`Inspect ${row.asset.hostname}`}
                  className="cursor-pointer hover:bg-slate-50 focus:outline-none focus-visible:bg-blue-50 focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-blue-500 transition-colors"
                >
                  <td className="px-4 py-2.5">
                    <div className="font-medium text-slate-900">{row.asset.hostname}</div>
                    <div className="font-mono text-[10px] text-slate-400 tabular-nums">
                      {row.asset.ipAddresses[0] || 'No IP'} · {row.asset.assetType}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 text-slate-700 max-w-[200px] truncate">
                    <div>{row.osLabel}</div>
                    {row.asset.hardware?.osBuild && (
                      <div className="font-mono text-[10px] text-slate-400 tabular-nums">
                        Build {row.asset.hardware.osBuild}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-slate-600">
                    <div className="truncate max-w-[150px]">{row.asset.groupTag || 'Ungrouped'}</div>
                    <div className="text-[10px] text-slate-400 truncate max-w-[150px]">
                      {row.asset.site}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-800 whitespace-nowrap">
                    {row.ramGb > 0 ? `${row.ramGb.toFixed(1)} GB` : '—'}
                  </td>
                  <td className="px-3 py-2.5 text-right whitespace-nowrap">
                    <MicroMeter percent={row.worstVolumePct} />
                    {row.worstVolumeMount && (
                      <div className="font-mono text-[10px] text-slate-400 truncate max-w-[110px] ml-auto">
                        {row.worstVolumeMount}
                        {row.diskUsedPct !== null && row.diskUsedPct !== row.worstVolumePct
                          ? ` (avg ${row.diskUsedPct}%)`
                          : ''}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono tabular-nums text-slate-800">
                    {row.softwareCount.toLocaleString()}
                  </td>
                  <td
                    className={`px-3 py-2.5 text-right font-mono tabular-nums font-semibold ${
                      row.openCriticalCount > 0 ? 'text-red-700' : 'text-slate-400'
                    }`}
                  >
                    {row.openCriticalCount}
                  </td>
                  <td className="px-3 py-2.5 text-right font-mono text-[11px] tabular-nums text-slate-600 whitespace-nowrap">
                    {row.lastScanLabel}
                  </td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap">
                    <StatusBadge label={row.effectiveHealth} compact />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
