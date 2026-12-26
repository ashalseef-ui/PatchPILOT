import { ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, Search } from 'lucide-react';
import type { Asset } from '../../../shared/types/index.ts';
import type { FleetMatrixRow } from '../../utils/dashboardAnalytics.ts';
import type { NavView } from '../../types/nav.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';
import { MicroMeter } from './DashboardCharts.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';
import type { DashboardAnalyticsResult } from './DashboardKpiStrip.tsx';

export type MatrixSortField = 'risk' | 'compliance' | 'hostname' | 'disk' | 'lastScan';

export function DashboardPostureMatrix({
  totalAssetsCount,
  analytics,
  filteredMatrixRows,
  matrixFilter,
  onChangeMatrixFilter,
  matrixSearch,
  onChangeMatrixSearch,
  matrixSortField,
  matrixSortDir,
  onToggleMatrixSort,
  showAllMatrix,
  onToggleShowAllMatrix,
  onSelectAsset,
  onNavigate,
}: {
  totalAssetsCount: number;
  analytics: DashboardAnalyticsResult;
  filteredMatrixRows: FleetMatrixRow[];
  matrixFilter: 'all' | 'exposed' | 'attention' | 'reboots';
  onChangeMatrixFilter: (next: 'all' | 'exposed' | 'attention' | 'reboots') => void;
  matrixSearch: string;
  onChangeMatrixSearch: (q: string) => void;
  matrixSortField: MatrixSortField;
  matrixSortDir: 'asc' | 'desc';
  onToggleMatrixSort: (field: MatrixSortField) => void;
  showAllMatrix: boolean;
  onToggleShowAllMatrix: () => void;
  onSelectAsset: (asset: Asset) => void;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
}) {
  const renderSortIcon = (field: MatrixSortField) => {
    if (matrixSortField !== field) {
      return <ArrowUpDown className="w-3 h-3 text-slate-300" />;
    }
    return matrixSortDir === 'asc' ? (
      <ArrowUp className="w-3 h-3 text-blue-700" />
    ) : (
      <ArrowDown className="w-3 h-3 text-blue-700" />
    );
  };

  return (
    <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
      <div className="px-3 py-2 border-b border-slate-100 flex flex-col lg:flex-row lg:items-center justify-between gap-2">
        <div className="space-y-1.5">
          <div className="flex items-center gap-3">
            <h3 className="text-sm font-semibold text-slate-900">Scoped endpoint posture matrix</h3>
            <span className="text-xs text-slate-500 tabular-nums">
              {filteredMatrixRows.length} host{filteredMatrixRows.length === 1 ? '' : 's'}
            </span>
          </div>
          <SectionTabs
            ariaLabel="Endpoint matrix posture filters"
            active={matrixFilter}
            onChange={onChangeMatrixFilter}
            tabs={[
              { id: 'all', label: 'All scoped', count: analytics.matrixRows.length },
              {
                id: 'exposed',
                label: 'Exposed',
                count: analytics.matrixRows.filter(
                  (r) => r.openPairsCount > 0 || r.openCriticalCount > 0
                ).length,
              },
              {
                id: 'attention',
                label: 'Attention',
                count: analytics.attentionAssets.length,
              },
              {
                id: 'reboots',
                label: 'Reboot pending',
                count: analytics.rebootRequiredHosts.length,
              },
            ]}
          />
        </div>

        <div className="flex items-center gap-2">
          <div className="relative w-full sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={matrixSearch}
              onChange={(e) => onChangeMatrixSearch(e.target.value)}
              placeholder="Search hostname, IP, OS, site…"
              aria-label="Search endpoint posture table"
              className="w-full rounded-md border border-slate-200 bg-white pl-8 pr-2.5 py-1.5 text-xs text-slate-700 placeholder:text-slate-400 focus:outline-none focus:border-blue-500"
            />
          </div>
          <button
            type="button"
            onClick={() => onNavigate('assets')}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <span>Full inventory</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {filteredMatrixRows.length === 0 ? (
        <div className="py-6 px-4 text-center text-xs text-slate-500">
          {totalAssetsCount === 0
            ? 'No endpoints inventoried yet. Run a host scan or network discovery to populate fleet telemetry.'
            : 'No endpoints match the selected posture filter or search query.'}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-100 bg-slate-50/70 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                <th scope="col" className="py-1.5 px-3">
                  <button
                    type="button"
                    onClick={() => onToggleMatrixSort('hostname')}
                    className="inline-flex items-center gap-1 hover:text-slate-900"
                  >
                    <span>Endpoint</span>
                    {renderSortIcon('hostname')}
                  </button>
                </th>
                <th scope="col" className="py-1.5 px-2.5">Role &amp; OS</th>
                <th scope="col" className="py-1.5 px-2.5">Health</th>
                <th scope="col" className="py-1.5 px-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => onToggleMatrixSort('compliance')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto"
                  >
                    <span>Compliance</span>
                    {renderSortIcon('compliance')}
                  </button>
                </th>
                <th scope="col" className="py-1.5 px-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => onToggleMatrixSort('risk')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto"
                  >
                    <span>Open gaps</span>
                    {renderSortIcon('risk')}
                  </button>
                </th>
                <th scope="col" className="py-1.5 px-2.5 text-right">Apps</th>
                <th scope="col" className="py-1.5 px-2.5 text-right">
                  <button
                    type="button"
                    onClick={() => onToggleMatrixSort('disk')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto"
                  >
                    <span>Worst disk</span>
                    {renderSortIcon('disk')}
                  </button>
                </th>
                <th scope="col" className="py-1.5 px-3 text-right">
                  <button
                    type="button"
                    onClick={() => onToggleMatrixSort('lastScan')}
                    className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto"
                  >
                    <span>Last scan</span>
                    {renderSortIcon('lastScan')}
                  </button>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {(showAllMatrix ? filteredMatrixRows : filteredMatrixRows.slice(0, 10)).map((row) => (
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
                  className="hover:bg-slate-50/80 cursor-pointer transition-colors focus-visible:bg-blue-50/50"
                >
                  <td className="py-1.5 px-3 max-w-[220px]">
                    <div className="font-medium text-slate-900 truncate">{row.asset.hostname}</div>
                    <div className="text-[11px] text-slate-500 font-mono truncate tabular-nums">
                      {row.asset.ipAddresses[0] || 'No IP'} · {row.asset.site}
                      {row.asset.groupTag ? ` · ${row.asset.groupTag}` : ''}
                    </div>
                  </td>
                  <td className="py-1.5 px-2.5 max-w-[200px]">
                    <div className="text-slate-800 truncate">{row.asset.assetType}</div>
                    <div className="text-[11px] text-slate-500 truncate">{row.osLabel}</div>
                  </td>
                  <td className="py-1.5 px-2.5">
                    <div className="flex flex-col gap-0.5">
                      <StatusBadge label={row.effectiveHealth} compact />
                      {row.rebootPending && (
                        <span className="text-[10px] font-medium text-amber-700">
                          Reboot pending
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-1.5 px-2.5 text-right">
                    <MicroMeter percent={row.compliancePct} invertTone={false} />
                  </td>
                  <td className="py-1.5 px-2.5 text-right font-mono tabular-nums whitespace-nowrap">
                    {row.openCriticalCount > 0 ? (
                      <span className="font-semibold text-red-700">
                        {row.openCriticalCount} crit
                      </span>
                    ) : (
                      <span className="text-slate-400">0 crit</span>
                    )}
                    <span className="text-slate-400"> / {row.openPairsCount}</span>
                  </td>
                  <td className="py-1.5 px-2.5 text-right font-mono text-slate-700 tabular-nums">
                    {row.softwareCount}
                  </td>
                  <td className="py-1.5 px-2.5 text-right">
                    <MicroMeter percent={row.worstVolumePct} invertTone />
                  </td>
                  <td className="py-1.5 px-3 text-right font-mono text-[11px] text-slate-500 tabular-nums whitespace-nowrap">
                    {row.lastScanLabel}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {filteredMatrixRows.length > 10 && (
        <div className="px-3 py-1.5 border-t border-slate-100 flex items-center justify-between text-xs bg-slate-50/40">
          <span className="text-slate-500 tabular-nums">
            Showing {showAllMatrix ? filteredMatrixRows.length : 10} of{' '}
            {filteredMatrixRows.length} scoped endpoints
          </span>
          <button
            type="button"
            onClick={onToggleShowAllMatrix}
            className="font-medium text-blue-700 hover:underline"
          >
            {showAllMatrix ? 'Show top 10' : `Show all ${filteredMatrixRows.length}`}
          </button>
        </div>
      )}
    </section>
  );
}
