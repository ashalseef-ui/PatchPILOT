import { Play, Square } from 'lucide-react';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import type { RankedVulnerabilityRow, RiskTier } from '../../../shared/risk.ts';
import type { UpdateItem } from '../../../shared/types/index.ts';
import { useActiveScan } from '../../utils/activityStore.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

function tierTextColor(tier: RiskTier): string {
  if (tier === 'Critical') return 'text-red-700';
  if (tier === 'High') return 'text-amber-700';
  if (tier === 'Medium') return 'text-blue-700';
  return 'text-slate-600';
}

export function RiskPriorityList({
  filtered,
  totalRowsCount,
  hasActiveFilters,
  canOperate,
  syncing,
  onSyncFeeds,
  onResetFilters,
  onSelectUpdate,
  onScheduleDeployment,
}: {
  filtered: RankedVulnerabilityRow[];
  totalRowsCount: number;
  hasActiveFilters: boolean;
  canOperate: boolean;
  syncing: boolean;
  onSyncFeeds: () => Promise<void>;
  onResetFilters: () => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onScheduleDeployment?: (updateId: string) => void;
}) {
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const scanActive = syncing || Boolean(activeScan);

  return (
    <>
      {/* Desktop Table */}
      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium w-24">Risk</th>
                <th scope="col" className="px-3 py-2 font-medium">Update</th>
                <th scope="col" className="px-3 py-2 font-medium w-28">Affected</th>
                <th scope="col" className="px-3 py-2 font-medium w-28">Storage</th>
                <th scope="col" className="px-3 py-2 font-medium text-right w-36">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500 space-y-2.5">
                    <div>
                      {totalRowsCount === 0
                        ? 'No security advisories loaded yet.'
                        : 'No updates match your filters.'}
                    </div>
                    <div className="flex items-center justify-center gap-2">
                      {totalRowsCount === 0 && canOperate && (
                        <>
                          <button
                            type="button"
                            disabled={scanActive}
                            onClick={onSyncFeeds}
                            title={activeScan ? `${activeScan.title} is already running` : 'Sync threat feeds & refresh matches'}
                            className="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
                          >
                            {syncing ? 'Checking…' : activeScan ? 'Scan Running…' : 'Run Threat Check'}
                          </button>
                          {scanActive && (
                            <button
                              type="button"
                              disabled={stoppingScan}
                              onClick={() => void stopActiveScan()}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 disabled:opacity-60"
                            >
                              <Square className="w-3 h-3 fill-current" />
                              <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
                            </button>
                          )}
                        </>
                      )}
                      {hasActiveFilters && (
                        <button
                          type="button"
                          onClick={onResetFilters}
                          className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                        >
                          Reset Filters
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ) : (
                filtered.map((row) => {
                  const upd = row.update;
                  const meta = [
                    upd.severity,
                    upd.knownRansomwareCampaign ? 'Ransomware' : '',
                    upd.knownExploited ? 'Exploited' : '',
                    row.risk.isOverdueKev || row.risk.isSlaBreached ? 'Overdue' : '',
                  ].filter(Boolean);

                  return (
                    <tr key={upd.id} className="hover:bg-slate-50">
                      <td className="px-3 py-2.5 align-middle font-mono tabular-nums whitespace-nowrap">
                        <span className={`font-bold text-sm ${tierTextColor(row.risk.tier)}`}>
                          {row.risk.score}
                        </span>
                        <span className="text-[11px] text-slate-400"> · {row.risk.tier}</span>
                      </td>

                      <td className="px-3 py-2.5 align-middle max-w-md">
                        <button
                          type="button"
                          onClick={() => onSelectUpdate(upd)}
                          className="text-left group"
                        >
                          <div className="font-medium text-slate-900 group-hover:text-blue-700 truncate">
                            {upd.title}
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5 truncate">
                            <span className="font-mono text-blue-700">{upd.externalId}</span>
                            <span aria-hidden="true"> · </span>
                            <span>{meta.join(' · ')}</span>
                          </div>
                        </button>
                      </td>

                      <td className="px-3 py-2.5 align-middle tabular-nums whitespace-nowrap">
                        <span className={row.exposedAssetCount > 0 ? 'font-semibold text-red-700' : 'text-slate-500'}>
                          {row.exposedAssetCount} device{row.exposedAssetCount === 1 ? '' : 's'}
                        </span>
                      </td>

                      <td className="px-3 py-2.5 align-middle whitespace-nowrap text-[11px]">
                        {row.hasStagedArtifact ? (
                          <StatusBadge label="Ready" toneOverride="success" compact />
                        ) : (
                          <span className="text-slate-500">
                            Missing
                            {upd.downloadSizeMb > 0
                              ? ` · ${formatByteSize(Math.round(upd.downloadSizeMb * 1024 * 1024))}`
                              : ''}
                          </span>
                        )}
                      </td>

                      <td className="px-3 py-2.5 align-middle text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onSelectUpdate(upd)}
                            className="px-2.5 py-1 text-[11px] font-medium rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                          >
                            View
                          </button>
                          {canOperate && onScheduleDeployment && row.exposedAssetCount > 0 && (
                            <button
                              type="button"
                              disabled={!row.hasStagedArtifact}
                              title={
                                row.hasStagedArtifact
                                  ? 'Deploy from local storage'
                                  : 'Download file first'
                              }
                              onClick={() => onScheduleDeployment(upd.id)}
                              className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded ${
                                row.hasStagedArtifact
                                  ? 'bg-blue-700 text-white hover:bg-blue-800'
                                  : 'border border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
                              }`}
                            >
                              <Play className="w-3 h-3" />
                              <span>Deploy</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Mobile Cards */}
      <div className="md:hidden space-y-2">
        {filtered.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500">
            No updates match your filters.
          </div>
        ) : (
          filtered.map((row) => {
            const upd = row.update;
            return (
              <div
                key={upd.id}
                className="rounded-lg border border-slate-200 bg-white p-3 space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => onSelectUpdate(upd)}
                    className="font-medium text-xs text-slate-900 text-left truncate"
                  >
                    {upd.title}
                  </button>
                  <span className={`font-mono text-xs font-bold tabular-nums shrink-0 ${tierTextColor(row.risk.tier)}`}>
                    {row.risk.score}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2 text-[11px] text-slate-500">
                  <span className="truncate">
                    <span className="font-mono text-blue-700">{upd.externalId}</span> · {row.exposedAssetCount} device{row.exposedAssetCount === 1 ? '' : 's'}
                  </span>
                  {canOperate && onScheduleDeployment && row.exposedAssetCount > 0 && row.hasStagedArtifact && (
                    <button
                      type="button"
                      onClick={() => onScheduleDeployment(upd.id)}
                      className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium rounded bg-blue-700 text-white shrink-0"
                    >
                      <Play className="w-2.5 h-2.5" />
                      <span>Deploy</span>
                    </button>
                  )}
                </div>
              </div>
            );
          })
        )}
      </div>
    </>
  );
}
