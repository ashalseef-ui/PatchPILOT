import { Play } from 'lucide-react';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import type { RankedVulnerabilityRow, RiskTier } from '../../../shared/risk.ts';
import type { UpdateItem } from '../../../shared/types.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

function tierBarColor(tier: RiskTier): string {
  if (tier === 'Critical') return 'bg-red-600';
  if (tier === 'High') return 'bg-amber-500';
  if (tier === 'Medium') return 'bg-blue-600';
  return 'bg-slate-400';
}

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
  return (
    <>
      {/* Ranked Risk Table (Desktop) */}
      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 font-medium w-28">Rank / Score</th>
                <th className="px-3 py-2.5 font-medium">CVE / Advisory &amp; Why Fix First</th>
                <th className="px-3 py-2.5 font-medium">Intel Signals</th>
                <th className="px-3 py-2.5 font-medium">Exposed Hosts</th>
                <th className="px-3 py-2.5 font-medium">Repo</th>
                <th className="px-3 py-2.5 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 space-y-2.5">
                    <div>
                      {totalRowsCount === 0
                        ? 'No security advisories loaded yet.'
                        : 'No advisories match your active filters.'}
                    </div>
                    <div className="flex items-center justify-center gap-2">
                      {totalRowsCount === 0 && canOperate && (
                        <button
                          type="button"
                          disabled={syncing}
                          onClick={onSyncFeeds}
                          className="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
                        >
                          {syncing ? 'Checking…' : 'Check Latest Threats'}
                        </button>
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
                  const epssPct =
                    typeof upd.epssScore === 'number'
                      ? `${(upd.epssScore * 100).toFixed(1)}%`
                      : null;
                  return (
                    <tr key={upd.id} className="hover:bg-slate-50">
                      <td className="px-3 py-3 align-top">
                        <div className="flex items-baseline gap-1.5 font-mono tabular-nums">
                          <span className="text-[11px] text-slate-400">#{row.rank}</span>
                          <span className={`text-sm font-bold ${tierTextColor(row.risk.tier)}`}>
                            {row.risk.score}
                          </span>
                          <span className="text-[10px] text-slate-400">/100</span>
                        </div>
                        <div className="mt-1 h-1.5 w-20 rounded-full bg-slate-100 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${tierBarColor(row.risk.tier)}`}
                            style={{ width: `${row.risk.score}%` }}
                          />
                        </div>
                        <div className={`mt-1 text-[10px] font-medium ${tierTextColor(row.risk.tier)}`}>
                          {row.risk.tier} Risk
                        </div>
                      </td>

                      <td className="px-3 py-3 align-top max-w-md">
                        <button
                          type="button"
                          onClick={() => onSelectUpdate(upd)}
                          className="font-mono font-semibold text-blue-700 hover:underline text-left"
                        >
                          {upd.externalId}
                        </button>
                        <div className="text-slate-900 font-medium mt-0.5">{upd.title}</div>
                        <div className="mt-1 flex flex-wrap gap-x-2.5 gap-y-0.5 text-[11px] text-slate-500">
                          {row.risk.factors.length > 0 ? (
                            row.risk.factors.map((f) => (
                              <span key={f} className="font-mono">
                                {f}
                              </span>
                            ))
                          ) : (
                            <span>Standard severity ranking</span>
                          )}
                        </div>
                      </td>

                      <td className="px-3 py-3 align-top">
                        <div className="flex flex-col gap-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <StatusBadge label={upd.severity} compact />
                            {upd.knownRansomwareCampaign && (
                              <StatusBadge label="Ransomware" toneOverride="danger" compact />
                            )}
                            {upd.knownExploited && (
                              <StatusBadge label="KEV" toneOverride="danger" compact />
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 tabular-nums">
                            CVSS {upd.cvssScore.toFixed(1)}
                            {epssPct ? ` · EPSS ${epssPct}` : ''}
                          </div>
                          {upd.kevDueDate && (
                            <div
                              className={`font-mono text-[10px] tabular-nums ${
                                row.risk.isOverdueKev ? 'text-red-700 font-semibold' : 'text-slate-500'
                              }`}
                            >
                              CISA Due: {upd.kevDueDate}
                              {row.risk.isOverdueKev ? ' (Overdue)' : ''}
                            </div>
                          )}
                          {row.risk.slaDaysRemaining !== null && (
                            <div
                              className={`font-mono text-[10px] tabular-nums ${
                                row.risk.isSlaBreached ? 'text-red-700 font-semibold' : 'text-slate-500'
                              }`}
                            >
                              {row.risk.isSlaBreached
                                ? `SLA Breached ${Math.abs(row.risk.slaDaysRemaining)}d (${row.risk.slaTargetDays}d target)`
                                : `SLA ${row.risk.slaDaysRemaining}d/${row.risk.slaTargetDays}d left`}
                            </div>
                          )}
                        </div>
                      </td>

                      <td className="px-3 py-3 align-top font-mono tabular-nums">
                        <div
                          className={`font-semibold ${
                            row.exposedAssetCount > 0 ? 'text-red-700' : 'text-slate-500'
                          }`}
                        >
                          {row.exposedAssetCount} exposed
                          {row.internetFacingAssetCount > 0
                            ? ` (${row.internetFacingAssetCount} DMZ)`
                            : ''}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {row.criticalAssetCount > 0
                            ? `${row.criticalAssetCount} critical · `
                            : ''}
                          {row.verifiedCompliantCount}/{row.applicableAssetCount} verified
                        </div>
                        {row.unassessedAssetCount > 0 && (
                          <div className="text-[10px] text-amber-700 mt-0.5">
                            +{row.unassessedAssetCount} matched (manual check)
                          </div>
                        )}
                        {row.exposedAssetNames.length > 0 && (
                          <div className="text-[10px] text-slate-400 truncate max-w-[160px] mt-0.5">
                            {row.exposedAssetNames.join(', ')}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-3 align-top text-[11px]">
                        {row.hasStagedArtifact ? (
                          <StatusBadge label="Verified" compact />
                        ) : (
                          <span className="text-slate-400">Not downloaded</span>
                        )}
                        {upd.downloadSizeMb > 0 && (
                          <div className="font-mono text-[10px] text-slate-500 mt-0.5 tabular-nums">
                            {formatByteSize(Math.round(upd.downloadSizeMb * 1024 * 1024))}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-3 align-top text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onSelectUpdate(upd)}
                            className="px-2.5 py-1 text-[11px] font-medium rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                          >
                            Details
                          </button>
                          {canOperate && onScheduleDeployment && row.exposedAssetCount > 0 && (
                            <button
                              type="button"
                              disabled={!row.hasStagedArtifact}
                              title={
                                row.hasStagedArtifact
                                  ? 'Deploy from local Patch Storage'
                                  : 'Download to local repo first — Patch does not install from online'
                              }
                              onClick={() => onScheduleDeployment(upd.id)}
                              className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded ${
                                row.hasStagedArtifact
                                  ? 'bg-blue-700 text-white hover:bg-blue-800'
                                  : 'border border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
                              }`}
                            >
                              <Play className="w-3 h-3" />
                              <span>Patch</span>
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

      {/* Ranked Risk Cards (Mobile) */}
      <div className="md:hidden space-y-2.5">
        {filtered.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500">
            No advisories match your active risk filters.
          </div>
        ) : (
          filtered.map((row) => {
            const upd = row.update;
            const epssPct =
              typeof upd.epssScore === 'number' ? `${(upd.epssScore * 100).toFixed(1)}%` : null;
            return (
              <div
                key={upd.id}
                className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => onSelectUpdate(upd)}
                    className="font-mono text-xs font-semibold text-blue-700"
                  >
                    #{row.rank} · {upd.externalId}
                  </button>
                  <div className={`font-mono text-sm font-bold tabular-nums ${tierTextColor(row.risk.tier)}`}>
                    {row.risk.score}/100
                  </div>
                </div>
                <div className="text-xs font-medium text-slate-900">{upd.title}</div>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge label={upd.severity} compact />
                  {upd.knownRansomwareCampaign && (
                    <StatusBadge label="Ransomware" toneOverride="danger" compact />
                  )}
                  {upd.knownExploited && (
                    <StatusBadge label="KEV" toneOverride="danger" compact />
                  )}
                </div>
                <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                  CVSS {upd.cvssScore.toFixed(1)}
                  {epssPct ? ` · EPSS ${epssPct}` : ''} · {row.exposedAssetCount} exposed
                  {row.unassessedAssetCount > 0 ? ` (+${row.unassessedAssetCount} unassessed)` : ''}
                </div>
                {(upd.kevDueDate || row.risk.slaDaysRemaining !== null) && (
                  <div
                    className={`font-mono text-[10px] tabular-nums ${
                      row.risk.isOverdueKev || row.risk.isSlaBreached
                        ? 'text-red-700 font-semibold'
                        : 'text-slate-500'
                    }`}
                  >
                    {upd.kevDueDate
                      ? `CISA Due: ${upd.kevDueDate}${row.risk.isOverdueKev ? ' (Overdue)' : ''}`
                      : ''}
                    {upd.kevDueDate && row.risk.slaDaysRemaining !== null ? ' · ' : ''}
                    {row.risk.slaDaysRemaining !== null
                      ? row.risk.isSlaBreached
                        ? `SLA Breached ${Math.abs(row.risk.slaDaysRemaining)}d`
                        : `SLA ${row.risk.slaDaysRemaining}d/${row.risk.slaTargetDays}d`
                      : ''}
                  </div>
                )}
                {canOperate && onScheduleDeployment && row.exposedAssetCount > 0 && (
                  <div className="pt-1 flex items-center justify-end">
                    <button
                      type="button"
                      disabled={!row.hasStagedArtifact}
                      title={
                        row.hasStagedArtifact
                          ? 'Deploy from local Patch Storage'
                          : 'Download to local repo first — Patch does not install from online'
                      }
                      onClick={() => onScheduleDeployment(upd.id)}
                      className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded ${
                        row.hasStagedArtifact
                          ? 'bg-blue-700 text-white hover:bg-blue-800'
                          : 'border border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
                      }`}
                    >
                      <Play className="w-3 h-3" />
                      <span>Patch</span>
                    </button>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </>
  );
}
