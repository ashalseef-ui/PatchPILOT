import { ArrowRight, RotateCw, Search, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../../shared/types.ts';
import { formatCapacityGb } from '../../utils/dashboardAnalytics.ts';
import type { NavView } from '../DashboardView.tsx';
import { formatShortDate, StatusBadge } from '../StatusBadge.tsx';
import { StackedSegmentBar } from '../ui/DashboardCharts.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';
import type { DashboardAnalyticsResult } from './DashboardKpiStrip.tsx';

export interface DeviceMissingRow {
  asset: Asset;
  openCount: number;
  criticalCount: number;
  exploitedCount: number;
  topFixLabels: string[];
}

export function DashboardRemediationBand({
  analytics,
  readOnlyMode,
  canOperate = false,
  staleHours,
  updatesCount,
  deploymentsCount,
  credentialRefsCount,
  queueTab,
  onChangeQueueTab,
  queueSearch,
  onChangeQueueSearch,
  filteredRiskPriorities,
  deviceMissingRows,
  filteredDeploymentsForQueue,
  rolloutActionCount,
  endpointsAttentionTotal,
  runningFullCheck = false,
  onRunFullCheck,
  onRetryFailedDeployment,
  onNavigate,
  onSelectAsset,
  onSelectUpdate,
  onSelectDeployment,
}: {
  analytics: DashboardAnalyticsResult;
  readOnlyMode: boolean;
  canOperate?: boolean;
  staleHours: number;
  updatesCount: number;
  deploymentsCount: number;
  credentialRefsCount: number;
  queueTab: 'cves' | 'rollouts' | 'endpoints' | 'disk';
  onChangeQueueTab: (tab: 'cves' | 'rollouts' | 'endpoints' | 'disk') => void;
  queueSearch: string;
  onChangeQueueSearch: (q: string) => void;
  filteredRiskPriorities: DashboardAnalyticsResult['topRiskPriorities'];
  deviceMissingRows: DeviceMissingRow[];
  filteredDeploymentsForQueue: Deployment[];
  rolloutActionCount: number;
  endpointsAttentionTotal: number;
  runningFullCheck?: boolean;
  onRunFullCheck?: () => void;
  onRetryFailedDeployment?: (dep: Deployment) => void;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectDeployment: (dep: Deployment) => void;
}) {
  const [groupMode, setGroupMode] = useState<'update' | 'device'>('update');

  // Hide zero-count secondary tabs automatically to cut visual noise
  const visibleTabs: Array<{
    id: 'cves' | 'rollouts' | 'endpoints' | 'disk';
    label: string;
    count: number;
  }> = [
    {
      id: 'cves',
      label: 'Missing fixes',
      count: analytics.topRiskPriorities.length,
    },
  ];

  if (rolloutActionCount > 0 || queueTab === 'rollouts') {
    visibleTabs.push({
      id: 'rollouts',
      label: 'Active rollouts',
      count: rolloutActionCount,
    });
  }
  if (endpointsAttentionTotal > 0 || queueTab === 'endpoints') {
    visibleTabs.push({
      id: 'endpoints',
      label: 'Restarts & offline',
      count: endpointsAttentionTotal,
    });
  }
  if (analytics.highDiskVolumes.length > 0 || queueTab === 'disk') {
    visibleTabs.push({
      id: 'disk',
      label: 'Low disk space',
      count: analytics.highDiskVolumes.length,
    });
  }

  return (
    <section className="grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-start">
      {/* Left: Plain-English Action Queue */}
      <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-3 space-y-2">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <h3 className="text-sm font-semibold text-slate-900">What needs attention</h3>
          <div className="flex items-center gap-2">
            {queueTab === 'cves' && (
              <div
                role="group"
                aria-label="Group missing fixes by"
                className="inline-flex rounded-md border border-slate-200 bg-slate-50 p-0.5 text-[11px] shrink-0"
              >
                <button
                  type="button"
                  onClick={() => setGroupMode('update')}
                  className={`px-2 py-0.5 rounded font-medium whitespace-nowrap transition-colors ${
                    groupMode === 'update'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-500 hover:text-slate-800'
                  }`}
                >
                  By Update
                </button>
                <button
                  type="button"
                  onClick={() => setGroupMode('device')}
                  className={`px-2 py-0.5 rounded font-medium whitespace-nowrap transition-colors ${
                    groupMode === 'device'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-500 hover:text-slate-800'
                  }`}
                >
                  By Device
                </button>
              </div>
            )}
            <div className="relative w-full sm:w-48">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={queueSearch}
                onChange={(e) => onChangeQueueSearch(e.target.value)}
                placeholder="Filter device or fix…"
                aria-label="Filter items needing attention"
                className="w-full rounded-md border border-slate-200 bg-white pl-8 pr-2.5 py-1 text-xs text-slate-700 placeholder:text-slate-400 focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>
        </div>

        {visibleTabs.length > 1 && (
          <SectionTabs
            ariaLabel="Attention categories"
            active={queueTab}
            onChange={onChangeQueueTab}
            tabs={visibleTabs}
          />
        )}

        {queueTab === 'cves' && groupMode === 'update' && (
          <div className="divide-y divide-slate-100 text-xs max-h-[340px] overflow-y-auto">
            {filteredRiskPriorities.length === 0 ? (
              <div className="py-8 text-center text-slate-500 space-y-2.5">
                <div>
                  {analytics.topRiskPriorities.length === 0
                    ? 'No missing security fixes found in this view.'
                    : 'No fixes match your search.'}
                </div>
                {analytics.topRiskPriorities.length === 0 && canOperate && onRunFullCheck && (
                  <button
                    type="button"
                    disabled={runningFullCheck}
                    onClick={onRunFullCheck}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>{runningFullCheck ? 'Checking…' : 'Run Full Check'}</span>
                  </button>
                )}
                {analytics.topRiskPriorities.length > 0 && (
                  <button
                    type="button"
                    onClick={() => onChangeQueueSearch('')}
                    className="px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
                  >
                    Clear search
                  </button>
                )}
              </div>
            ) : (
              filteredRiskPriorities.slice(0, 12).map((row) => {
                const upd = row.update;
                const epssPct =
                  typeof upd.epssScore === 'number'
                    ? `${Math.round(upd.epssScore * 100)}%`
                    : null;
                const dueLabel = row.risk.isSlaBreached
                  ? `Overdue ${Math.abs(row.risk.slaDaysRemaining ?? 0)}d`
                  : typeof row.risk.slaDaysRemaining === 'number'
                    ? `${row.risk.slaDaysRemaining}d left`
                    : null;
                return (
                  <button
                    key={upd.id}
                    type="button"
                    onClick={() => onSelectUpdate(upd)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1.5 rounded transition-colors"
                  >
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                        <span
                          title="Priority risk score (higher means fix sooner)"
                          className={`font-mono font-semibold tabular-nums ${
                            row.risk.tier === 'Critical'
                              ? 'text-red-700'
                              : row.risk.tier === 'High'
                                ? 'text-amber-700'
                                : 'text-blue-700'
                          }`}
                        >
                          {row.risk.score}/100
                        </span>
                        <span className="font-mono font-semibold text-slate-900">
                          {upd.externalId}
                        </span>
                        {upd.knownRansomwareCampaign && (
                          <span className="text-[11px] font-semibold text-red-700">
                            Used in ransomware
                          </span>
                        )}
                        {!upd.knownRansomwareCampaign && upd.knownExploited && (
                          <span
                            title="Confirmed actively exploited (CISA KEV)"
                            className="text-[11px] font-semibold text-red-700"
                          >
                            Actively exploited
                          </span>
                        )}
                        {epssPct && (
                          <span
                            title={`Estimated exploit likelihood in next 30 days (EPSS: ${epssPct})`}
                            className="font-mono text-[11px] text-slate-500 tabular-nums"
                          >
                            Risk {epssPct}
                          </span>
                        )}
                        {dueLabel && (
                          <span
                            title="Target fix deadline (SLA)"
                            className={`text-[11px] font-medium tabular-nums ${
                              row.risk.isSlaBreached ? 'text-red-700' : 'text-slate-500'
                            }`}
                          >
                            {dueLabel}
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {upd.title}
                        {row.exposedAssetNames.length > 0
                          ? ` · ${row.exposedAssetNames.slice(0, 2).join(', ')}${
                              row.exposedAssetCount > 2 ? ` +${row.exposedAssetCount - 2}` : ''
                            }`
                          : ''}
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-red-700 font-semibold tabular-nums shrink-0">
                      {row.exposedAssetCount} PC{row.exposedAssetCount === 1 ? '' : 's'}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        )}

        {queueTab === 'cves' && groupMode === 'device' && (
          <div className="divide-y divide-slate-100 text-xs max-h-[340px] overflow-y-auto">
            {deviceMissingRows.length === 0 ? (
              <div className="py-8 text-center text-slate-500 space-y-2.5">
                <div>
                  {analytics.totalAssets === 0
                    ? 'No devices added yet.'
                    : 'No devices have missing security fixes.'}
                </div>
                {analytics.totalAssets === 0 && (
                  <button
                    type="button"
                    onClick={() => onNavigate('domain-scan')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800"
                  >
                    <span>Find Devices</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            ) : (
              deviceMissingRows.slice(0, 12).map((row) => (
                <button
                  key={row.asset.id}
                  type="button"
                  onClick={() => onSelectAsset(row.asset)}
                  className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1.5 rounded transition-colors"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span className="font-mono font-semibold text-slate-900 truncate">
                        {row.asset.hostname}
                      </span>
                      <span className="text-[11px] text-slate-500">{row.asset.site}</span>
                      {row.exploitedCount > 0 && (
                        <span className="text-[11px] font-semibold text-red-700 tabular-nums">
                          {row.exploitedCount} exploited
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-slate-500 truncate">
                      {row.topFixLabels.slice(0, 3).join(', ')}
                      {row.openCount > 3 ? ` +${row.openCount - 3} more` : ''}
                    </div>
                  </div>
                  <div className="text-right shrink-0 tabular-nums">
                    <div className={`font-mono text-[11px] font-semibold ${row.criticalCount > 0 ? 'text-red-700' : 'text-amber-700'}`}>
                      {row.openCount} missing
                    </div>
                    {row.criticalCount > 0 && (
                      <div className="text-[10px] text-slate-500">
                        {row.criticalCount} critical
                      </div>
                    )}
                  </div>
                </button>
              ))
            )}
          </div>
        )}

        {queueTab === 'rollouts' && (
          <div className="divide-y divide-slate-100 text-xs max-h-[340px] overflow-y-auto">
            {readOnlyMode ? (
              <div className="py-8 text-center text-slate-500 space-y-2.5">
                <div>Read-only safety mode is on — rollouts are paused.</div>
                <button
                  type="button"
                  onClick={() => onNavigate('settings')}
                  className="px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Open Safety Settings
                </button>
              </div>
            ) : filteredDeploymentsForQueue.length === 0 ? (
              <div className="py-8 text-center text-slate-500 space-y-2.5">
                <div>No active rollouts right now.</div>
                <button
                  type="button"
                  onClick={() => onNavigate('deployments')}
                  className="px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Open Deployments
                </button>
              </div>
            ) : (
              filteredDeploymentsForQueue.slice(0, 8).map((dep) => {
                const canRetry =
                  canOperate &&
                  !readOnlyMode &&
                  dep.failureCount > 0 &&
                  (dep.status === 'Failed' || dep.status === 'Partially Completed') &&
                  Boolean(onRetryFailedDeployment);
                return (
                  <div
                    key={dep.id}
                    className="py-2.5 flex items-center justify-between gap-2 px-1.5 hover:bg-slate-50 rounded transition-colors"
                  >
                    <button
                      type="button"
                      onClick={() => onSelectDeployment(dep)}
                      className="min-w-0 flex-1 text-left"
                    >
                      <div className="font-medium text-slate-900 truncate">{dep.name}</div>
                      <div className="text-[11px] text-slate-500 tabular-nums truncate">
                        {dep.successCount} succeeded · {dep.failureCount} failed ·{' '}
                        {formatShortDate(dep.createdAt)}
                      </div>
                    </button>
                    <div className="flex items-center gap-2 shrink-0">
                      {canRetry && (
                        <button
                          type="button"
                          onClick={() => onRetryFailedDeployment?.(dep)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded border border-amber-300 bg-amber-50 text-[11px] font-medium text-amber-900 hover:bg-amber-100 whitespace-nowrap"
                        >
                          <RotateCw className="w-3 h-3" />
                          <span>Retry failed</span>
                        </button>
                      )}
                      <StatusBadge label={dep.status} compact />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}

        {queueTab === 'endpoints' && (
          <div className="divide-y divide-slate-100 text-xs max-h-[340px] overflow-y-auto">
            {endpointsAttentionTotal === 0 ? (
              <div className="py-8 text-center text-slate-500">
                All devices are online with no restarts pending.
              </div>
            ) : (
              <>
                {analytics.rebootRequiredHosts.map((row) => (
                  <button
                    key={`reb-${row.asset.id}`}
                    type="button"
                    onClick={() => onSelectAsset(row.asset)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1.5 rounded transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">
                        {row.asset.hostname}
                      </div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {row.count} update{row.count === 1 ? '' : 's'} waiting for restart (
                        {row.items.slice(0, 2).join(', ')})
                      </div>
                    </div>
                    <StatusBadge label="Reboot required" compact />
                  </button>
                ))}
                {analytics.attentionAssets.slice(0, 12).map((a) => (
                  <button
                    key={`att-${a.id}`}
                    type="button"
                    onClick={() => onSelectAsset(a)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1.5 rounded transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">{a.hostname}</div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {a.site} ·{' '}
                        {a.hardware
                          ? a.discoveryError ||
                            (a.effectiveHealth === 'Stale'
                              ? `No check-in in ${staleHours}h+`
                              : a.effectiveHealth)
                          : 'Needs first scan'}
                      </div>
                    </div>
                    <StatusBadge label={a.effectiveHealth} compact />
                  </button>
                ))}
              </>
            )}
          </div>
        )}

        {queueTab === 'disk' && (
          <div className="divide-y divide-slate-100 text-xs max-h-[340px] overflow-y-auto">
            {analytics.highDiskVolumes.length === 0 ? (
              <div className="py-8 text-center text-slate-500">
                All monitored drives have plenty of free space.
              </div>
            ) : (
              analytics.highDiskVolumes.slice(0, 12).map((v, i) => (
                <button
                  key={`${v.asset.id}-${v.mount}-${i}`}
                  type="button"
                  onClick={() => onSelectAsset(v.asset)}
                  className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1.5 rounded transition-colors"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 truncate">
                      {v.asset.hostname} · <span className="font-mono">{v.mount}</span>
                    </div>
                    <div className="text-[11px] text-slate-500 tabular-nums">
                      {formatCapacityGb(v.usedGb)} / {formatCapacityGb(v.totalGb)}
                    </div>
                  </div>
                  <span
                    className={`font-mono font-semibold tabular-nums shrink-0 ${
                      v.usedPct >= 85 ? 'text-red-700' : 'text-amber-700'
                    }`}
                  >
                    {Math.round(v.usedPct)}%
                  </span>
                </button>
              ))
            )}
          </div>
        )}

        <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs">
          <button
            type="button"
            onClick={() => onNavigate('compliance')}
            className="inline-flex items-center gap-1 font-medium text-blue-700 hover:underline"
          >
            <span>See all missing updates</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate('updates')}
            className="text-slate-500 hover:text-slate-900 transition-colors"
          >
            Browse {updatesCount} advisories
          </button>
        </div>
      </div>

      {/* Right: Plain-English Health Summary */}
      <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white divide-y divide-slate-100">
        <div className="p-3 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Job activity</h3>
            <button
              type="button"
              onClick={() => onNavigate('deployments')}
              className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
            >
              Rollouts ({deploymentsCount})
            </button>
          </div>
          <div className="pt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500 tabular-nums">
            <span>{analytics.jobQueue.running} running</span>
            <span>{analytics.jobQueue.queued} queued</span>
            {analytics.jobQueue.stuck > 0 && (
              <span className="text-amber-700 font-medium">{analytics.jobQueue.stuck} stuck</span>
            )}
            {analytics.jobQueue.activeDomainScans > 0 && (
              <span className="text-blue-700 font-medium">
                {analytics.jobQueue.activeDomainScans} discovery scan active
              </span>
            )}
          </div>
        </div>

        <div className="p-3 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Backup safety</h3>
            <span className="font-mono text-xs font-semibold text-slate-900 tabular-nums">
              {analytics.backupReadiness.readinessPct !== null
                ? `${analytics.backupReadiness.coveredCount}/${analytics.backupReadiness.eligibleCount} (${analytics.backupReadiness.readinessPct}%)`
                : 'No critical devices'}
            </span>
          </div>
          {analytics.backupReadiness.eligibleCount > 0 && (
            <>
              <StackedSegmentBar
                showCounts={false}
                segments={[
                  {
                    key: 'covered',
                    label: 'Backed up (≤7d)',
                    value: analytics.backupReadiness.coveredCount,
                    color: '#16a34a',
                  },
                  {
                    key: 'missing',
                    label: 'Needs backup',
                    value: analytics.backupReadiness.missingCount,
                    color: '#dc2626',
                  },
                ]}
              />
              {analytics.backupReadiness.missingCount > 0 && (
                <div className="text-[11px] text-slate-500 truncate">
                  Needs backup:{' '}
                  {analytics.backupReadiness.missingAssets
                    .slice(0, 3)
                    .map((a) => a.hostname)
                    .join(', ')}
                  {analytics.backupReadiness.missingCount > 3
                    ? ` +${analytics.backupReadiness.missingCount - 3} more`
                    : ''}
                </div>
              )}
            </>
          )}
        </div>

        <div className="p-3 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Agents &amp; saved logins</h3>
            <div className="flex items-center gap-3 text-xs">
              <button
                type="button"
                onClick={() => onNavigate('credentials')}
                className="text-slate-600 hover:text-slate-900 tabular-nums whitespace-nowrap shrink-0"
              >
                Logins ({credentialRefsCount})
              </button>
              <button
                type="button"
                onClick={() => onNavigate('connectors')}
                className="font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
              >
                Agents ({analytics.connectorHealth.total})
              </button>
            </div>
          </div>
          {analytics.connectorHealth.rows.length === 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
              <span>Running directly from this server (no private-network agents yet).</span>
              {credentialRefsCount === 0 && (
                <button
                  type="button"
                  onClick={() => onNavigate('credentials')}
                  className="font-medium text-blue-700 hover:underline whitespace-nowrap"
                >
                  Add login
                </button>
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-100 text-xs">
              {analytics.connectorHealth.rows.slice(0, 3).map((row) => (
                <button
                  key={row.connector.id}
                  type="button"
                  onClick={() => onNavigate('connectors')}
                  className="w-full py-2 flex items-center justify-between gap-2 text-left hover:bg-slate-50 px-1 rounded"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 truncate">{row.connector.name}</div>
                    <div className="text-[11px] text-slate-500 tabular-nums truncate">
                      {row.connector.site} · Seen {row.heartbeatAgeLabel}
                    </div>
                  </div>
                  <StatusBadge label={row.effectiveStatus} compact />
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="p-3 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Network health</h3>
            <span className="text-[11px] text-slate-500 tabular-nums">
              {analytics.subnetReachability.length} network
              {analytics.subnetReachability.length === 1 ? '' : 's'}
              {analytics.infraAssetCount > 0 ? ` · ${analytics.driftedGroupCount} firmware drift` : ''}
            </span>
          </div>
          {analytics.subnetReachability.length === 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
              <span>Shows up after devices with IP addresses are added.</span>
              <button
                type="button"
                onClick={() => onNavigate('domain-scan', { tab: 'cidr' })}
                className="font-medium text-blue-700 hover:underline whitespace-nowrap"
              >
                Scan network
              </button>
            </div>
          ) : (
            <div className="space-y-2">
              {analytics.subnetReachability.slice(0, 3).map((sub) => (
                <button
                  key={sub.subnet}
                  type="button"
                  onClick={() => {
                    const prefix = sub.subnet.includes('/24')
                      ? sub.subnet.replace(/\.0\/24$/, '.')
                      : sub.subnet;
                    onNavigate('assets', { search: prefix });
                  }}
                  className="w-full text-left hover:bg-slate-50 p-1 rounded space-y-1 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono font-medium text-slate-900">{sub.subnet}</span>
                    <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                      {sub.healthy}/{sub.total} online ({sub.reachabilityPct}%)
                    </span>
                  </div>
                  <StackedSegmentBar
                    showCounts={false}
                    segments={[
                      { key: 'Healthy', label: 'Online', value: sub.healthy, color: '#16a34a' },
                      { key: 'Degraded', label: 'Slow', value: sub.degraded, color: '#d97706' },
                      { key: 'Stale', label: 'Not seen', value: sub.stale, color: '#64748b' },
                      {
                        key: 'Unreachable',
                        label: 'Offline',
                        value: sub.unreachable,
                        color: '#dc2626',
                      },
                    ]}
                  />
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
