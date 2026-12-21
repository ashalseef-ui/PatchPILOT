import { ArrowRight, Search } from 'lucide-react';
import React from 'react';
import type { Asset, Deployment, UpdateItem } from '../../../shared/types.ts';
import { formatCapacityGb } from '../../utils/dashboardAnalytics.ts';
import type { NavView } from '../DashboardView.tsx';
import { formatShortDate, StatusBadge } from '../StatusBadge.tsx';
import { StackedSegmentBar } from '../ui/DashboardCharts.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';
import type { DashboardAnalyticsResult } from './DashboardKpiStrip.tsx';

export function DashboardRemediationBand({
  analytics,
  readOnlyMode,
  staleHours,
  updatesCount,
  deploymentsCount,
  credentialRefsCount,
  queueTab,
  onChangeQueueTab,
  queueSearch,
  onChangeQueueSearch,
  filteredRiskPriorities,
  filteredDeploymentsForQueue,
  rolloutActionCount,
  endpointsAttentionTotal,
  onNavigate,
  onSelectAsset,
  onSelectUpdate,
  onSelectDeployment,
}: {
  analytics: DashboardAnalyticsResult;
  readOnlyMode: boolean;
  staleHours: number;
  updatesCount: number;
  deploymentsCount: number;
  credentialRefsCount: number;
  queueTab: 'cves' | 'rollouts' | 'endpoints' | 'disk';
  onChangeQueueTab: (tab: 'cves' | 'rollouts' | 'endpoints' | 'disk') => void;
  queueSearch: string;
  onChangeQueueSearch: (q: string) => void;
  filteredRiskPriorities: DashboardAnalyticsResult['topRiskPriorities'];
  filteredDeploymentsForQueue: Deployment[];
  rolloutActionCount: number;
  endpointsAttentionTotal: number;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectDeployment: (dep: Deployment) => void;
}) {
  return (
    <section className="grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-start">
      {/* Left: Risk-Prioritized Remediation & Operations Queue */}
      <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-3 space-y-2">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <h3 className="text-sm font-semibold text-slate-900">
            Priority remediation &amp; operations
          </h3>
          <div className="relative w-full sm:w-56">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={queueSearch}
              onChange={(e) => onChangeQueueSearch(e.target.value)}
              placeholder="Filter CVE, host, rollout…"
              aria-label="Filter remediation queue"
              className="w-full rounded-md border border-slate-200 bg-white pl-8 pr-2.5 py-1 text-xs text-slate-700 placeholder:text-slate-400 focus:outline-none focus:border-blue-500"
            />
          </div>
        </div>

        <SectionTabs
          ariaLabel="Priority operations tabs"
          active={queueTab}
          onChange={onChangeQueueTab}
          tabs={[
            {
              id: 'cves',
              label: 'Risk-ranked CVEs',
              count: analytics.topRiskPriorities.length,
            },
            {
              id: 'rollouts',
              label: 'Rollouts',
              count: rolloutActionCount,
            },
            {
              id: 'endpoints',
              label: 'Reboots & offline',
              count: endpointsAttentionTotal,
            },
            {
              id: 'disk',
              label: 'Disk alerts',
              count: analytics.highDiskVolumes.length,
            },
          ]}
        />

        {queueTab === 'cves' && (
          <div className="divide-y divide-slate-100 text-xs max-h-[340px] overflow-y-auto">
            {filteredRiskPriorities.length === 0 ? (
              <div className="py-10 text-center text-slate-500">
                {analytics.topRiskPriorities.length === 0
                  ? 'No open risk-ranked vulnerabilities across the current scope.'
                  : 'No vulnerabilities match the current search filter.'}
              </div>
            ) : (
              filteredRiskPriorities.slice(0, 12).map((row) => {
                const upd = row.update;
                const epssPct =
                  typeof upd.epssScore === 'number'
                    ? `${Math.round(upd.epssScore * 100)}%`
                    : null;
                const slaLabel = row.risk.isSlaBreached
                  ? `SLA breached ${Math.abs(row.risk.slaDaysRemaining ?? 0)}d`
                  : typeof row.risk.slaDaysRemaining === 'number'
                    ? `${row.risk.slaDaysRemaining}d SLA left`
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
                            Ransomware
                          </span>
                        )}
                        {!upd.knownRansomwareCampaign && upd.knownExploited && (
                          <span className="text-[11px] font-semibold text-red-700">CISA KEV</span>
                        )}
                        {epssPct && (
                          <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                            EPSS {epssPct}
                          </span>
                        )}
                        {slaLabel && (
                          <span
                            className={`text-[11px] font-medium tabular-nums ${
                              row.risk.isSlaBreached ? 'text-red-700' : 'text-slate-500'
                            }`}
                          >
                            {slaLabel}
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
                      {row.exposedAssetCount} host{row.exposedAssetCount === 1 ? '' : 's'}
                    </span>
                  </button>
                );
              })
            )}
          </div>
        )}

        {queueTab === 'rollouts' && (
          <div className="divide-y divide-slate-100 text-xs max-h-[340px] overflow-y-auto">
            {readOnlyMode ? (
              <div className="py-10 text-center text-slate-500">
                Read-only Audit Mode is enabled. Patch deployments are suspended.
              </div>
            ) : filteredDeploymentsForQueue.length === 0 ? (
              <div className="py-10 text-center text-slate-500">
                No patch deployments recorded yet.
              </div>
            ) : (
              filteredDeploymentsForQueue.slice(0, 8).map((dep) => (
                <button
                  key={dep.id}
                  type="button"
                  onClick={() => onSelectDeployment(dep)}
                  className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1.5 rounded transition-colors"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 truncate">{dep.name}</div>
                    <div className="text-[11px] text-slate-500 tabular-nums truncate">
                      {dep.adapterMode} · {dep.successCount} succeeded · {dep.failureCount} failed ·{' '}
                      {formatShortDate(dep.createdAt)}
                    </div>
                  </div>
                  <StatusBadge label={dep.status} compact />
                </button>
              ))
            )}
          </div>
        )}

        {queueTab === 'endpoints' && (
          <div className="divide-y divide-slate-100 text-xs max-h-[340px] overflow-y-auto">
            {endpointsAttentionTotal === 0 ? (
              <div className="py-10 text-center text-slate-500">
                All endpoints are online with current hardware specs and no pending reboots.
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
                        {row.count} patch{row.count === 1 ? '' : 'es'} awaiting reboot (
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
                          : 'Hardware specs pending discovery'}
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
              <div className="py-10 text-center text-slate-500">
                All monitored logical volumes are below 75% capacity.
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
            <span>Prioritize vulnerabilities</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate('updates')}
            className="text-slate-500 hover:text-slate-900 transition-colors"
          >
            Browse {updatesCount} updates
          </button>
        </div>
      </div>

      {/* Right: Patch Pipeline, Connectors & Network Health */}
      <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white divide-y divide-slate-100">
        <div className="p-3 space-y-1.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Execution queue</h3>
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
            <h3 className="text-sm font-semibold text-slate-900">Pre-patch backup readiness</h3>
            <span className="font-mono text-xs font-semibold text-slate-900 tabular-nums">
              {analytics.backupReadiness.readinessPct !== null
                ? `${analytics.backupReadiness.coveredCount}/${analytics.backupReadiness.eligibleCount} (${analytics.backupReadiness.readinessPct}%)`
                : 'No critical/infra targets'}
            </span>
          </div>
          {analytics.backupReadiness.eligibleCount > 0 && (
            <>
              <StackedSegmentBar
                showCounts={false}
                segments={[
                  {
                    key: 'covered',
                    label: 'Verified (≤7d)',
                    value: analytics.backupReadiness.coveredCount,
                    color: '#16a34a',
                  },
                  {
                    key: 'missing',
                    label: 'Missing backup',
                    value: analytics.backupReadiness.missingCount,
                    color: '#dc2626',
                  },
                ]}
              />
              {analytics.backupReadiness.missingCount > 0 && (
                <div className="text-[11px] text-slate-500 truncate">
                  Missing backup:{' '}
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
            <h3 className="text-sm font-semibold text-slate-900">
              Collectors &amp; credential vault
            </h3>
            <div className="flex items-center gap-3 text-xs">
              <button
                type="button"
                onClick={() => onNavigate('credentials')}
                className="text-slate-600 hover:text-slate-900 tabular-nums whitespace-nowrap shrink-0"
              >
                Vault ({credentialRefsCount})
              </button>
              <button
                type="button"
                onClick={() => onNavigate('connectors')}
                className="font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
              >
                Connectors ({analytics.connectorHealth.total})
              </button>
            </div>
          </div>
          {analytics.connectorHealth.rows.length === 0 ? (
            <div className="text-xs text-slate-500">
              No on-premises connectors registered. Direct local/subnet mode active.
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
                      {row.connector.site} · Heartbeat {row.heartbeatAgeLabel}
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
            <h3 className="text-sm font-semibold text-slate-900">
              Subnets &amp; firmware alignment
            </h3>
            <span className="text-[11px] text-slate-500 tabular-nums">
              {analytics.subnetReachability.length} subnet
              {analytics.subnetReachability.length === 1 ? '' : 's'}
              {analytics.infraAssetCount > 0 ? ` · ${analytics.driftedGroupCount} fw drift` : ''}
            </span>
          </div>
          {analytics.subnetReachability.length === 0 ? (
            <div className="text-xs text-slate-500">
              Subnet reachability appears once endpoints with IP addresses are inventoried.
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
                      { key: 'Degraded', label: 'Degraded', value: sub.degraded, color: '#d97706' },
                      { key: 'Stale', label: 'Stale', value: sub.stale, color: '#64748b' },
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
