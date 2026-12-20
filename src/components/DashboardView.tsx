import {
  ArrowRight,
  Download,
  Radar,
  RefreshCw,
  ScanSearch,
  X,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import {
  applyScopeFilters,
  computeDashboardAnalytics,
  countActiveFilters,
  downloadDashboardSnapshotCsv,
  EMPTY_DASHBOARD_FILTERS,
  extractFilterOptions,
  formatCapacityGb,
  getShortOsName,
  type DashboardScopeFilters,
} from '../utils/dashboardAnalytics.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import {
  type AreaPoint,
  type ChartDatum,
  InteractiveAreaChart,
  InteractiveBarChart,
  StackedSegmentBar,
} from './ui/DashboardCharts.tsx';
import { SectionTabs } from './ui/SectionTabs.tsx';

export type NavView =
  | 'dashboard'
  | 'assets'
  | 'domain-scan'
  | 'updates'
  | 'compliance'
  | 'deployments'
  | 'approvals'
  | 'maintenance'
  | 'reports'
  | 'audit'
  | 'connectors'
  | 'credentials'
  | 'settings';

const PALETTE = ['#1d4ed8', '#0284c7', '#0d9488', '#4f46e5', '#d97706', '#475569'];

export function DashboardView({
  workspace,
  canOperate,
  onNavigate,
  onDiscoverLocal,
  onSyncFeeds,
  onSelectAsset,
  onSelectUpdate,
  onSelectDeployment,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onDiscoverLocal: () => Promise<void>;
  onSyncFeeds: () => Promise<void>;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectDeployment: (dep: Deployment) => void;
}) {
  const {
    summary,
    assets,
    installedSoftware,
    updates,
    assetUpdates,
    settings,
    connectors,
    jobs,
    deployments,
    deploymentTargets,
    configurationBackups,
    approvals,
    maintenanceWindows,
    domainScanJobSummaries,
  } = workspace;
  const readOnlyMode = Boolean(settings.readOnlyMode);

  const [scopeFilters, setScopeFilters] = useState<DashboardScopeFilters>(EMPTY_DASHBOARD_FILTERS);
  const [scanningLocal, setScanningLocal] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [wizardDismissed, setWizardDismissed] = useState(false);

  const [chartTab, setChartTab] = useState<'exposure' | 'distribution' | 'trend' | 'capacity'>(
    summary.applicableNonExcludedPairs > 0 ? 'exposure' : 'distribution'
  );
  const [queueTab, setQueueTab] = useState<'priority' | 'attention' | 'disk'>('priority');

  const filterOptions = useMemo(() => extractFilterOptions(assets), [assets]);
  const scopedAssets = useMemo(
    () => applyScopeFilters(assets, scopeFilters),
    [assets, scopeFilters]
  );
  const activeFilterCount = countActiveFilters(scopeFilters);

  const staleHours = settings.staleAssetHours || 72;
  const analytics = useMemo(
    () =>
      computeDashboardAnalytics({
        assets: scopedAssets,
        installedSoftware,
        updates,
        assetUpdates,
        connectors,
        jobs,
        deployments,
        deploymentTargets,
        configurationBackups,
        approvals,
        maintenanceWindows,
        domainScanJobs: domainScanJobSummaries,
        staleHours,
        riskSlaDays: settings.riskSlaDays,
      }),
    [
      scopedAssets,
      installedSoftware,
      updates,
      assetUpdates,
      connectors,
      jobs,
      deployments,
      deploymentTargets,
      configurationBackups,
      approvals,
      maintenanceWindows,
      domainScanJobSummaries,
      staleHours,
      settings.riskSlaDays,
    ]
  );

  const distributionData = useMemo<ChartDatum[]>(() => {
    const counts = new Map<string, number>();
    for (const a of scopedAssets) {
      const k = a.groupTag || getShortOsName(a);
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([label, value], i) => ({
        key: label,
        label,
        value,
        secondary:
          scopedAssets.length > 0 ? `${Math.round((value / scopedAssets.length) * 100)}%` : undefined,
        color: PALETTE[i % PALETTE.length],
      }));
  }, [scopedAssets]);

  const capacityData = useMemo<ChartDatum[]>(
    () =>
      analytics.matrixRows
        .filter((r) => r.worstVolumePct !== null)
        .sort((a, b) => (b.worstVolumePct || 0) - (a.worstVolumePct || 0))
        .slice(0, 6)
        .map((r) => ({
          key: r.asset.id,
          label: r.asset.hostname,
          value: r.worstVolumePct || 0,
          secondary: `${r.worstVolumeMount || '/'} · ${formatCapacityGb(r.diskTotalGb)}`,
          color:
            (r.worstVolumePct || 0) >= 85
              ? '#dc2626'
              : (r.worstVolumePct || 0) >= 70
                ? '#d97706'
                : '#16a34a',
        })),
    [analytics.matrixRows]
  );

  const trendPoints = useMemo<AreaPoint[]>(
    () =>
      summary.trend30Days.map((p) => ({
        label: p.date.slice(5),
        value: p.compliancePercent,
        meta: `${p.compliantPairs} compliant · ${p.nonCompliantPairs} open`,
      })),
    [summary.trend30Days]
  );

  const handleLocalScan = async () => {
    setScanningLocal(true);
    try {
      await onDiscoverLocal();
    } finally {
      setScanningLocal(false);
    }
  };

  const handleSync = async () => {
    setSyncing(true);
    try {
      await onSyncFeeds();
    } finally {
      setSyncing(false);
    }
  };

  const showFilterBar = filterOptions.sites.length > 1 || filterOptions.groups.length > 1;
  const totalStorageTb = analytics.totalDiskGb >= 1024;
  const formatStorage = (gb: number) =>
    totalStorageTb ? `${(gb / 1024).toFixed(1)} TB` : `${Math.round(gb)} GB`;

  const priorityVulnCount = analytics.topRiskPriorities.length;
  const priorityCount =
    priorityVulnCount +
    analytics.rebootRequiredHosts.length +
    (!readOnlyMode
      ? analytics.pendingApprovals.length + analytics.jobQueue.failedRollouts.length
      : 0);

  const hasSecondaryContext =
    analytics.connectorHealth.rows.length > 0 ||
    analytics.firmwareDrift.length > 0 ||
    analytics.subnetReachability.length > 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="space-y-1">
          <h2 className="font-display text-2xl font-bold text-slate-900 tracking-tight">
            Overview
          </h2>
          <p className="text-xs text-slate-500 tabular-nums">
            {activeFilterCount > 0
              ? `${scopedAssets.length} of ${assets.length} assets`
              : `${assets.length} asset${assets.length === 1 ? '' : 's'}`}
            {' · '}Last scan {analytics.lastScanLabel}
            {readOnlyMode ? ' · Read-only mode' : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print">
          {showFilterBar && (
            <select
              aria-label="Filter by site"
              value={scopeFilters.site}
              onChange={(e) => setScopeFilters((p) => ({ ...p, site: e.target.value }))}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-700"
            >
              <option value="ALL">All sites</option>
              {filterOptions.sites.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          )}
          {filterOptions.groups.length > 1 && (
            <select
              aria-label="Filter by group"
              value={scopeFilters.groupTag}
              onChange={(e) => setScopeFilters((p) => ({ ...p, groupTag: e.target.value }))}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-700"
            >
              <option value="ALL">All groups</option>
              {filterOptions.groups.map((g) => (
                <option key={g} value={g}>
                  {g}
                </option>
              ))}
            </select>
          )}
          {analytics.matrixRows.length > 0 && (
            <button
              type="button"
              onClick={() => downloadDashboardSnapshotCsv(analytics.matrixRows)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0 transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-slate-500" />
              <span>Export</span>
            </button>
          )}
          {canOperate && (
            <>
              <button
                type="button"
                disabled={syncing}
                onClick={handleSync}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
              >
                <RefreshCw className={`w-3.5 h-3.5 text-slate-500 ${syncing ? 'animate-spin' : ''}`} />
                <span>{syncing ? 'Syncing…' : 'Sync feeds'}</span>
              </button>
              <button
                type="button"
                disabled={scanningLocal}
                onClick={handleLocalScan}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
              >
                <ScanSearch className={`w-3.5 h-3.5 ${scanningLocal ? 'animate-spin' : ''}`} />
                <span>{scanningLocal ? 'Scanning…' : 'Scan host'}</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Onboarding (only shown before first asset is scanned) */}
      {assets.length === 0 && !wizardDismissed && (
        <section className="rounded-lg border border-slate-200 bg-white p-6">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1 max-w-2xl">
              <h3 className="text-base font-semibold text-slate-900">Get started with PatchPilot</h3>
              <p className="text-sm text-slate-500 leading-relaxed">
                Start with a safe read-only inventory scan of this host or discover devices on your
                network. Nothing is modified on endpoints.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setWizardDismissed(true)}
              aria-label="Dismiss quick start"
              className="p-1.5 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100 shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="mt-5 flex flex-wrap items-center gap-3">
            {canOperate && (
              <>
                <button
                  type="button"
                  disabled={scanningLocal}
                  onClick={handleLocalScan}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <ScanSearch className="w-3.5 h-3.5" />
                  <span>{scanningLocal ? 'Scanning…' : 'Scan local host'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('domain-scan')}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap"
                >
                  <Radar className="w-3.5 h-3.5 text-slate-500" />
                  <span>Discover network</span>
                </button>
                <button
                  type="button"
                  disabled={syncing}
                  onClick={handleSync}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 text-slate-500 ${syncing ? 'animate-spin' : ''}`} />
                  <span>{syncing ? 'Syncing…' : 'Sync vulnerability feeds'}</span>
                </button>
              </>
            )}
            <span className="text-xs text-slate-400 ml-auto">
              {updates.length > 0 ? `${updates.length} advisories loaded` : 'No advisories synced yet'}
            </span>
          </div>
        </section>
      )}

      {/* Calm 4-column KPI strip */}
      <section className="rounded-lg border border-slate-200 bg-white grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 divide-x divide-slate-100">
        <button
          type="button"
          onClick={() => onNavigate('assets')}
          className="p-5 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-xs font-medium text-slate-500">Reachability</div>
          <div className="mt-1.5 font-display text-2xl font-bold text-slate-900 tabular-nums">
            {analytics.totalAssets > 0 ? `${analytics.reachabilityPct}%` : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {analytics.totalAssets > 0
              ? `${analytics.healthCounts.Healthy} of ${analytics.totalAssets} responding`
              : 'Awaiting first scan'}
          </div>
        </button>

        <button
          type="button"
          onClick={() => onNavigate(analytics.applicablePairs > 0 ? 'compliance' : 'assets')}
          className="p-5 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-xs font-medium text-slate-500">
            {analytics.applicablePairs > 0 ? 'Compliance' : 'Hardware coverage'}
          </div>
          <div className="mt-1.5 font-display text-2xl font-bold text-slate-900 tabular-nums">
            {analytics.applicablePairs > 0
              ? `${analytics.compliancePct}%`
              : analytics.totalAssets > 0
                ? `${analytics.hardwareCoveragePct}%`
                : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {analytics.applicablePairs > 0
              ? `${analytics.compliantPairs}/${analytics.applicablePairs} verified`
              : analytics.totalAssets > 0
                ? `${analytics.hardwareScannedCount} of ${analytics.totalAssets} inventoried`
                : `${updates.length} advisories tracked`}
          </div>
        </button>

        <button
          type="button"
          onClick={() => {
            if (analytics.missingCriticalCount > 0) onNavigate('compliance', { severity: 'Critical' });
            else if (!readOnlyMode && analytics.pendingApprovals.length > 0) onNavigate('approvals');
            else setQueueTab('priority');
          }}
          className="p-5 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-xs font-medium text-slate-500">Open action items</div>
          <div
            className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
              analytics.missingCriticalCount > 0 ? 'text-red-700' : 'text-slate-900'
            }`}
          >
            {priorityCount}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {analytics.missingCriticalCount > 0
              ? `${analytics.missingCriticalCount} critical CVE${analytics.missingCriticalCount === 1 ? '' : 's'}`
              : analytics.rebootRequiredHosts.length > 0
                ? `${analytics.rebootRequiredHosts.length} reboot pending`
                : !readOnlyMode && analytics.pendingApprovals.length > 0
                  ? `${analytics.pendingApprovals.length} approval${analytics.pendingApprovals.length === 1 ? '' : 's'}`
                  : 'All clear'}
          </div>
        </button>

        <button
          type="button"
          onClick={() => setQueueTab('disk')}
          className="p-5 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-xs font-medium text-slate-500">Peak volume usage</div>
          <div
            className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
              (analytics.maxVolumeUsedPct || 0) >= 85
                ? 'text-red-700'
                : (analytics.maxVolumeUsedPct || 0) >= 75
                  ? 'text-amber-700'
                  : 'text-slate-900'
            }`}
          >
            {analytics.maxVolumeUsedPct !== null ? `${analytics.maxVolumeUsedPct}%` : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500 tabular-nums">
            {analytics.totalDiskGb > 0
              ? `${formatStorage(analytics.usedDiskGb)} / ${formatStorage(analytics.totalDiskGb)} used`
              : 'No volumes reported'}
          </div>
        </button>
      </section>

      {/* Primary Workspace: Analytics + Action Queue */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 space-y-5">
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">Fleet posture</h3>
            <SectionTabs
              ariaLabel="Fleet posture chart views"
              active={chartTab}
              onChange={setChartTab}
              tabs={[
                { id: 'exposure', label: 'Exposure' },
                { id: 'distribution', label: 'Distribution' },
                { id: 'trend', label: '30-day trend' },
                { id: 'capacity', label: 'Disk usage' },
              ]}
            />
          </div>

          {chartTab === 'exposure' && (
            <div className="space-y-4">
              {analytics.severityExposure.every((r) => r.total === 0) ? (
                <div className="py-10 text-center text-xs text-slate-500">
                  Sync vulnerability feeds to measure exposure across your fleet.
                </div>
              ) : (
                analytics.severityExposure.map((row) => (
                  <StackedSegmentBar
                    key={row.severity}
                    label={row.severity}
                    segments={[
                      { key: 'compliant', label: 'Compliant', value: row.compliant, color: '#16a34a' },
                      {
                        key: 'open',
                        label: 'Open',
                        value: row.open,
                        color: row.severity === 'Critical' ? '#dc2626' : '#d97706',
                      },
                      { key: 'excluded', label: 'Excluded', value: row.excluded, color: '#94a3b8' },
                    ]}
                    onSelect={() => onNavigate('compliance', { severity: row.severity })}
                  />
                ))
              )}
            </div>
          )}

          {chartTab === 'distribution' && (
            <InteractiveBarChart
              data={distributionData}
              emptyMessage="Run a scan to populate fleet distribution."
              onSelect={(d) => onNavigate('assets', { search: d.label })}
            />
          )}

          {chartTab === 'trend' && (
            <InteractiveAreaChart
              points={trendPoints}
              unit="%"
              color="#1d4ed8"
              emptyMessage="Compliance history will appear as scans accumulate."
            />
          )}

          {chartTab === 'capacity' && (
            <InteractiveBarChart
              data={capacityData}
              valueUnit="%"
              maxValue={100}
              emptyMessage="No disk volume telemetry available yet."
              onSelect={(d) => {
                const a = scopedAssets.find((x) => x.id === d.key);
                if (a) onSelectAsset(a);
              }}
            />
          )}
        </div>

        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">Action queue</h3>
            <SectionTabs
              ariaLabel="Action queue views"
              active={queueTab}
              onChange={setQueueTab}
              tabs={[
                { id: 'priority', label: 'Priority', count: priorityCount },
                { id: 'attention', label: 'Attention', count: analytics.attentionAssets.length },
                { id: 'disk', label: 'Disk', count: analytics.highDiskVolumes.length },
              ]}
            />
          </div>

          {queueTab === 'priority' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[300px] overflow-y-auto">
              {priorityCount === 0 ? (
                <div className="py-10 text-center text-slate-500">
                  No urgent CVEs, pending approvals, or reboots waiting.
                </div>
              ) : (
                <>
                  {!readOnlyMode &&
                    analytics.jobQueue.failedRollouts.slice(0, 3).map((dep) => (
                      <button
                        key={dep.id}
                        type="button"
                        onClick={() => onSelectDeployment(dep)}
                        className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1 rounded transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 truncate">{dep.name}</div>
                          <div className="text-[11px] text-slate-500">
                            Rollout · {formatShortDate(dep.createdAt)}
                          </div>
                        </div>
                        <StatusBadge label={dep.status} compact />
                      </button>
                    ))}
                  {!readOnlyMode &&
                    analytics.pendingApprovals.slice(0, 5).map((apr) => {
                      const dep = deployments.find((d) => d.id === apr.deploymentId);
                      return (
                        <button
                          key={apr.id}
                          type="button"
                          onClick={() => onNavigate('approvals')}
                          className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1 rounded transition-colors"
                        >
                          <div className="min-w-0">
                            <div className="font-medium text-slate-900 truncate">
                              {dep?.name || apr.deploymentId}
                            </div>
                            <div className="text-[11px] text-slate-500 truncate">
                              Approval · {apr.riskLevel} · {apr.requestedByName}
                            </div>
                          </div>
                          <StatusBadge label="Pending" compact />
                        </button>
                      );
                    })}
                  {analytics.topRiskPriorities.slice(0, 8).map((row) => {
                    const upd = row.update;
                    const epssPct =
                      typeof upd.epssScore === 'number'
                        ? `${Math.round(upd.epssScore * 100)}%`
                        : null;
                    return (
                      <button
                        key={upd.id}
                        type="button"
                        onClick={() => onSelectUpdate(upd)}
                        className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1 rounded transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 truncate">
                            <span
                              className={`font-mono font-semibold ${
                                row.risk.tier === 'Critical'
                                  ? 'text-red-700'
                                  : row.risk.tier === 'High'
                                    ? 'text-amber-700'
                                    : 'text-blue-700'
                              }`}
                            >
                              {row.risk.score}/100
                            </span>
                            {' · '}
                            <span className="font-mono text-slate-900">{upd.externalId}</span>
                            {upd.knownRansomwareCampaign
                              ? ' · Ransomware'
                              : upd.knownExploited
                                ? ' · KEV'
                                : ''}
                            {epssPct ? ` · EPSS ${epssPct}` : ''}
                          </div>
                          <div className="text-[11px] text-slate-500 truncate">
                            {upd.title}
                            {row.exposedAssetNames.length > 0
                              ? ` · ${row.exposedAssetNames.slice(0, 2).join(', ')}${row.exposedAssetCount > 2 ? ` +${row.exposedAssetCount - 2}` : ''}`
                              : ''}
                          </div>
                        </div>
                        <span className="font-mono text-[11px] text-red-700 font-medium tabular-nums shrink-0">
                          {row.exposedAssetCount} host{row.exposedAssetCount === 1 ? '' : 's'}
                        </span>
                      </button>
                    );
                  })}
                  {analytics.rebootRequiredHosts.slice(0, 5).map((row) => (
                    <button
                      key={row.asset.id}
                      type="button"
                      onClick={() => onSelectAsset(row.asset)}
                      className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1 rounded transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-slate-900 truncate">{row.asset.hostname}</div>
                        <div className="text-[11px] text-slate-500 truncate">
                          {row.count} update{row.count === 1 ? '' : 's'} awaiting reboot
                        </div>
                      </div>
                      <StatusBadge label="Reboot required" compact />
                    </button>
                  ))}
                </>
              )}
            </div>
          )}

          {queueTab === 'attention' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[300px] overflow-y-auto">
              {analytics.attentionAssets.length === 0 ? (
                <div className="py-10 text-center text-slate-500">
                  All assets are reachable with up-to-date inventory.
                </div>
              ) : (
                analytics.attentionAssets.slice(0, 10).map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => onSelectAsset(a)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1 rounded transition-colors"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">{a.hostname}</div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {a.hardware
                          ? a.discoveryError ||
                            (a.effectiveHealth === 'Stale'
                              ? `No check-in in ${staleHours}h+`
                              : a.effectiveHealth)
                          : 'Hardware specs pending'}
                      </div>
                    </div>
                    <StatusBadge label={a.effectiveHealth} compact />
                  </button>
                ))
              )}
            </div>
          )}

          {queueTab === 'disk' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[300px] overflow-y-auto">
              {analytics.highDiskVolumes.length === 0 ? (
                <div className="py-10 text-center text-slate-500">
                  No volumes above 75% utilization.
                </div>
              ) : (
                analytics.highDiskVolumes.slice(0, 10).map((v, i) => (
                  <button
                    key={`${v.asset.id}-${v.mount}-${i}`}
                    type="button"
                    onClick={() => onSelectAsset(v.asset)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1 rounded transition-colors"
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

          <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-xs">
            <button
              type="button"
              onClick={() => onNavigate('assets')}
              className="inline-flex items-center gap-1 font-medium text-blue-700 hover:underline"
            >
              <span>Open inventory</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
            {analytics.applicablePairs > 0 && (
              <button
                type="button"
                onClick={() => onNavigate('compliance')}
                className="text-slate-500 hover:text-slate-900 transition-colors"
              >
                View compliance
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Secondary Context (only rendered when relevant telemetry exists) */}
      {hasSecondaryContext && (
        <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {analytics.firmwareDrift.length > 0 && (
            <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900">Firmware drift</h3>
                <span className="text-xs text-slate-500 tabular-nums">
                  {analytics.driftedGroupCount} model{analytics.driftedGroupCount === 1 ? '' : 's'} drifted
                </span>
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {analytics.firmwareDrift.slice(0, 5).map((grp) => (
                  <button
                    key={grp.key}
                    type="button"
                    onClick={() =>
                      onNavigate('assets', {
                        search: grp.model !== 'Unknown' ? grp.model : grp.vendor,
                      })
                    }
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1 rounded"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">
                        {grp.vendor} {grp.model}
                      </div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {grp.assetType} · {grp.versions.map((v) => `${v.version} (${v.count})`).slice(0, 3).join(', ')}
                      </div>
                    </div>
                    <span
                      className={`text-[11px] font-medium tabular-nums shrink-0 ${
                        grp.drifted ? 'text-amber-700' : 'text-emerald-700'
                      }`}
                    >
                      {grp.drifted ? `${grp.distinctVersions} versions` : 'Aligned'}
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {analytics.subnetReachability.length > 0 && (
            <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900">Subnet reachability</h3>
                <span className="text-xs text-slate-500 tabular-nums">
                  {analytics.subnetReachability.length} subnet{analytics.subnetReachability.length === 1 ? '' : 's'}
                </span>
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {analytics.subnetReachability.slice(0, 5).map((sub) => (
                  <button
                    key={sub.subnet}
                    type="button"
                    onClick={() => {
                      const prefix = sub.subnet.includes('/24')
                        ? sub.subnet.replace(/\.0\/24$/, '.')
                        : sub.subnet;
                      onNavigate('assets', { search: prefix });
                    }}
                    className="w-full py-2.5 space-y-1.5 text-left hover:bg-slate-50 px-1 rounded"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium text-slate-900">{sub.subnet}</span>
                      <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                        {sub.healthy}/{sub.total} online · {sub.reachabilityPct}%
                      </span>
                    </div>
                    <StackedSegmentBar
                      showCounts={false}
                      segments={[
                        { key: 'Healthy', label: 'Online', value: sub.healthy, color: '#16a34a' },
                        { key: 'Degraded', label: 'Degraded', value: sub.degraded, color: '#d97706' },
                        { key: 'Stale', label: 'Stale', value: sub.stale, color: '#64748b' },
                        { key: 'Unreachable', label: 'Offline', value: sub.unreachable, color: '#dc2626' },
                      ]}
                    />
                  </button>
                ))}
              </div>
            </div>
          )}

          {analytics.connectorHealth.rows.length > 0 && analytics.firmwareDrift.length === 0 && (
            <div className="rounded-lg border border-slate-200 bg-white p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900">Site connectors</h3>
                <button
                  type="button"
                  onClick={() => onNavigate('connectors')}
                  className="text-xs font-medium text-blue-700 hover:underline"
                >
                  Manage
                </button>
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {analytics.connectorHealth.rows.slice(0, 5).map((row) => (
                  <button
                    key={row.connector.id}
                    type="button"
                    onClick={() => onNavigate('connectors')}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1 rounded"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">{row.connector.name}</div>
                      <div className="text-[11px] text-slate-500 truncate tabular-nums">
                        {row.connector.site} · {row.heartbeatAgeLabel}
                      </div>
                    </div>
                    <StatusBadge label={row.effectiveStatus} compact />
                  </button>
                ))}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
