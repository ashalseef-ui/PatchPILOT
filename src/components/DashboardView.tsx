import {
  ArrowRight,
  Check,
  Download,
  Radar,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { getSetupSteps, type WizardStepId } from './SetupWizardModal.tsx';
import {
  applyScopeFilters,
  computeDashboardAnalytics,
  countActiveFilters,
  downloadDashboardSnapshotCsv,
  EMPTY_DASHBOARD_FILTERS,
  extractFilterOptions,
  formatAgeFromHours,
  formatCapacityGb,
  type DashboardScopeFilters,
  type FleetMatrixRow,
} from '../utils/dashboardAnalytics.ts';
import { DashboardAnalyticsBand } from './dashboard/DashboardAnalyticsBand.tsx';
import { DashboardKpiStrip } from './dashboard/DashboardKpiStrip.tsx';
import {
  DashboardPostureMatrix,
  type MatrixSortField,
} from './dashboard/DashboardPostureMatrix.tsx';
import { DashboardRemediationBand } from './dashboard/DashboardRemediationBand.tsx';
import type { AreaPoint, ChartDatum } from './ui/DashboardCharts.tsx';

export type NavView =
  | 'dashboard'
  | 'assets'
  | 'domain-scan'
  | 'updates'
  | 'compliance'
  | 'deployments'
  | 'reports'
  | 'audit'
  | 'connectors'
  | 'credentials'
  | 'settings'
  | 'tutorial';

const PALETTE = ['#1d4ed8', '#0284c7', '#0d9488', '#4f46e5', '#d97706', '#64748b'];

const LIFECYCLE_COLORS: Record<string, string> = {
  Supported: '#16a34a',
  'Extended Support': '#0284c7',
  'End of Support Soon': '#d97706',
  'End of Life': '#dc2626',
};

function formatIsoAge(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return 'Never';
  const hours = Math.max(0, (Date.now() - ts) / 3_600_000);
  return formatAgeFromHours(hours);
}

export function DashboardView({
  workspace,
  canOperate,
  onNavigate,
  onDiscoverLocal,
  onSyncFeeds,
  onRefreshWorkspace,
  onRunAutoDiscovery,
  onSelectAsset,
  onSelectUpdate,
  onSelectDeployment,
  policyConfirmed = false,
  onOpenSetupWizard,
  checklistDismissed = false,
  onDismissChecklist,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onDiscoverLocal: () => Promise<void>;
  onSyncFeeds: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onRunAutoDiscovery?: () => Promise<void>;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectDeployment: (dep: Deployment) => void;
  policyConfirmed?: boolean;
  onOpenSetupWizard?: (step?: WizardStepId) => void;
  checklistDismissed?: boolean;
  onDismissChecklist?: () => void;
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
    rings,
    ringMembers,
    configurationBackups,
    approvals,
    maintenanceWindows,
    credentialRefs,
    domainScanJobSummaries,
  } = workspace;
  const readOnlyMode = Boolean(settings.readOnlyMode);

  const [scopeFilters, setScopeFilters] = useState<DashboardScopeFilters>(EMPTY_DASHBOARD_FILTERS);
  const [scanningLocal, setScanningLocal] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [discoveringNet, setDiscoveringNet] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [autoRefreshSec, setAutoRefreshSec] = useState<0 | 30 | 60>(0);
  const formatNowClock = () =>
    new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string>(formatNowClock);
  const setupSteps = useMemo(() => getSetupSteps(workspace, policyConfirmed), [workspace, policyConfirmed]);
  const setupCompletedCount = setupSteps.filter((s) => s.complete).length;
  const setupRequiredIncomplete = setupSteps.some((s) => !s.optional && !s.complete);

  const [postureTab, setPostureTab] = useState<'gauges' | 'mix' | 'rings'>('gauges');
  const [mixDimension, setMixDimension] = useState<'os' | 'category' | 'environment'>('os');
  const [chartTab, setChartTab] = useState<'exposure' | 'trend' | 'capacity' | 'lifecycle'>(
    summary.applicableNonExcludedPairs > 0 ? 'exposure' : 'capacity'
  );
  const [queueTab, setQueueTab] = useState<'cves' | 'rollouts' | 'endpoints' | 'disk'>('cves');
  const [queueSearch, setQueueSearch] = useState('');
  const [matrixFilter, setMatrixFilter] = useState<'all' | 'exposed' | 'attention' | 'reboots'>('all');
  const [matrixSearch, setMatrixSearch] = useState('');
  const [matrixSortField, setMatrixSortField] = useState<MatrixSortField>('risk');
  const [matrixSortDir, setMatrixSortDir] = useState<'asc' | 'desc'>('desc');
  const [showAllMatrix, setShowAllMatrix] = useState(false);

  useEffect(() => {
    if (!onRefreshWorkspace || autoRefreshSec === 0) return;
    const timer = window.setInterval(() => {
      onRefreshWorkspace().then(() => setLastRefreshedAt(formatNowClock())).catch(() => {});
    }, autoRefreshSec * 1000);
    return () => window.clearInterval(timer);
  }, [autoRefreshSec, onRefreshWorkspace]);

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
        rings,
        ringMembers,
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
      rings,
      ringMembers,
      configurationBackups,
      approvals,
      maintenanceWindows,
      domainScanJobSummaries,
      staleHours,
      settings.riskSlaDays,
    ]
  );

  const donutData = useMemo<ChartDatum[]>(() => {
    const source =
      mixDimension === 'os'
        ? analytics.osBreakdown
        : mixDimension === 'category'
          ? analytics.endpointCategoryBreakdown
          : analytics.environmentBreakdown;
    return source.slice(0, 6).map((b, i) => ({
      key: b.key,
      label: b.label,
      value: b.count,
      secondary: `${b.pct}%`,
      color: PALETTE[i % PALETTE.length],
    }));
  }, [analytics.osBreakdown, analytics.endpointCategoryBreakdown, analytics.environmentBreakdown, mixDimension]);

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

  const lifecycleBarData = useMemo<ChartDatum[]>(() => {
    const order: Array<keyof typeof analytics.lifecycleCounts> = [
      'Supported',
      'Extended Support',
      'End of Support Soon',
      'End of Life',
    ];
    return order
      .map((label) => {
        const value = analytics.lifecycleCounts[label] || 0;
        return {
          key: label,
          label,
          value,
          secondary:
            analytics.totalAssets > 0
              ? `${Math.round((value / analytics.totalAssets) * 100)}%`
              : undefined,
          color: LIFECYCLE_COLORS[label] || '#64748b',
        };
      })
      .filter((d) => d.value > 0 || analytics.totalAssets === 0);
  }, [analytics.lifecycleCounts, analytics.totalAssets]);

  const trendPoints = useMemo<AreaPoint[]>(
    () =>
      summary.trend30Days.map((p) => ({
        label: p.date.slice(5),
        value: p.compliancePercent,
        meta: `${p.compliantPairs} compliant · ${p.nonCompliantPairs} open`,
      })),
    [summary.trend30Days]
  );

  // Compute compliance delta over recorded trend window
  const complianceTrendDelta = useMemo(() => {
    if (summary.trend30Days.length < 2) return null;
    const latest = summary.trend30Days[summary.trend30Days.length - 1];
    const compareIdx = Math.max(0, summary.trend30Days.length - 8);
    const baseline = summary.trend30Days[compareIdx];
    const diff = Number((latest.compliancePercent - baseline.compliancePercent).toFixed(1));
    return {
      diff,
      daysSpan: Math.max(1, summary.trend30Days.length - 1 - compareIdx),
    };
  }, [summary.trend30Days]);

  const runBusyAction = async (setBusy: (b: boolean) => void, fn: () => Promise<void>) => {
    setBusy(true);
    try {
      await fn();
      setLastRefreshedAt(formatNowClock());
    } finally {
      setBusy(false);
    }
  };
  const handleLocalScan = () => runBusyAction(setScanningLocal, onDiscoverLocal);
  const handleSync = () => runBusyAction(setSyncing, onSyncFeeds);
  const handleNetDiscovery = () =>
    onRunAutoDiscovery ? runBusyAction(setDiscoveringNet, onRunAutoDiscovery) : onNavigate('domain-scan');
  const handleManualRefresh = () => (onRefreshWorkspace ? runBusyAction(setRefreshing, onRefreshWorkspace) : Promise.resolve());

  const totalStorageTb = analytics.totalDiskGb >= 1024;
  const formatStorage = (gb: number) =>
    totalStorageTb ? `${(gb / 1024).toFixed(1)} TB` : `${Math.round(gb)} GB`;

  const rolloutActionCount = !readOnlyMode
    ? analytics.jobQueue.failedRollouts.length + analytics.deploymentStats.active
    : 0;
  const endpointsAttentionTotal =
    analytics.rebootRequiredHosts.length + analytics.attentionAssets.length;

  const q = queueSearch.trim().toLowerCase();

  const filteredRiskPriorities = useMemo(() => {
    if (!q) return analytics.topRiskPriorities;
    return analytics.topRiskPriorities.filter(
      (r) =>
        r.update.externalId.toLowerCase().includes(q) ||
        r.update.title.toLowerCase().includes(q) ||
        r.update.vendor.toLowerCase().includes(q) ||
        r.exposedAssetNames.some((n) => n.toLowerCase().includes(q))
    );
  }, [analytics.topRiskPriorities, q]);

  const filteredDeploymentsForQueue = useMemo(() => {
    const ordered = deployments
      .slice()
      .sort((a, b) => {
        const rank = (s: Deployment['status']) =>
          s === 'Failed' || s === 'Partially Completed'
            ? 0
            : s === 'Paused'
              ? 1
              : s === 'Running' || s === 'Queued'
                ? 2
                : 3;
        return rank(a.status) - rank(b.status) || Date.parse(b.createdAt) - Date.parse(a.createdAt);
      });
    if (!q) return ordered;
    return ordered.filter(
      (d) =>
        d.name.toLowerCase().includes(q) ||
        d.status.toLowerCase().includes(q) ||
        d.requestedByName.toLowerCase().includes(q)
    );
  }, [deployments, q]);

  // Scoped fleet posture matrix filtering & sorting
  const filteredMatrixRows = useMemo<FleetMatrixRow[]>(() => {
    let list = analytics.matrixRows;
    if (matrixFilter === 'exposed') {
      list = list.filter((r) => r.openPairsCount > 0 || r.openCriticalCount > 0);
    } else if (matrixFilter === 'attention') {
      list = list.filter((r) => r.effectiveHealth !== 'Healthy' || !r.asset.hardware);
    } else if (matrixFilter === 'reboots') {
      list = list.filter((r) => r.rebootPending);
    }

    const mq = matrixSearch.trim().toLowerCase();
    if (mq) {
      list = list.filter(
        (r) =>
          r.asset.hostname.toLowerCase().includes(mq) ||
          r.asset.ipAddresses.some((ip) => ip.toLowerCase().includes(mq)) ||
          r.osLabel.toLowerCase().includes(mq) ||
          r.asset.site.toLowerCase().includes(mq) ||
          (r.asset.groupTag || '').toLowerCase().includes(mq) ||
          r.asset.assetType.toLowerCase().includes(mq)
      );
    }

    const dir = matrixSortDir === 'asc' ? 1 : -1;
    return list.slice().sort((a, b) => {
      if (matrixSortField === 'hostname') {
        return a.asset.hostname.localeCompare(b.asset.hostname) * dir;
      }
      if (matrixSortField === 'compliance') {
        const av = a.compliancePct ?? 101;
        const bv = b.compliancePct ?? 101;
        return (av - bv) * dir;
      }
      if (matrixSortField === 'disk') {
        const av = a.worstVolumePct ?? -1;
        const bv = b.worstVolumePct ?? -1;
        return (av - bv) * dir;
      }
      if (matrixSortField === 'lastScan') {
        const av = a.lastScanAgeHours ?? Number.MAX_SAFE_INTEGER;
        const bv = b.lastScanAgeHours ?? Number.MAX_SAFE_INTEGER;
        return (av - bv) * dir;
      }
      // Default: 'risk' -> openCriticalCount desc, openPairsCount desc, hostname asc
      if (a.openCriticalCount !== b.openCriticalCount) {
        return (a.openCriticalCount - b.openCriticalCount) * dir;
      }
      if (a.openPairsCount !== b.openPairsCount) {
        return (a.openPairsCount - b.openPairsCount) * dir;
      }
      return a.asset.hostname.localeCompare(b.asset.hostname);
    });
  }, [analytics.matrixRows, matrixFilter, matrixSearch, matrixSortField, matrixSortDir]);

  const toggleMatrixSort = (field: MatrixSortField) => {
    if (matrixSortField === field) {
      setMatrixSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setMatrixSortField(field);
      setMatrixSortDir(field === 'hostname' || field === 'compliance' ? 'asc' : 'desc');
    }
  };

  const showAnyScopeSelect =
    filterOptions.sites.length > 1 ||
    filterOptions.groups.length > 1 ||
    filterOptions.environments.length > 1 ||
    filterOptions.assetTypes.length > 1 ||
    filterOptions.criticalities.length > 1;

  return (
    <div className="space-y-2.5">
      {/* Command Header + Live Controls */}
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-2">
        <div className="space-y-1">
          <div className="flex flex-wrap items-baseline gap-3">
            <h2 className="font-display text-2xl font-bold text-slate-900 tracking-tight">
              Security & Patch Overview
            </h2>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              Refreshed {lastRefreshedAt}
            </span>
          </div>
          <p className="text-xs text-slate-500 tabular-nums">
            {activeFilterCount > 0
              ? `${scopedAssets.length} of ${assets.length} endpoints in scope`
              : `${assets.length} managed endpoint${assets.length === 1 ? '' : 's'}`}
            {' · '}Host scan {analytics.lastScanLabel}
            {' · '}Feeds {formatIsoAge(settings.lastFeedSyncAt)}
            {' · '}Discovery {formatIsoAge(settings.lastAutoDiscoveryAt)}
            {readOnlyMode ? ' · Read-only audit mode' : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print">
          {onRefreshWorkspace && (
            <div className="inline-flex items-center rounded-md border border-slate-200 bg-white divide-x divide-slate-200">
              <button
                type="button"
                disabled={refreshing}
                onClick={handleManualRefresh}
                title="Refresh live workspace telemetry"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 text-slate-500 ${refreshing ? 'animate-spin' : ''}`}
                />
                <span>Refresh</span>
              </button>
              <select
                aria-label="Live auto-refresh interval"
                value={autoRefreshSec}
                onChange={(e) => setAutoRefreshSec(Number(e.target.value) as 0 | 30 | 60)}
                className="px-2 py-1.5 text-xs text-slate-600 bg-transparent focus:outline-none cursor-pointer"
              >
                <option value={0}>Auto: Off</option>
                <option value={30}>Auto: 30s</option>
                <option value={60}>Auto: 60s</option>
              </select>
            </div>
          )}

          {analytics.matrixRows.length > 0 && (
            <button
              type="button"
              onClick={() => downloadDashboardSnapshotCsv(analytics.matrixRows)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0 transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-slate-500" />
              <span>Export CSV</span>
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
                <RefreshCw
                  className={`w-3.5 h-3.5 text-slate-500 ${syncing ? 'animate-spin' : ''}`}
                />
                <span>{syncing ? 'Syncing…' : 'Sync feeds'}</span>
              </button>
              <button
                type="button"
                disabled={discoveringNet}
                onClick={handleNetDiscovery}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
              >
                <Radar
                  className={`w-3.5 h-3.5 text-slate-500 ${discoveringNet ? 'animate-spin' : ''}`}
                />
                <span>{discoveringNet ? 'Sweeping…' : 'Discover network'}</span>
              </button>
              <button
                type="button"
                disabled={scanningLocal}
                onClick={handleLocalScan}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
              >
                <ScanSearch
                  className={`w-3.5 h-3.5 ${scanningLocal ? 'animate-spin' : ''}`}
                />
                <span>{scanningLocal ? 'Scanning…' : 'Scan host'}</span>
              </button>
            </>
          )}
        </div>
      </div>

      {(showAnyScopeSelect || activeFilterCount > 0) && (
        <section className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 flex flex-wrap items-center gap-2 no-print">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 mr-1">Scope</span>
          {(
            [
              { key: 'site', aria: 'Filter by site', allLabel: `All sites (${filterOptions.sites.length})`, options: filterOptions.sites, prefix: 'Site: ' },
              { key: 'groupTag', aria: 'Filter by group', allLabel: `All groups (${filterOptions.groups.length})`, options: filterOptions.groups, prefix: 'Group: ' },
              { key: 'environment', aria: 'Filter by environment', allLabel: 'All environments', options: filterOptions.environments, prefix: 'Env: ' },
              { key: 'assetType', aria: 'Filter by endpoint type', allLabel: 'All endpoint types', options: filterOptions.assetTypes, prefix: '' },
              { key: 'criticality', aria: 'Filter by criticality', allLabel: 'All criticalities', options: filterOptions.criticalities, prefix: 'Criticality: ' },
            ] as const
          )
            .filter((s) => s.options.length > 1)
            .map((s) => (
              <select
                key={s.key}
                aria-label={s.aria}
                value={scopeFilters[s.key]}
                onChange={(e) => setScopeFilters((p) => ({ ...p, [s.key]: e.target.value }))}
                className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-700"
              >
                <option value="ALL">{s.allLabel}</option>
                {s.options.map((v) => (
                  <option key={v} value={v}>
                    {s.prefix}
                    {v}
                  </option>
                ))}
              </select>
            ))}
          {activeFilterCount > 0 && (
            <button
              type="button"
              onClick={() => setScopeFilters(EMPTY_DASHBOARD_FILTERS)}
              className="inline-flex items-center gap-1 ml-auto text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
            >
              <RotateCcw className="w-3 h-3" />
              <span>Reset scope ({activeFilterCount})</span>
            </button>
          )}
        </section>
      )}

      {/* Slim Live Setup Checklist Bar */}
      {setupRequiredIncomplete && !checklistDismissed && (
        <section className="rounded-lg border border-slate-200 bg-white px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 min-w-0">
            <div className="flex items-center gap-2 shrink-0">
              <SlidersHorizontal className="w-4 h-4 text-blue-700" />
              <span className="text-xs font-semibold text-slate-900 whitespace-nowrap">
                Setup Checklist
              </span>
              <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                {setupCompletedCount}/{setupSteps.length}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs">
              {setupSteps.map((step) => (
                <button
                  key={step.id}
                  type="button"
                  onClick={() => onOpenSetupWizard?.(step.id)}
                  className={`inline-flex items-center gap-1.5 transition-colors whitespace-nowrap ${
                    step.complete
                      ? 'text-emerald-700 hover:text-emerald-800'
                      : 'text-slate-600 hover:text-blue-700'
                  }`}
                >
                  {step.complete ? (
                    <Check className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <span className="w-3 h-3 rounded-full border border-slate-300 shrink-0" />
                  )}
                  <span className={step.complete ? 'line-through decoration-emerald-400/60' : ''}>
                    {step.shortLabel}
                  </span>
                </button>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {onOpenSetupWizard && (
              <button
                type="button"
                onClick={() => {
                  const nextStep = setupSteps.find((s) => !s.optional && !s.complete)?.id || 'policy';
                  onOpenSetupWizard(nextStep);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 whitespace-nowrap"
              >
                <span>Resume Setup</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
            {onDismissChecklist && (
              <button
                type="button"
                onClick={onDismissChecklist}
                aria-label="Dismiss setup checklist"
                className="p-1.5 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100 shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>
        </section>
      )}

      <DashboardKpiStrip
        analytics={analytics}
        readOnlyMode={readOnlyMode}
        complianceTrendDelta={complianceTrendDelta}
        onNavigate={onNavigate}
        onFocusQueueTab={setQueueTab}
        onFocusChartTab={setChartTab}
      />

      <DashboardAnalyticsBand
        analytics={analytics}
        scopedAssets={scopedAssets}
        installedSoftwareCount={installedSoftware.length}
        postureTab={postureTab}
        onChangePostureTab={setPostureTab}
        mixDimension={mixDimension}
        onChangeMixDimension={setMixDimension}
        chartTab={chartTab}
        onChangeChartTab={setChartTab}
        donutData={donutData}
        trendPoints={trendPoints}
        capacityData={capacityData}
        lifecycleBarData={lifecycleBarData}
        complianceTrendDelta={complianceTrendDelta}
        formatStorage={formatStorage}
        onNavigate={onNavigate}
        onSelectAsset={onSelectAsset}
        onFilterAttention={() => setMatrixFilter('attention')}
        onFilterMatrixSearch={setMatrixSearch}
        onToggleEnvironmentFilter={setScopeFilters}
      />

      <DashboardRemediationBand
        analytics={analytics}
        readOnlyMode={readOnlyMode}
        staleHours={staleHours}
        updatesCount={updates.length}
        deploymentsCount={deployments.length}
        credentialRefsCount={credentialRefs.length}
        queueTab={queueTab}
        onChangeQueueTab={setQueueTab}
        queueSearch={queueSearch}
        onChangeQueueSearch={setQueueSearch}
        filteredRiskPriorities={filteredRiskPriorities}
        filteredDeploymentsForQueue={filteredDeploymentsForQueue}
        rolloutActionCount={rolloutActionCount}
        endpointsAttentionTotal={endpointsAttentionTotal}
        onNavigate={onNavigate}
        onSelectAsset={onSelectAsset}
        onSelectUpdate={onSelectUpdate}
        onSelectDeployment={onSelectDeployment}
      />

      <DashboardPostureMatrix
        totalAssetsCount={assets.length}
        analytics={analytics}
        filteredMatrixRows={filteredMatrixRows}
        matrixFilter={matrixFilter}
        onChangeMatrixFilter={(next) => {
          setMatrixFilter(next);
          setShowAllMatrix(false);
        }}
        matrixSearch={matrixSearch}
        onChangeMatrixSearch={setMatrixSearch}
        matrixSortField={matrixSortField}
        matrixSortDir={matrixSortDir}
        onToggleMatrixSort={toggleMatrixSort}
        showAllMatrix={showAllMatrix}
        onToggleShowAllMatrix={() => setShowAllMatrix((v) => !v)}
        onSelectAsset={onSelectAsset}
        onNavigate={onNavigate}
      />
    </div>
  );
}
