import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  ArrowUpDown,
  Clock,
  Download,
  Radar,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  Search,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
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
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import {
  type AreaPoint,
  type ChartDatum,
  InteractiveAreaChart,
  InteractiveBarChart,
  InteractiveDonutChart,
  MicroMeter,
  RadialGauge,
  SegmentedToggle,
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

const PALETTE = ['#1d4ed8', '#0284c7', '#0d9488', '#4f46e5', '#d97706', '#64748b'];

const LIFECYCLE_COLORS: Record<string, string> = {
  Supported: '#16a34a',
  'Extended Support': '#0284c7',
  'End of Support Soon': '#d97706',
  'End of Life': '#dc2626',
};

type MatrixSortField = 'risk' | 'compliance' | 'hostname' | 'disk' | 'lastScan';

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
  const [lastRefreshedAt, setLastRefreshedAt] = useState<string>(() =>
    new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  );
  const [wizardDismissed, setWizardDismissed] = useState(false);

  // Left analytics panel
  const [postureTab, setPostureTab] = useState<'gauges' | 'mix' | 'rings'>('gauges');
  const [mixDimension, setMixDimension] = useState<'os' | 'category' | 'environment'>('os');

  // Right analytics panel
  const [chartTab, setChartTab] = useState<'exposure' | 'trend' | 'capacity' | 'lifecycle'>(
    summary.applicableNonExcludedPairs > 0 ? 'exposure' : 'capacity'
  );

  // Action workbench panel
  const [queueTab, setQueueTab] = useState<'cves' | 'rollouts' | 'endpoints' | 'disk'>('cves');
  const [queueSearch, setQueueSearch] = useState('');

  // Bottom Fleet Posture Matrix table controls
  const [matrixFilter, setMatrixFilter] = useState<'all' | 'exposed' | 'attention' | 'reboots'>(
    'all'
  );
  const [matrixSearch, setMatrixSearch] = useState('');
  const [matrixSortField, setMatrixSortField] = useState<MatrixSortField>('risk');
  const [matrixSortDir, setMatrixSortDir] = useState<'asc' | 'desc'>('desc');
  const [showAllMatrix, setShowAllMatrix] = useState(false);

  // Live auto-refresh polling
  useEffect(() => {
    if (!onRefreshWorkspace || autoRefreshSec === 0) return;
    const timer = window.setInterval(() => {
      onRefreshWorkspace()
        .then(() => {
          setLastRefreshedAt(
            new Date().toLocaleTimeString([], {
              hour: '2-digit',
              minute: '2-digit',
              second: '2-digit',
            })
          );
        })
        .catch(() => {
          // Silent background poll retry on next interval
        });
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

  const handleLocalScan = async () => {
    setScanningLocal(true);
    try {
      await onDiscoverLocal();
      setLastRefreshedAt(
        new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      );
    } finally {
      setScanningLocal(false);
    }
  };

  const handleSync = async () => {
    setSyncing(true);
    try {
      await onSyncFeeds();
      setLastRefreshedAt(
        new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      );
    } finally {
      setSyncing(false);
    }
  };

  const handleNetDiscovery = async () => {
    if (!onRunAutoDiscovery) {
      onNavigate('domain-scan');
      return;
    }
    setDiscoveringNet(true);
    try {
      await onRunAutoDiscovery();
      setLastRefreshedAt(
        new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      );
    } finally {
      setDiscoveringNet(false);
    }
  };

  const handleManualRefresh = async () => {
    if (!onRefreshWorkspace) return;
    setRefreshing(true);
    try {
      await onRefreshWorkspace();
      setLastRefreshedAt(
        new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
      );
    } finally {
      setRefreshing(false);
    }
  };

  const totalStorageTb = analytics.totalDiskGb >= 1024;
  const formatStorage = (gb: number) =>
    totalStorageTb ? `${(gb / 1024).toFixed(1)} TB` : `${Math.round(gb)} GB`;

  const rolloutActionCount = !readOnlyMode
    ? analytics.pendingApprovals.length +
      analytics.jobQueue.failedRollouts.length +
      analytics.deploymentStats.active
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

  const showAnyScopeSelect =
    filterOptions.sites.length > 1 ||
    filterOptions.groups.length > 1 ||
    filterOptions.environments.length > 1 ||
    filterOptions.assetTypes.length > 1 ||
    filterOptions.criticalities.length > 1;

  return (
    <div className="space-y-5">
      {/* Command Header + Live Controls */}
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4">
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

      {/* Multi-Dimension Scope Filter Bar */}
      {(showAnyScopeSelect || activeFilterCount > 0) && (
        <section className="rounded-lg border border-slate-200 bg-white px-4 py-2.5 flex flex-wrap items-center gap-2.5 no-print">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 mr-1">
            Scope
          </span>
          {filterOptions.sites.length > 1 && (
            <select
              aria-label="Filter by site"
              value={scopeFilters.site}
              onChange={(e) => setScopeFilters((p) => ({ ...p, site: e.target.value }))}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-700"
            >
              <option value="ALL">All sites ({filterOptions.sites.length})</option>
              {filterOptions.sites.map((s) => (
                <option key={s} value={s}>
                  Site: {s}
                </option>
              ))}
            </select>
          )}
          {filterOptions.groups.length > 1 && (
            <select
              aria-label="Filter by group"
              value={scopeFilters.groupTag}
              onChange={(e) => setScopeFilters((p) => ({ ...p, groupTag: e.target.value }))}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-700"
            >
              <option value="ALL">All groups ({filterOptions.groups.length})</option>
              {filterOptions.groups.map((g) => (
                <option key={g} value={g}>
                  Group: {g}
                </option>
              ))}
            </select>
          )}
          {filterOptions.environments.length > 1 && (
            <select
              aria-label="Filter by environment"
              value={scopeFilters.environment}
              onChange={(e) => setScopeFilters((p) => ({ ...p, environment: e.target.value }))}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-700"
            >
              <option value="ALL">All environments</option>
              {filterOptions.environments.map((env) => (
                <option key={env} value={env}>
                  Env: {env}
                </option>
              ))}
            </select>
          )}
          {filterOptions.assetTypes.length > 1 && (
            <select
              aria-label="Filter by endpoint type"
              value={scopeFilters.assetType}
              onChange={(e) => setScopeFilters((p) => ({ ...p, assetType: e.target.value }))}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-700"
            >
              <option value="ALL">All endpoint types</option>
              {filterOptions.assetTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          )}
          {filterOptions.criticalities.length > 1 && (
            <select
              aria-label="Filter by criticality"
              value={scopeFilters.criticality}
              onChange={(e) => setScopeFilters((p) => ({ ...p, criticality: e.target.value }))}
              className="rounded-md border border-slate-200 bg-white px-2.5 py-1 text-xs text-slate-700"
            >
              <option value="ALL">All criticalities</option>
              {filterOptions.criticalities.map((c) => (
                <option key={c} value={c}>
                  Criticality: {c}
                </option>
              ))}
            </select>
          )}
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

      {/* Onboarding Quick-Start (before first endpoint is inventoried) */}
      {assets.length === 0 && !wizardDismissed && (
        <section className="rounded-lg border border-slate-200 bg-white p-6">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1 max-w-2xl">
              <h3 className="text-base font-semibold text-slate-900">
                Initialize Endpoint Discovery & Patch Intelligence
              </h3>
              <p className="text-sm text-slate-500 leading-relaxed">
                Start with a non-intrusive inventory scan of this host, sweep your subnet or Active
                Directory domain for endpoints, and sync live CISA KEV / MSRC / EPSS feeds.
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
                  <span>Open AD / CIDR scanner</span>
                </button>
                <button
                  type="button"
                  disabled={syncing}
                  onClick={handleSync}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 text-slate-500 ${syncing ? 'animate-spin' : ''}`}
                  />
                  <span>{syncing ? 'Syncing…' : 'Sync vulnerability feeds'}</span>
                </button>
              </>
            )}
            <span className="text-xs text-slate-400 ml-auto tabular-nums">
              {updates.length > 0 ? `${updates.length} advisories loaded` : 'No advisories synced yet'}
            </span>
          </div>
        </section>
      )}

      {/* Executive 6-KPI Unified Hairline Strip */}
      <section className="rounded-lg border border-slate-200 bg-white grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 divide-y md:divide-y-0 divide-x divide-slate-100">
        {/* KPI 1: Patch Compliance */}
        <button
          type="button"
          onClick={() => onNavigate(analytics.applicablePairs > 0 ? 'compliance' : 'assets')}
          className="p-4 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
              {analytics.applicablePairs > 0 ? 'Patch compliance' : 'Inventory coverage'}
            </span>
            {complianceTrendDelta && analytics.applicablePairs > 0 && (
              <span
                className={`font-mono text-[11px] font-medium tabular-nums ${
                  complianceTrendDelta.diff > 0
                    ? 'text-emerald-700'
                    : complianceTrendDelta.diff < 0
                      ? 'text-red-700'
                      : 'text-slate-400'
                }`}
              >
                {complianceTrendDelta.diff > 0 ? '+' : ''}
                {complianceTrendDelta.diff}%
              </span>
            )}
          </div>
          <div
            className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
              analytics.applicablePairs > 0
                ? (analytics.compliancePct ?? 0) >= 85
                  ? 'text-emerald-700'
                  : (analytics.compliancePct ?? 0) >= 65
                    ? 'text-amber-700'
                    : 'text-red-700'
                : 'text-slate-900'
            }`}
          >
            {analytics.applicablePairs > 0
              ? `${analytics.compliancePct}%`
              : analytics.totalAssets > 0
                ? `${analytics.hardwareCoveragePct}%`
                : '—'}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 tabular-nums truncate">
            {analytics.applicablePairs > 0
              ? `${analytics.compliantPairs}/${analytics.applicablePairs} verified · ${analytics.missingUpdatePairs} open`
              : `${analytics.hardwareScannedCount}/${analytics.totalAssets} specs collected`}
          </div>
        </button>

        {/* KPI 2: Critical & KEV Exposure */}
        <button
          type="button"
          onClick={() => onNavigate('compliance', { severity: 'Critical' })}
          className="p-4 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            Critical & KEV risk
          </div>
          <div
            className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
              analytics.missingCriticalCount > 0 || analytics.missingKevCount > 0
                ? 'text-red-700'
                : 'text-emerald-700'
            }`}
          >
            {analytics.missingCriticalCount}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 tabular-nums truncate">
            {analytics.missingKevCount} KEV open · {analytics.ransomwareLinkedCount} ransomware
          </div>
        </button>

        {/* KPI 3: Remediation SLA */}
        <button
          type="button"
          onClick={() => setQueueTab('cves')}
          className="p-4 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            SLA breached
          </div>
          <div
            className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
              analytics.slaMetrics.breachedCount > 0
                ? 'text-red-700'
                : analytics.slaMetrics.dueSoonCount > 0
                  ? 'text-amber-700'
                  : 'text-emerald-700'
            }`}
          >
            {analytics.slaMetrics.breachedCount}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 tabular-nums truncate">
            {analytics.slaMetrics.dueSoonCount} due ≤3d · {analytics.slaMetrics.overdueKevCount} KEV overdue
          </div>
        </button>

        {/* KPI 4: Endpoint Reachability */}
        <button
          type="button"
          onClick={() => onNavigate('assets')}
          className="p-4 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            Fleet reachability
          </div>
          <div
            className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
              analytics.totalAssets === 0
                ? 'text-slate-900'
                : (analytics.reachabilityPct ?? 0) >= 85
                  ? 'text-slate-900'
                  : (analytics.reachabilityPct ?? 0) >= 60
                    ? 'text-amber-700'
                    : 'text-red-700'
            }`}
          >
            {analytics.totalAssets > 0 ? `${analytics.reachabilityPct}%` : '—'}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 tabular-nums truncate">
            {analytics.totalAssets > 0
              ? `${analytics.healthCounts.Healthy}/${analytics.totalAssets} online · ${analytics.freshnessCounts.under24h} <24h`
              : 'Awaiting first scan'}
          </div>
        </button>

        {/* KPI 5: Rollout & Reboot Pipeline */}
        <button
          type="button"
          onClick={() => {
            if (!readOnlyMode && analytics.pendingApprovals.length > 0) {
              onNavigate('approvals');
            } else {
              setQueueTab(analytics.rebootRequiredHosts.length > 0 ? 'endpoints' : 'rollouts');
            }
          }}
          className="p-4 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            Reboots & approvals
          </div>
          <div
            className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
              analytics.jobQueue.failedRollouts.length > 0
                ? 'text-red-700'
                : analytics.rebootRequiredHosts.length > 0 || analytics.pendingApprovals.length > 0
                  ? 'text-amber-700'
                  : 'text-slate-900'
            }`}
          >
            {analytics.rebootRequiredHosts.length + (!readOnlyMode ? analytics.pendingApprovals.length : 0)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 tabular-nums truncate">
            {analytics.rebootRequiredHosts.length} reboots ·{' '}
            {readOnlyMode ? 'Read-only' : `${analytics.pendingApprovals.length} approvals`}
          </div>
        </button>

        {/* KPI 6: Backup & EOL Readiness */}
        <button
          type="button"
          onClick={() => {
            setChartTab('lifecycle');
          }}
          className="p-4 text-left hover:bg-slate-50/70 transition-colors"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
            Backup & EOL risk
          </div>
          <div
            className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
              analytics.backupReadiness.readinessPct === null
                ? 'text-slate-900'
                : analytics.backupReadiness.readinessPct >= 85
                  ? 'text-emerald-700'
                  : 'text-amber-700'
            }`}
          >
            {analytics.backupReadiness.readinessPct !== null
              ? `${analytics.backupReadiness.readinessPct}%`
              : `${analytics.lifecycleRiskCount}`}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 tabular-nums truncate">
            {analytics.backupReadiness.eligibleCount > 0
              ? `${analytics.backupReadiness.coveredCount}/${analytics.backupReadiness.eligibleCount} backed up · ${analytics.lifecycleRiskCount} EOL/EOS`
              : `${analytics.lifecycleRiskCount} EOL/EOS · ${analytics.infraAssetCount} infra`}
          </div>
        </button>
      </section>

      {/* Primary Visual Analytics Band */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: Fleet Gauges, Composition & Rollout Rings */}
        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">Telemetry & fleet mix</h3>
              <span className="text-[11px] text-slate-500 tabular-nums">
                {installedSoftware.length.toLocaleString()} cataloged packages
              </span>
            </div>
            <SectionTabs
              ariaLabel="Telemetry views"
              active={postureTab}
              onChange={setPostureTab}
              tabs={[
                { id: 'gauges', label: 'Posture gauges' },
                { id: 'mix', label: 'Fleet mix' },
                { id: 'rings', label: 'Rollout rings', count: analytics.ringRolloutStats.length },
              ]}
            />
          </div>

          {postureTab === 'gauges' && (
            <div className="flex-1 flex flex-col justify-between space-y-5">
              <div className="grid grid-cols-2 divide-x divide-slate-100">
                <div className="pr-3">
                  <RadialGauge
                    embedded
                    title={analytics.applicablePairs > 0 ? 'Compliance' : 'Specs coverage'}
                    value={
                      analytics.applicablePairs > 0
                        ? analytics.compliancePct
                        : analytics.hardwareCoveragePct
                    }
                    subtitle={
                      analytics.applicablePairs > 0
                        ? (analytics.compliancePct ?? 0) >= 85
                          ? 'Healthy SLA'
                          : 'Needs patching'
                        : 'Inventoried'
                    }
                    detailLine={
                      analytics.applicablePairs > 0
                        ? `${analytics.compliantPairs}/${analytics.applicablePairs} pairs`
                        : `${analytics.hardwareScannedCount}/${analytics.totalAssets} hosts`
                    }
                    onClick={() =>
                      onNavigate(analytics.applicablePairs > 0 ? 'compliance' : 'assets')
                    }
                  />
                </div>
                <div className="pl-3">
                  <RadialGauge
                    embedded
                    title="Reachability"
                    value={analytics.reachabilityPct}
                    subtitle={
                      analytics.totalAssets > 0
                        ? (analytics.reachabilityPct ?? 0) >= 85
                          ? 'Connected'
                          : 'Check agents'
                        : 'No endpoints'
                    }
                    detailLine={`${analytics.healthCounts.Healthy} online · ${analytics.healthCounts.Unreachable + analytics.healthCounts.Stale} offline/stale`}
                    onClick={() => onNavigate('assets')}
                  />
                </div>
              </div>

              <div className="pt-3 border-t border-slate-100 space-y-2">
                <StackedSegmentBar
                  label="Inventory scan freshness"
                  segments={[
                    {
                      key: 'under24h',
                      label: '<24h',
                      value: analytics.freshnessCounts.under24h,
                      color: '#16a34a',
                    },
                    {
                      key: 'days1to7',
                      label: '1–7d',
                      value: analytics.freshnessCounts.days1to7,
                      color: '#0284c7',
                    },
                    {
                      key: 'days7to30',
                      label: '7–30d',
                      value: analytics.freshnessCounts.days7to30,
                      color: '#d97706',
                    },
                    {
                      key: 'over30d',
                      label: '30d+',
                      value: analytics.freshnessCounts.over30d,
                      color: '#dc2626',
                    },
                    {
                      key: 'never',
                      label: 'Never',
                      value: analytics.freshnessCounts.never,
                      color: '#94a3b8',
                    },
                  ]}
                  onSelect={(seg) => {
                    if (seg.key === 'days7to30' || seg.key === 'over30d' || seg.key === 'never') {
                      setMatrixFilter('attention');
                    } else {
                      onNavigate('assets');
                    }
                  }}
                />
              </div>
            </div>
          )}

          {postureTab === 'mix' && (
            <div className="flex-1 flex flex-col justify-between space-y-4">
              <div className="flex items-center justify-between gap-2">
                <SegmentedToggle
                  value={mixDimension}
                  onChange={setMixDimension}
                  options={[
                    { value: 'os', label: 'OS platform' },
                    { value: 'category', label: 'Device role' },
                    { value: 'environment', label: 'Environment' },
                  ]}
                />
                <span className="text-[11px] text-slate-400">Click slice to filter</span>
              </div>

              <InteractiveDonutChart
                data={donutData}
                centerValue={analytics.totalAssets}
                centerLabel="Endpoints"
                emptyMessage="Run discovery to classify operating systems and device roles."
                onSelect={(datum) => {
                  if (mixDimension === 'environment') {
                    setScopeFilters((prev) => ({
                      ...prev,
                      environment: prev.environment === datum.label ? 'ALL' : datum.label,
                    }));
                  } else {
                    setMatrixSearch(datum.label === 'Workstations' ? 'Windows' : datum.label);
                  }
                }}
              />
            </div>
          )}

          {postureTab === 'rings' && (
            <div className="flex-1 flex flex-col justify-between space-y-3">
              {analytics.ringRolloutStats.length === 0 ? (
                <div className="py-10 text-center text-xs text-slate-500">
                  No deployment rings configured yet.
                </div>
              ) : (
                <div className="divide-y divide-slate-100 text-xs">
                  {analytics.ringRolloutStats.map((ring) => {
                    const healthyPct =
                      ring.assetCount > 0
                        ? Math.round((ring.healthyCount / ring.assetCount) * 100)
                        : 0;
                    return (
                      <button
                        key={ring.ringId}
                        type="button"
                        onClick={() => onNavigate('deployments')}
                        className="w-full py-2.5 text-left hover:bg-slate-50 px-1 rounded transition-colors space-y-1"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-slate-900">
                            Ring {ring.order}: {ring.name}
                          </span>
                          <span className="font-mono text-[11px] text-slate-600 tabular-nums">
                            {ring.assetCount} asset{ring.assetCount === 1 ? '' : 's'}
                            {ring.openCriticalCount > 0 ? (
                              <span className="text-red-700 font-semibold">
                                {' · '}
                                {ring.openCriticalCount} crit
                              </span>
                            ) : null}
                          </span>
                        </div>
                        <div className="flex items-center justify-between gap-3">
                          <span className="text-[11px] text-slate-500 truncate">
                            {ring.description}
                          </span>
                          <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                            {healthyPct}% online
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
              <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-xs">
                <span className="text-slate-500 tabular-nums">
                  {analytics.deploymentStats.completed} completed ·{' '}
                  {analytics.deploymentStats.active} active
                </span>
                <button
                  type="button"
                  onClick={() => onNavigate('deployments')}
                  className="font-medium text-blue-700 hover:underline"
                >
                  Open rollouts
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Right: Exposure, 30-Day Compliance Trend, Storage Capacity & Lifecycle */}
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">
                Vulnerability exposure & capacity
              </h3>
              <div className="flex items-center gap-3 text-[11px] text-slate-500 tabular-nums">
                {analytics.avgOpenRiskScore !== null && (
                  <span>
                    Avg risk{' '}
                    <strong className="font-mono text-slate-800">
                      {analytics.avgOpenRiskScore}/100
                    </strong>
                  </span>
                )}
                {analytics.unassessedPairs > 0 && (
                  <button
                    type="button"
                    onClick={() => onNavigate('updates')}
                    className="text-amber-700 hover:underline font-medium"
                  >
                    {analytics.unassessedPairs} unassessed
                  </button>
                )}
              </div>
            </div>
            <SectionTabs
              ariaLabel="Fleet analytics views"
              active={chartTab}
              onChange={setChartTab}
              tabs={[
                { id: 'exposure', label: 'Severity exposure' },
                { id: 'trend', label: '30-day trend' },
                { id: 'capacity', label: 'Disk usage' },
                { id: 'lifecycle', label: 'OS lifecycle' },
              ]}
            />
          </div>

          {chartTab === 'exposure' && (
            <div className="flex-1 flex flex-col justify-between space-y-4">
              {analytics.severityExposure.every((r) => r.total === 0) ? (
                <div className="py-10 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-lg">
                  Sync CISA KEV / MSRC feeds or scan local host packages to map vulnerability
                  exposure across your endpoints.
                </div>
              ) : (
                <div className="space-y-4">
                  {analytics.severityExposure.map((row) => (
                    <StackedSegmentBar
                      key={row.severity}
                      label={row.severity}
                      segments={[
                        {
                          key: 'compliant',
                          label: 'Compliant',
                          value: row.compliant,
                          color: '#16a34a',
                        },
                        {
                          key: 'open',
                          label: 'Open / Unverified',
                          value: row.open,
                          color: row.severity === 'Critical' ? '#dc2626' : '#d97706',
                        },
                        {
                          key: 'excluded',
                          label: 'Excluded',
                          value: row.excluded,
                          color: '#94a3b8',
                        },
                      ]}
                      onSelect={() => onNavigate('compliance', { severity: row.severity })}
                    />
                  ))}
                </div>
              )}
              <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 tabular-nums">
                <span>
                  {analytics.compliantPairs} verified compliant · {analytics.missingUpdatePairs}{' '}
                  open gaps · {analytics.excludedPairs} excluded
                </span>
                <button
                  type="button"
                  onClick={() => onNavigate('compliance')}
                  className="font-medium text-blue-700 hover:underline"
                >
                  Open compliance matrix
                </button>
              </div>
            </div>
          )}

          {chartTab === 'trend' && (
            <div className="flex-1 flex flex-col justify-between space-y-3">
              <InteractiveAreaChart
                points={trendPoints}
                unit="%"
                color="#1d4ed8"
                emptyMessage="Compliance trend points will populate after scans record snapshots."
              />
              {complianceTrendDelta && (
                <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-xs text-slate-500 tabular-nums">
                  <span>
                    Net change over last {complianceTrendDelta.daysSpan}d:{' '}
                    <strong
                      className={
                        complianceTrendDelta.diff >= 0 ? 'text-emerald-700' : 'text-red-700'
                      }
                    >
                      {complianceTrendDelta.diff > 0 ? '+' : ''}
                      {complianceTrendDelta.diff}%
                    </strong>
                  </span>
                  <button
                    type="button"
                    onClick={() => onNavigate('reports')}
                    className="font-medium text-blue-700 hover:underline"
                  >
                    Executive reports
                  </button>
                </div>
              )}
            </div>
          )}

          {chartTab === 'capacity' && (
            <div className="flex-1 flex flex-col justify-between space-y-4">
              <InteractiveBarChart
                data={capacityData}
                valueUnit="%"
                maxValue={100}
                emptyMessage="Run hardware inventory scans to inspect logical volume utilization."
                onSelect={(d) => {
                  const a = scopedAssets.find((x) => x.id === d.key);
                  if (a) onSelectAsset(a);
                }}
              />
              <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 tabular-nums">
                <span>
                  {analytics.totalDiskGb > 0
                    ? `${formatStorage(analytics.usedDiskGb)} / ${formatStorage(analytics.totalDiskGb)} across ${analytics.totalLogicalVolumes} volumes`
                    : 'No logical volumes'}
                </span>
                <span>
                  SMART: {analytics.healthyDisks} healthy · {analytics.unhealthyDisks} unhealthy
                  {analytics.unknownHealthDisks > 0
                    ? ` · ${analytics.unknownHealthDisks} unknown`
                    : ''}
                </span>
              </div>
            </div>
          )}

          {chartTab === 'lifecycle' && (
            <div className="flex-1 flex flex-col justify-between space-y-4">
              <InteractiveBarChart
                data={lifecycleBarData}
                emptyMessage="No OS or firmware lifecycle classifications recorded yet."
                onSelect={(d) => onNavigate('assets', { supportStatus: d.label })}
              />
              <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 tabular-nums">
                <span>
                  Architecture: {analytics.physicalCount} physical · {analytics.virtualCount}{' '}
                  virtual · {analytics.totalCores} total CPU cores
                </span>
                <span>{analytics.totalRamGb.toFixed(0)} GB fleet RAM</span>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Operational Remediation Workbench + Patch Pipeline Health */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left: Risk-Prioritized Remediation & Operations Queue */}
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <h3 className="text-sm font-semibold text-slate-900">
              Priority remediation & operations
            </h3>
            <div className="relative w-full sm:w-56">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={queueSearch}
                onChange={(e) => setQueueSearch(e.target.value)}
                placeholder="Filter CVE, host, rollout…"
                aria-label="Filter remediation queue"
                className="w-full rounded-md border border-slate-200 bg-white pl-8 pr-2.5 py-1 text-xs text-slate-700 placeholder:text-slate-400 focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>

          <SectionTabs
            ariaLabel="Priority operations tabs"
            active={queueTab}
            onChange={setQueueTab}
            tabs={[
              {
                id: 'cves',
                label: 'Risk-ranked CVEs',
                count: analytics.topRiskPriorities.length,
              },
              {
                id: 'rollouts',
                label: 'Approvals & rollouts',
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
                            <span className="text-[11px] font-semibold text-red-700">
                              CISA KEV
                            </span>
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
                  Read-only Audit Mode is enabled. Patch deployments and approvals are suspended.
                </div>
              ) : analytics.pendingApprovals.length === 0 &&
                filteredDeploymentsForQueue.length === 0 ? (
                <div className="py-10 text-center text-slate-500">
                  No pending approvals or patch deployments recorded yet.
                </div>
              ) : (
                <>
                  {analytics.pendingApprovals.map((apr) => {
                    const dep = deployments.find((d) => d.id === apr.deploymentId);
                    return (
                      <button
                        key={apr.id}
                        type="button"
                        onClick={() => onNavigate('approvals')}
                        className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1.5 rounded transition-colors"
                      >
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 truncate">
                            {dep?.name || apr.deploymentId}
                          </div>
                          <div className="text-[11px] text-slate-500 truncate tabular-nums">
                            Approval gate · {apr.riskLevel} · Requested by {apr.requestedByName} (
                            {apr.targetCount} targets)
                          </div>
                        </div>
                        <StatusBadge label="Pending approval" compact />
                      </button>
                    );
                  })}
                  {filteredDeploymentsForQueue.slice(0, 8).map((dep) => (
                    <button
                      key={dep.id}
                      type="button"
                      onClick={() => onSelectDeployment(dep)}
                      className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 px-1.5 rounded transition-colors"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-slate-900 truncate">{dep.name}</div>
                        <div className="text-[11px] text-slate-500 tabular-nums truncate">
                          {dep.adapterMode} · {dep.successCount} succeeded · {dep.failureCount}{' '}
                          failed · {formatShortDate(dep.createdAt)}
                        </div>
                      </div>
                      <StatusBadge label={dep.status} compact />
                    </button>
                  ))}
                </>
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
              Browse {updates.length} updates
            </button>
          </div>
        </div>

        {/* Right: Patch Pipeline, Maintenance, Connectors & Network Health */}
        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white divide-y divide-slate-100">
          {/* Maintenance Window & Live Job Queue */}
          <div className="p-5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">
                Maintenance & execution queue
              </h3>
              <button
                type="button"
                onClick={() => onNavigate('maintenance')}
                className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
              >
                Windows ({analytics.activeMaintenanceWindowsCount})
              </button>
            </div>
            {analytics.nextMaintenanceWindow ? (
              <div className="flex items-center justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <div className="font-medium text-slate-900 truncate">
                    {analytics.nextMaintenanceWindow.window.name}
                  </div>
                  <div className="text-[11px] text-slate-500 truncate tabular-nums">
                    {analytics.nextMaintenanceWindow.window.assetGroup} ·{' '}
                    {analytics.nextMaintenanceWindow.window.recurrence} (
                    {analytics.nextMaintenanceWindow.window.startTime}–
                    {analytics.nextMaintenanceWindow.window.endTime})
                  </div>
                </div>
                <span
                  className={`inline-flex items-center gap-1 font-mono text-[11px] font-semibold tabular-nums shrink-0 ${
                    analytics.nextMaintenanceWindow.isPastDue
                      ? 'text-amber-700'
                      : 'text-blue-700'
                  }`}
                >
                  <Clock className="w-3 h-3" />
                  <span>{analytics.nextMaintenanceWindow.countdownLabel}</span>
                </span>
              </div>
            ) : (
              <div className="text-xs text-slate-500">
                No active maintenance window scheduled.
              </div>
            )}
            <div className="pt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500 tabular-nums">
              <span>{analytics.jobQueue.running} running</span>
              <span>{analytics.jobQueue.queued} queued</span>
              {analytics.jobQueue.stuck > 0 && (
                <span className="text-amber-700 font-medium">
                  {analytics.jobQueue.stuck} stuck
                </span>
              )}
              {analytics.jobQueue.activeDomainScans > 0 && (
                <span className="text-blue-700 font-medium">
                  {analytics.jobQueue.activeDomainScans} discovery scan active
                </span>
              )}
            </div>
          </div>

          {/* Pre-Patch Backup Readiness */}
          <div className="p-5 space-y-2">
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

          {/* Site Connectors & Credential Vault */}
          <div className="p-5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">
                Collectors & credential vault
              </h3>
              <div className="flex items-center gap-3 text-xs">
                <button
                  type="button"
                  onClick={() => onNavigate('credentials')}
                  className="text-slate-600 hover:text-slate-900 tabular-nums whitespace-nowrap shrink-0"
                >
                  Vault ({credentialRefs.length})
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
                      <div className="font-medium text-slate-900 truncate">
                        {row.connector.name}
                      </div>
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

          {/* Subnet Reachability & Firmware Drift */}
          <div className="p-5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900">
                Subnets & firmware alignment
              </h3>
              <span className="text-[11px] text-slate-500 tabular-nums">
                {analytics.subnetReachability.length} subnet
                {analytics.subnetReachability.length === 1 ? '' : 's'}
                {analytics.infraAssetCount > 0
                  ? ` · ${analytics.driftedGroupCount} fw drift`
                  : ''}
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
                        {
                          key: 'Degraded',
                          label: 'Degraded',
                          value: sub.degraded,
                          color: '#d97706',
                        },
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

      {/* Bottom Interactive Scoped Endpoint Posture Explorer */}
      <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-100 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-2">
            <div className="flex items-center gap-3">
              <h3 className="text-sm font-semibold text-slate-900">
                Scoped endpoint posture matrix
              </h3>
              <span className="text-xs text-slate-500 tabular-nums">
                {filteredMatrixRows.length} host{filteredMatrixRows.length === 1 ? '' : 's'}
              </span>
            </div>
            <SectionTabs
              ariaLabel="Endpoint matrix posture filters"
              active={matrixFilter}
              onChange={(next) => {
                setMatrixFilter(next);
                setShowAllMatrix(false);
              }}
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
                onChange={(e) => setMatrixSearch(e.target.value)}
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
          <div className="py-12 text-center text-xs text-slate-500">
            {assets.length === 0
              ? 'No endpoints inventoried yet. Run a host scan or network discovery to populate fleet telemetry.'
              : 'No endpoints match the selected posture filter or search query.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-100 bg-slate-50/70 text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  <th className="py-2.5 px-4">
                    <button
                      type="button"
                      onClick={() => toggleMatrixSort('hostname')}
                      className="inline-flex items-center gap-1 hover:text-slate-900"
                    >
                      <span>Endpoint</span>
                      {renderSortIcon('hostname')}
                    </button>
                  </th>
                  <th className="py-2.5 px-3">Role & OS</th>
                  <th className="py-2.5 px-3">Health</th>
                  <th className="py-2.5 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => toggleMatrixSort('compliance')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto"
                    >
                      <span>Compliance</span>
                      {renderSortIcon('compliance')}
                    </button>
                  </th>
                  <th className="py-2.5 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => toggleMatrixSort('risk')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto"
                    >
                      <span>Open gaps</span>
                      {renderSortIcon('risk')}
                    </button>
                  </th>
                  <th className="py-2.5 px-3 text-right">Apps</th>
                  <th className="py-2.5 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => toggleMatrixSort('disk')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto"
                    >
                      <span>Worst disk</span>
                      {renderSortIcon('disk')}
                    </button>
                  </th>
                  <th className="py-2.5 px-4 text-right">
                    <button
                      type="button"
                      onClick={() => toggleMatrixSort('lastScan')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 ml-auto"
                    >
                      <span>Last scan</span>
                      {renderSortIcon('lastScan')}
                    </button>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(showAllMatrix ? filteredMatrixRows : filteredMatrixRows.slice(0, 10)).map(
                  (row) => (
                    <tr
                      key={row.asset.id}
                      onClick={() => onSelectAsset(row.asset)}
                      className="hover:bg-slate-50/80 cursor-pointer transition-colors"
                    >
                      <td className="py-2.5 px-4 max-w-[220px]">
                        <div className="font-medium text-slate-900 truncate">
                          {row.asset.hostname}
                        </div>
                        <div className="text-[11px] text-slate-500 font-mono truncate tabular-nums">
                          {row.asset.ipAddresses[0] || 'No IP'} · {row.asset.site}
                          {row.asset.groupTag ? ` · ${row.asset.groupTag}` : ''}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 max-w-[200px]">
                        <div className="text-slate-800 truncate">{row.asset.assetType}</div>
                        <div className="text-[11px] text-slate-500 truncate">{row.osLabel}</div>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex flex-col gap-0.5">
                          <StatusBadge label={row.effectiveHealth} compact />
                          {row.rebootPending && (
                            <span className="text-[10px] font-medium text-amber-700">
                              Reboot pending
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        <MicroMeter percent={row.compliancePct} invertTone={false} />
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                        {row.openCriticalCount > 0 ? (
                          <span className="font-semibold text-red-700">
                            {row.openCriticalCount} crit
                          </span>
                        ) : (
                          <span className="text-slate-400">0 crit</span>
                        )}
                        <span className="text-slate-400"> / {row.openPairsCount}</span>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono text-slate-700 tabular-nums">
                        {row.softwareCount}
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        <MicroMeter percent={row.worstVolumePct} invertTone />
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono text-[11px] text-slate-500 tabular-nums whitespace-nowrap">
                        {row.lastScanLabel}
                      </td>
                    </tr>
                  )
                )}
              </tbody>
            </table>
          </div>
        )}

        {filteredMatrixRows.length > 10 && (
          <div className="px-5 py-2.5 border-t border-slate-100 flex items-center justify-between text-xs bg-slate-50/40">
            <span className="text-slate-500 tabular-nums">
              Showing {showAllMatrix ? filteredMatrixRows.length : 10} of{' '}
              {filteredMatrixRows.length} scoped endpoints
            </span>
            <button
              type="button"
              onClick={() => setShowAllMatrix((v) => !v)}
              className="font-medium text-blue-700 hover:underline"
            >
              {showAllMatrix ? 'Show top 10' : `Show all ${filteredMatrixRows.length}`}
            </button>
          </div>
        )}
      </section>
    </div>
  );
}
