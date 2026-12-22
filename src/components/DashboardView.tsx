import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, ArrowRight, ShieldCheck } from 'lucide-react';
import type { Asset, Deployment, UpdateItem } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { getSetupSteps, type WizardStepId } from './SetupWizardModal.tsx';
import {
  applyScopeFilters,
  computeDashboardAnalytics,
  countActiveFilters,
  EMPTY_DASHBOARD_FILTERS,
  extractFilterOptions,
  formatAgeFromHours,
  formatCapacityGb,
  type DashboardScopeFilters,
  type FleetMatrixRow,
} from '../utils/dashboardAnalytics.ts';
import { DashboardAnalyticsBand } from './dashboard/DashboardAnalyticsBand.tsx';
import { DashboardCommandHeader } from './dashboard/DashboardCommandHeader.tsx';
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
  | 'update-sources'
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
      <DashboardCommandHeader
        lastRefreshedAt={lastRefreshedAt}
        activeFilterCount={activeFilterCount}
        scopedAssetsCount={scopedAssets.length}
        totalAssetsCount={assets.length}
        lastScanLabel={analytics.lastScanLabel}
        lastFeedSyncAge={formatIsoAge(settings.lastFeedSyncAt)}
        lastDiscoveryAge={formatIsoAge(settings.lastAutoDiscoveryAt)}
        readOnlyMode={readOnlyMode}
        canOperate={canOperate}
        refreshing={refreshing}
        autoRefreshSec={autoRefreshSec}
        onChangeAutoRefresh={setAutoRefreshSec}
        onManualRefresh={handleManualRefresh}
        matrixRows={analytics.matrixRows}
        syncing={syncing}
        discoveringNet={discoveringNet}
        scanningLocal={scanningLocal}
        onSync={handleSync}
        onNetDiscovery={handleNetDiscovery}
        onLocalScan={handleLocalScan}
        showRefreshControls={Boolean(onRefreshWorkspace)}
        showAnyScopeSelect={showAnyScopeSelect}
        filterOptions={filterOptions}
        scopeFilters={scopeFilters}
        onChangeScopeFilters={setScopeFilters}
        setupRequiredIncomplete={setupRequiredIncomplete}
        checklistDismissed={checklistDismissed}
        setupSteps={setupSteps}
        setupCompletedCount={setupCompletedCount}
        onOpenSetupWizard={onOpenSetupWizard}
        onDismissChecklist={onDismissChecklist}
      />

      {/* Action1 / SanerNow Style Executive Action Center Banner */}
      {(() => {
        const urgentCount =
          analytics.missingCriticalCount +
          analytics.slaMetrics.breachedCount +
          analytics.rebootRequiredHosts.length;
        if (urgentCount > 0) {
          return (
            <div className="rounded-lg border border-amber-200 bg-amber-50/80 px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-xs text-amber-950 shadow-sm no-print">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0" />
                <span>
                  <strong className="font-semibold">Action Center Alert:</strong> {analytics.missingCriticalCount} critical updates missing · {analytics.slaMetrics.breachedCount} SLA breaches · {analytics.rebootRequiredHosts.length} endpoints pending reboot.
                </span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => onNavigate('updates')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-700 text-white font-medium hover:bg-amber-800 transition-colors"
                >
                  <span>Resolve in Updates</span>
                  <ArrowRight className="w-3 h-3" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('compliance')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-amber-300 bg-white text-amber-900 font-medium hover:bg-amber-100 transition-colors"
                >
                  <span>View CVE Risk</span>
                </button>
              </div>
            </div>
          );
        }
        return (
          <div className="rounded-lg border border-emerald-200 bg-emerald-50/80 px-3.5 py-2.5 flex items-center justify-between gap-2.5 text-xs text-emerald-950 shadow-sm no-print">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0" />
              <span>
                <strong className="font-semibold">Enterprise Posture Secure:</strong> All scoped endpoints are fully compliant with patch baselines and remediation SLAs.
              </span>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('compliance')}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-emerald-300 bg-white text-emerald-900 font-medium hover:bg-emerald-100 transition-colors shrink-0"
            >
              <span>View Posture Report</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          </div>
        );
      })()}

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
