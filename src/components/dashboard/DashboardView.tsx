import { useMemo, useState } from 'react';
import { AlertTriangle, ArrowRight, ChevronDown, ChevronUp, ShieldCheck } from 'lucide-react';
import type { Asset, Deployment, UpdateItem } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';
import { getSetupSteps, type WizardStepId } from '../wizard/wizardStepsMeta.ts';
import {
  applyScopeFilters,
  computeDashboardAnalytics,
  countActiveFilters,
  EMPTY_DASHBOARD_FILTERS,
  extractFilterOptions,
  type DashboardScopeFilters,
  type FleetMatrixRow,
} from '../../utils/dashboardAnalytics.ts';
import { DashboardAnalyticsBand } from './DashboardAnalyticsBand.tsx';
import { DashboardCommandHeader } from './DashboardCommandHeader.tsx';
import { DashboardKpiStrip } from './DashboardKpiStrip.tsx';
import {
  DashboardPostureMatrix,
  type MatrixSortField,
} from './DashboardPostureMatrix.tsx';
import { DashboardRemediationBand, type DeviceMissingRow } from './DashboardRemediationBand.tsx';
import type { AreaPoint, ChartDatum } from '../ui/DashboardCharts.tsx';
import { ActionDeckLayout } from '../layouts/ActionDeckLayout.tsx';
import { BentoHubLayout } from '../layouts/BentoHubLayout.tsx';
import { FleetMapLayout } from '../layouts/FleetMapLayout.tsx';
import {
  buildLiveFleetStats,
  type WorkspaceViewMode,
} from '../layouts/layoutMetrics.ts';
import { WorkspaceModeBar } from '../layouts/LayoutVisuals.tsx';
import { SplitInspectorLayout } from '../layouts/SplitInspectorLayout.tsx';
import { SwissEditorialLayout } from '../layouts/SwissEditorialLayout.tsx';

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

export function DashboardView({
  workspace,
  canOperate,
  onNavigate,
  onSyncFeeds,
  onRefreshWorkspace,
  onRunAutoDiscovery,
  onRetryFailedDeployment,
  onSelectAsset,
  onSelectUpdate,
  onSelectDeployment,
  policyConfirmed = false,
  onOpenSetupWizard,
  checklistDismissed = false,
  onDismissChecklist,
  viewMode = 'classic',
  onChangeViewMode,
  onScanSelected,
  onOpenNocWallboard,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onSyncFeeds: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onRunAutoDiscovery?: () => Promise<void>;
  onRetryFailedDeployment?: (dep: Deployment) => void;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectDeployment: (dep: Deployment) => void;
  policyConfirmed?: boolean;
  onOpenSetupWizard?: (step?: WizardStepId) => void;
  checklistDismissed?: boolean;
  onDismissChecklist?: () => void;
  viewMode?: WorkspaceViewMode;
  onChangeViewMode?: (mode: WorkspaceViewMode) => void;
  onScanSelected?: (ids: string[]) => void;
  onOpenNocWallboard?: () => void;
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
    credentialRefs,
    domainScanJobSummaries,
  } = workspace;

  const [scopeFilters, setScopeFilters] = useState<DashboardScopeFilters>(EMPTY_DASHBOARD_FILTERS);
  const [runningFullCheck, setRunningFullCheck] = useState(false);
  const [fullCheckSummary, setFullCheckSummary] = useState<string | null>(null);
  const [discoveringNet, setDiscoveringNet] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [showMoreInsights, setShowMoreInsights] = useState(false);

  const setupSteps = useMemo(() => getSetupSteps(workspace, policyConfirmed), [workspace, policyConfirmed]);
  const setupCompletedCount = setupSteps.filter((s) => s.complete).length;
  const setupRequiredIncomplete = setupSteps.some((s) => !s.optional && !s.complete);

  const [postureTab, setPostureTab] = useState<'gauges' | 'mix'>('gauges');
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
          secondary: `${r.worstVolumeMount || '/'}`,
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
    } finally {
      setBusy(false);
    }
  };
  const handleRunFullCheck = () =>
    runBusyAction(setRunningFullCheck, async () => {
      await onSyncFeeds();
      setFullCheckSummary(
        `Threat feeds synced and missing updates refreshed across ${assets.length} device${assets.length === 1 ? '' : 's'}. Select devices in Endpoints to run targeted endpoint scans.`
      );
    });
  const handleNetDiscovery = () =>
    onRunAutoDiscovery ? runBusyAction(setDiscoveringNet, onRunAutoDiscovery) : onNavigate('domain-scan');
  const handleManualRefresh = () => (onRefreshWorkspace ? runBusyAction(setRefreshing, onRefreshWorkspace) : Promise.resolve());

  const totalStorageTb = analytics.totalDiskGb >= 1024;
  const formatStorage = (gb: number) =>
    totalStorageTb ? `${(gb / 1024).toFixed(1)} TB` : `${Math.round(gb)} GB`;

  const rolloutActionCount =
    analytics.jobQueue.failedRollouts.length + analytics.deploymentStats.active;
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

  const deviceMissingRows = useMemo<DeviceMissingRow[]>(() => {
    const byId = new Map<string, DeviceMissingRow>();
    const updateMap = new Map(updates.map((u) => [u.id, u]));
    const scopedIdSet = new Set(scopedAssets.map((a) => a.id));
    const assetMap = new Map(scopedAssets.map((a) => [a.id, a]));
    const OPEN = new Set(['Pending', 'Approved', 'Scheduled', 'Reboot required', 'Failed']);

    for (const au of assetUpdates) {
      if (!scopedIdSet.has(au.assetId) || !OPEN.has(au.status)) continue;
      const asset = assetMap.get(au.assetId);
      const upd = updateMap.get(au.updateId);
      if (!asset || !upd) continue;
      const existing = byId.get(asset.id) ?? {
        asset,
        openCount: 0,
        criticalCount: 0,
        exploitedCount: 0,
        topFixLabels: [],
      };
      existing.openCount++;
      if (upd.severity === 'Critical') existing.criticalCount++;
      if (upd.knownExploited || upd.knownRansomwareCampaign) existing.exploitedCount++;
      if (existing.topFixLabels.length < 4 && !existing.topFixLabels.includes(upd.externalId)) {
        existing.topFixLabels.push(upd.externalId);
      }
      byId.set(asset.id, existing);
    }

    const list = Array.from(byId.values()).sort(
      (a, b) =>
        b.exploitedCount - a.exploitedCount ||
        b.criticalCount - a.criticalCount ||
        b.openCount - a.openCount ||
        a.asset.hostname.localeCompare(b.asset.hostname)
    );
    if (!q) return list;
    return list.filter(
      (r) =>
        r.asset.hostname.toLowerCase().includes(q) ||
        r.asset.site.toLowerCase().includes(q) ||
        r.topFixLabels.some((lbl) => lbl.toLowerCase().includes(q))
    );
  }, [scopedAssets, assetUpdates, updates, q]);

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
      if (matrixSortField === 'hostname') return a.asset.hostname.localeCompare(b.asset.hostname) * dir;
      if (matrixSortField === 'compliance') return ((a.compliancePct ?? 101) - (b.compliancePct ?? 101)) * dir;
      if (matrixSortField === 'disk') return ((a.worstVolumePct ?? -1) - (b.worstVolumePct ?? -1)) * dir;
      if (matrixSortField === 'lastScan') return ((a.lastScanAgeHours ?? Number.MAX_SAFE_INTEGER) - (b.lastScanAgeHours ?? Number.MAX_SAFE_INTEGER)) * dir;
      if (a.openCriticalCount !== b.openCriticalCount) return (a.openCriticalCount - b.openCriticalCount) * dir;
      if (a.openPairsCount !== b.openPairsCount) return (a.openPairsCount - b.openPairsCount) * dir;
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

  const liveStats = useMemo(
    () => buildLiveFleetStats(workspace, analytics, scopedAssets),
    [workspace, analytics, scopedAssets]
  );

  const [localViewMode, setLocalViewMode] = useState<WorkspaceViewMode>(viewMode);
  const effectiveViewMode = onChangeViewMode ? viewMode : localViewMode;
  const handleViewModeChange = (next: WorkspaceViewMode) => {
    if (onChangeViewMode) onChangeViewMode(next);
    else setLocalViewMode(next);
  };
  const handleScan = (ids: string[]) => {
    if (onScanSelected) onScanSelected(ids);
    else onNavigate('assets');
  };

  const urgentCount =
    analytics.missingCriticalCount +
    analytics.slaMetrics.breachedCount +
    analytics.rebootRequiredHosts.length;

  return (
    <div className="space-y-3">
      <DashboardCommandHeader
        activeFilterCount={activeFilterCount}
        scopedAssetsCount={scopedAssets.length}
        totalAssetsCount={assets.length}
        lastScanLabel={analytics.lastScanLabel}
        canOperate={canOperate}
        refreshing={refreshing}
        onManualRefresh={handleManualRefresh}
        runningFullCheck={runningFullCheck}
        discoveringNet={discoveringNet}
        onRunFullCheck={handleRunFullCheck}
        onNetDiscovery={handleNetDiscovery}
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
        onOpenNocWallboard={onOpenNocWallboard}
      />

      {fullCheckSummary && (
        <div className="rounded-lg border border-blue-200 bg-blue-50/80 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs text-blue-950 no-print">
          <span>{fullCheckSummary}</span>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('updates')}
              className="font-semibold text-blue-800 hover:underline whitespace-nowrap"
            >
              Review missing updates
            </button>
            <button
              type="button"
              onClick={() => setFullCheckSummary(null)}
              className="text-blue-700 hover:underline"
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {assets.length === 0 && (
        <section
          aria-label="No assets discovered"
          className="rounded-lg border border-blue-200 bg-blue-50/70 px-4 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="space-y-0.5 min-w-0">
            <h2 className="text-sm font-semibold text-slate-900">No assets in this workspace yet</h2>
            <p className="text-xs text-slate-600">
              Start a scan or run network discovery to enroll your first endpoints before reviewing patch gaps.
            </p>
          </div>
          <button
            type="button"
            disabled={discoveringNet}
            onClick={() => {
              if (onOpenSetupWizard) {
                onOpenSetupWizard('discover');
              } else if (canOperate && onRunAutoDiscovery) {
                void handleNetDiscovery();
              } else {
                onNavigate('domain-scan');
              }
            }}
            className="inline-flex items-center justify-center px-3.5 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {discoveringNet ? 'Discovering…' : 'Discover assets'}
          </button>
        </section>
      )}

      <div className="flex items-center justify-end no-print">
        <WorkspaceModeBar mode={effectiveViewMode} onChange={handleViewModeChange} />
      </div>

      {effectiveViewMode === 'bento-hub' && (
        <BentoHubLayout
          stats={liveStats}
          trendPoints={trendPoints}
          canOperate={canOperate}
          onScanSelected={handleScan}
          onSelectAsset={onSelectAsset}
          onSelectUpdate={onSelectUpdate}
          onNavigate={onNavigate}
        />
      )}

      {effectiveViewMode === 'split-inspector' && (
        <SplitInspectorLayout
          stats={liveStats}
          canOperate={canOperate}
          onScanSelected={handleScan}
          onSelectAsset={onSelectAsset}
          onSelectUpdate={onSelectUpdate}
          onNavigate={onNavigate}
        />
      )}

      {effectiveViewMode === 'action-deck' && (
        <ActionDeckLayout
          stats={liveStats}
          trendPoints={trendPoints}
          canOperate={canOperate}
          onScanSelected={handleScan}
          onRetryFailedDeployment={onRetryFailedDeployment}
          onSelectAsset={onSelectAsset}
          onNavigate={onNavigate}
        />
      )}

      {effectiveViewMode === 'fleet-map' && (
        <FleetMapLayout
          stats={liveStats}
          canOperate={canOperate}
          onScanSelected={handleScan}
          onSelectAsset={onSelectAsset}
          onNavigate={onNavigate}
        />
      )}

      {effectiveViewMode === 'swiss-editorial' && (
        <SwissEditorialLayout
          stats={liveStats}
          trendPoints={trendPoints}
          canOperate={canOperate}
          onScanSelected={handleScan}
          onSelectAsset={onSelectAsset}
          onNavigate={onNavigate}
        />
      )}

      {effectiveViewMode === 'classic' && (
      <>
      {/* Single focused Action Banner */}
      {urgentCount > 0 ? (
        <div className="rounded-lg border border-amber-200 bg-amber-50/80 px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs text-amber-950 no-print">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0" />
            <span>
              <strong className="font-semibold">Action needed:</strong> Critical fixes, overdue updates, or restarts are waiting.
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('updates')}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-md bg-amber-700 text-white font-medium hover:bg-amber-800 transition-colors shrink-0 self-start sm:self-auto"
          >
            <span>Open Patches</span>
            <ArrowRight className="w-3 h-3" />
          </button>
        </div>
      ) : (
        <div className="rounded-lg border border-emerald-200 bg-emerald-50/80 px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs text-emerald-950 no-print">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0" />
            <span>
              <strong className="font-semibold">All clear:</strong> No critical fixes, overdue updates, or restarts waiting.
            </span>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('compliance')}
            className="inline-flex items-center gap-1 text-emerald-900 font-medium hover:underline shrink-0"
          >
            <span>View Compliance</span>
            <ArrowRight className="w-3 h-3" />
          </button>
        </div>
      )}

      {/* 4 Essential KPIs */}
      <DashboardKpiStrip
        analytics={analytics}
        complianceTrendDelta={complianceTrendDelta}
        onNavigate={onNavigate}
        onFocusQueueTab={setQueueTab}
      />

      {/* Focused Remediation Queue (always visible) */}
      <DashboardRemediationBand
        analytics={analytics}
        canOperate={canOperate}
        staleHours={staleHours}
        updatesCount={updates.length}
        deploymentsCount={deployments.length}
        credentialRefsCount={credentialRefs.length}
        queueTab={queueTab}
        onChangeQueueTab={setQueueTab}
        queueSearch={queueSearch}
        onChangeQueueSearch={setQueueSearch}
        filteredRiskPriorities={filteredRiskPriorities}
        deviceMissingRows={deviceMissingRows}
        filteredDeploymentsForQueue={filteredDeploymentsForQueue}
        rolloutActionCount={rolloutActionCount}
        endpointsAttentionTotal={endpointsAttentionTotal}
        onRetryFailedDeployment={onRetryFailedDeployment}
        onNavigate={onNavigate}
        onSelectAsset={onSelectAsset}
        onSelectUpdate={onSelectUpdate}
        onSelectDeployment={onSelectDeployment}
      />

      {/* Progressive Disclosure for Charts & Full Endpoint Matrix */}
      <div className="pt-1">
        <button
          type="button"
          onClick={() => setShowMoreInsights((v) => !v)}
          className="w-full rounded-lg border border-slate-200 bg-white hover:bg-slate-50 px-4 py-2.5 flex items-center justify-between text-xs font-medium text-slate-700 transition-colors"
        >
          <span>
            {showMoreInsights
              ? 'Hide detailed analytics & endpoint matrix'
              : 'Show detailed analytics, charts & endpoint matrix'}
          </span>
          {showMoreInsights ? (
            <ChevronUp className="w-4 h-4 text-slate-500" />
          ) : (
            <ChevronDown className="w-4 h-4 text-slate-500" />
          )}
        </button>
      </div>

      {showMoreInsights && (
        <div className="space-y-3">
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
      )}
      </>
      )}
    </div>
  );
}
