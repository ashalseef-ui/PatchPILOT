import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Download,
  FilterX,
  FolderKanban,
  FileBarChart2,
  Printer,
  Radar,
  RefreshCw,
  ScanSearch,
  X,
} from 'lucide-react';
import React, { useMemo, useState } from 'react';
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
import { DashboardFleetTable } from './DashboardFleetTable.tsx';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import {
  type AreaPoint,
  type ChartDatum,
  InteractiveAreaChart,
  InteractiveBarChart,
  InteractiveDonutChart,
  RadialGauge,
  SegmentedToggle,
  StackedSegmentBar,
} from './ui/DashboardCharts.tsx';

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
  | 'settings';

const PALETTE = ['#1d4ed8', '#0284c7', '#0d9488', '#4f46e5', '#d97706', '#475569', '#059669'];

const SOURCE_COLORS: Record<string, string> = {
  Registry: '#1d4ed8',
  'Package Manager': '#0d9488',
  'On-Device': '#4f46e5',
  Runtime: '#d97706',
};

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
  const { summary, assets, installedSoftware, updates, assetUpdates, settings } = workspace;
  const readOnlyMode = Boolean(settings.readOnlyMode);

  const [scopeFilters, setScopeFilters] = useState<DashboardScopeFilters>(EMPTY_DASHBOARD_FILTERS);
  const [scanningLocal, setScanningLocal] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [wizardDismissed, setWizardDismissed] = useState(false);

  const [breakdownMode, setBreakdownMode] = useState<'group' | 'os' | 'type' | 'site'>('group');
  const [postureMode, setPostureMode] = useState<'freshness' | 'lifecycle'>('freshness');
  const [analyticsTab, setAnalyticsTab] = useState<'storage' | 'memory' | 'severity' | 'compliance'>(
    summary.applicableNonExcludedPairs > 0 && !readOnlyMode ? 'severity' : 'storage'
  );
  const [queueTab, setQueueTab] = useState<'attention' | 'disk' | 'sprawl' | 'cves'>(
    summary.oldestUnpatchedCritical.length > 0 ? 'cves' : 'attention'
  );

  const filterOptions = useMemo(() => extractFilterOptions(assets), [assets]);
  const scopedAssets = useMemo(
    () => applyScopeFilters(assets, scopeFilters),
    [assets, scopeFilters]
  );
  const activeFilterCount = countActiveFilters(scopeFilters);

  const analytics = useMemo(
    () =>
      computeDashboardAnalytics({
        assets: scopedAssets,
        installedSoftware,
        updates,
        assetUpdates,
      }),
    [scopedAssets, installedSoftware, updates, assetUpdates]
  );

  const breakdownData = useMemo<ChartDatum[]>(() => {
    const keyFn =
      breakdownMode === 'group'
        ? (a: Asset) => a.groupTag || 'Ungrouped'
        : breakdownMode === 'os'
          ? getShortOsName
          : breakdownMode === 'type'
            ? (a: Asset) => a.assetType
            : (a: Asset) => a.site || 'Primary Site';

    const counts = new Map<string, number>();
    for (const a of scopedAssets) {
      const k = keyFn(a);
      counts.set(k, (counts.get(k) || 0) + 1);
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 7)
      .map(([label, value], i) => ({
        key: label,
        label,
        value,
        secondary:
          scopedAssets.length > 0 ? `${Math.round((value / scopedAssets.length) * 100)}%` : undefined,
        color: PALETTE[i % PALETTE.length],
      }));
  }, [scopedAssets, breakdownMode]);

  const softwareSourceData = useMemo<ChartDatum[]>(() => {
    return Array.from(analytics.sourceCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([cat, count]) => ({
        key: cat,
        label: cat,
        value: count,
        color: SOURCE_COLORS[cat] || '#64748b',
      }));
  }, [analytics.sourceCounts]);

  const freshnessData = useMemo<ChartDatum[]>(
    () => [
      { key: 'under24h', label: '< 24 hours', value: analytics.freshnessCounts.under24h, color: '#16a34a' },
      { key: 'days1to7', label: '1 – 7 days', value: analytics.freshnessCounts.days1to7, color: '#0284c7' },
      { key: 'days7to30', label: '7 – 30 days', value: analytics.freshnessCounts.days7to30, color: '#d97706' },
      { key: 'over30d', label: '> 30 days', value: analytics.freshnessCounts.over30d, color: '#dc2626' },
      { key: 'never', label: 'Never scanned', value: analytics.freshnessCounts.never, color: '#64748b' },
    ],
    [analytics.freshnessCounts]
  );

  const lifecycleData = useMemo<ChartDatum[]>(
    () => [
      { key: 'Supported', label: 'Supported', value: analytics.lifecycleCounts.Supported, color: '#16a34a' },
      {
        key: 'Extended Support',
        label: 'Extended Support',
        value: analytics.lifecycleCounts['Extended Support'],
        color: '#0284c7',
      },
      {
        key: 'End of Support Soon',
        label: 'EOS Soon',
        value: analytics.lifecycleCounts['End of Support Soon'],
        color: '#d97706',
      },
      {
        key: 'End of Life',
        label: 'End of Life',
        value: analytics.lifecycleCounts['End of Life'],
        color: '#dc2626',
      },
    ],
    [analytics.lifecycleCounts]
  );

  const deviceStorageData = useMemo<ChartDatum[]>(
    () =>
      analytics.matrixRows
        .filter((r) => r.diskUsedPct !== null)
        .sort((a, b) => (b.diskUsedPct || 0) - (a.diskUsedPct || 0))
        .slice(0, 7)
        .map((r) => ({
          key: r.asset.id,
          label: r.asset.hostname,
          value: r.diskUsedPct || 0,
          secondary: formatCapacityGb(r.diskTotalGb),
          color:
            (r.diskUsedPct || 0) >= 85
              ? '#dc2626'
              : (r.diskUsedPct || 0) >= 70
                ? '#d97706'
                : '#16a34a',
        })),
    [analytics.matrixRows]
  );

  const deviceMemoryData = useMemo<ChartDatum[]>(
    () =>
      analytics.matrixRows
        .filter((r) => r.ramGb > 0)
        .sort((a, b) => b.ramGb - a.ramGb)
        .slice(0, 7)
        .map((r) => ({
          key: r.asset.id,
          label: r.asset.hostname,
          value: Number(r.ramGb.toFixed(1)),
          secondary: `${r.cpuCores} cores`,
          color: '#0284c7',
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

  const scopedAssetIdSet = useMemo(() => new Set(scopedAssets.map((a) => a.id)), [scopedAssets]);
  const scopedCriticalCves = useMemo(
    () => summary.oldestUnpatchedCritical.filter((c) => scopedAssetIdSet.has(c.assetId)),
    [summary.oldestUnpatchedCritical, scopedAssetIdSet]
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

  const handleBreakdownClick = (d: ChartDatum) => {
    if (breakdownMode === 'site') {
      setScopeFilters((prev) => ({
        ...prev,
        site: prev.site === d.label ? 'ALL' : d.label,
      }));
    } else if (breakdownMode === 'group') {
      setScopeFilters((prev) => ({
        ...prev,
        groupTag: prev.groupTag === d.label ? 'ALL' : d.label,
      }));
    } else if (breakdownMode === 'type') {
      setScopeFilters((prev) => ({
        ...prev,
        assetType: prev.assetType === d.label ? 'ALL' : d.label,
      }));
    } else {
      onNavigate('assets', { search: d.label.replace(/…$/, '') });
    }
  };

  return (
    <div className="space-y-4">
      {/* Executive Command Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900 tracking-tight">
            Operations Command Center
          </h2>
          <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
            Scope: {activeFilterCount > 0 ? `${scopedAssets.length} of ${assets.length} filtered assets` : `All ${assets.length} asset(s)`}
            {' · '}Last scan: <span className="font-mono text-slate-700">{analytics.lastScanLabel}</span>
            {' · '}Mode: <span className="text-slate-700 font-medium">{readOnlyMode ? 'Read-Only Manual' : 'Managed'}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print">
          {canOperate && (
            <>
              <button
                type="button"
                disabled={scanningLocal}
                onClick={handleLocalScan}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <ScanSearch className={`w-3.5 h-3.5 ${scanningLocal ? 'animate-spin' : ''}`} />
                <span>{scanningLocal ? 'Scanning…' : 'Scan Local Host'}</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('domain-scan')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                <Radar className="w-3.5 h-3.5 text-blue-700" />
                <span>Domain Scan</span>
              </button>
              <button
                type="button"
                disabled={syncing}
                onClick={handleSync}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 text-slate-500 ${syncing ? 'animate-spin' : ''}`} />
                <span>{syncing ? 'Syncing…' : 'Sync Feeds'}</span>
              </button>
            </>
          )}
          <button
            type="button"
            disabled={analytics.matrixRows.length === 0}
            onClick={() => downloadDashboardSnapshotCsv(analytics.matrixRows)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-40 whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5 text-slate-500" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            <Printer className="w-3.5 h-3.5 text-slate-500" />
            <span>Print</span>
          </button>
        </div>
      </div>

      {/* Global Cross-Filter Bar */}
      {assets.length > 0 && (
        <section className="rounded-lg border border-slate-200 bg-white px-4 py-2.5 flex flex-wrap items-center gap-2.5 text-xs no-print">
          <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 mr-1">
            Global Scope
          </span>

          <select
            aria-label="Filter dashboard by site"
            value={scopeFilters.site}
            onChange={(e) => setScopeFilters((p) => ({ ...p, site: e.target.value }))}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800"
          >
            <option value="ALL">All Sites ({filterOptions.sites.length})</option>
            {filterOptions.sites.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter dashboard by group"
            value={scopeFilters.groupTag}
            onChange={(e) => setScopeFilters((p) => ({ ...p, groupTag: e.target.value }))}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800"
          >
            <option value="ALL">All Groups ({filterOptions.groups.length})</option>
            {filterOptions.groups.map((g) => (
              <option key={g} value={g}>
                {g}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter dashboard by environment"
            value={scopeFilters.environment}
            onChange={(e) => setScopeFilters((p) => ({ ...p, environment: e.target.value }))}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800"
          >
            <option value="ALL">All Environments</option>
            {filterOptions.environments.map((ev) => (
              <option key={ev} value={ev}>
                {ev}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter dashboard by asset type"
            value={scopeFilters.assetType}
            onChange={(e) => setScopeFilters((p) => ({ ...p, assetType: e.target.value }))}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800"
          >
            <option value="ALL">All Types</option>
            {filterOptions.assetTypes.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter dashboard by criticality"
            value={scopeFilters.criticality}
            onChange={(e) => setScopeFilters((p) => ({ ...p, criticality: e.target.value }))}
            className="rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-800"
          >
            <option value="ALL">All Criticalities</option>
            {filterOptions.criticalities.map((c) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>

          {activeFilterCount > 0 && (
            <button
              type="button"
              onClick={() => setScopeFilters(EMPTY_DASHBOARD_FILTERS)}
              className="inline-flex items-center gap-1 ml-auto px-2.5 py-1 rounded-md border border-blue-200 bg-blue-50 text-blue-800 text-xs font-medium hover:bg-blue-100"
            >
              <FilterX className="w-3.5 h-3.5" />
              <span>Clear ({activeFilterCount})</span>
            </button>
          )}
        </section>
      )}

      {/* 4-Step First-Run Guided Setup Wizard */}
      {assets.length === 0 && !wizardDismissed && (
        <section className="rounded-lg border border-blue-200 bg-white p-5 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <div className="text-sm font-semibold text-slate-900">
                Welcome to PatchPilot — Quick Start ({readOnlyMode ? 'Read-Only Inventory Mode' : 'Managed Mode'})
              </div>
              <p className="text-xs text-slate-600 max-w-3xl">
                PatchPilot starts safely in read-only inventory mode so nothing is modified on your network. Follow these four steps to populate real fleet visibility, organize groups, match advisories, and export reports.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setWizardDismissed(true)}
              aria-label="Dismiss quick start guide"
              className="p-1.5 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100 shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 text-xs">
            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 flex flex-col justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                  <ScanSearch className="w-4 h-4 text-blue-700" />
                  <span>1. Scan Host or Domain</span>
                </div>
                <p className="text-[11px] text-slate-600">
                  Run a read-only local host scan or discover your AD domain / LAN subnet.
                </p>
              </div>
              {canOperate && (
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    disabled={scanningLocal}
                    onClick={handleLocalScan}
                    className="px-2.5 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-50"
                  >
                    {scanningLocal ? 'Scanning…' : 'Scan Local Host'}
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('domain-scan')}
                    className="px-2.5 py-1.5 rounded border border-slate-300 bg-white text-slate-800 font-medium hover:bg-slate-100"
                  >
                    Domain Scan
                  </button>
                </div>
              )}
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 flex flex-col justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                  <FolderKanban className="w-4 h-4 text-slate-600" />
                  <span>2. Organize Asset Groups</span>
                </div>
                <p className="text-[11px] text-slate-600">
                  Auto-group devices by subnet, name series, OS, or saved Parent / Child rules.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('assets')}
                className="self-start px-2.5 py-1.5 rounded border border-slate-300 bg-white text-slate-800 font-medium hover:bg-slate-100"
              >
                Open Assets
              </button>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 flex flex-col justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                  {updates.length > 0 ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-600" />
                  ) : (
                    <RefreshCw className="w-4 h-4 text-slate-600" />
                  )}
                  <span>3. Sync Vulnerability Feeds</span>
                </div>
                <p className="text-[11px] text-slate-600">
                  {updates.length > 0
                    ? `${updates.length} advisories currently loaded in catalog.`
                    : 'Pull live CISA KEV & MSRC advisories to match against scanned apps.'}
                </p>
              </div>
              {canOperate && (
                <button
                  type="button"
                  disabled={syncing}
                  onClick={handleSync}
                  className="self-start px-2.5 py-1.5 rounded border border-slate-300 bg-white text-slate-800 font-medium hover:bg-slate-100 disabled:opacity-50"
                >
                  {syncing ? 'Syncing…' : 'Sync Feeds'}
                </button>
              )}
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-3.5 flex flex-col justify-between gap-3">
              <div className="space-y-1">
                <div className="flex items-center gap-1.5 font-semibold text-slate-900">
                  <FileBarChart2 className="w-4 h-4 text-slate-600" />
                  <span>4. Export &amp; Review Compliance</span>
                </div>
                <p className="text-[11px] text-slate-600">
                  Generate auditable CSV/PDF compliance summaries and inspect audit history.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('reports')}
                className="self-start px-2.5 py-1.5 rounded border border-slate-300 bg-white text-slate-800 font-medium hover:bg-slate-100"
              >
                Open Reports
              </button>
            </div>
          </div>
        </section>
      )}

      {/* Primary KPI Gauges Row with Embedded Segmented Breakdowns */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col gap-3">
          <RadialGauge
            embedded
            title="Fleet Reachability"
            value={analytics.totalAssets > 0 ? analytics.reachabilityPct : null}
            unit="%"
            subtitle={
              analytics.totalAssets > 0 && analytics.healthCounts.Healthy === analytics.totalAssets
                ? 'All Online'
                : `${analytics.totalAssets - analytics.healthCounts.Healthy} attention`
            }
            detailLine={
              analytics.totalAssets > 0
                ? `${analytics.healthCounts.Healthy} of ${analytics.totalAssets} responding`
                : 'No assets scanned yet'
            }
            onClick={() => onNavigate('assets')}
          />
          <StackedSegmentBar
            segments={[
              { key: 'Healthy', label: 'Online', value: analytics.healthCounts.Healthy, color: '#16a34a' },
              { key: 'Degraded', label: 'Degraded', value: analytics.healthCounts.Degraded, color: '#d97706' },
              { key: 'Stale', label: 'Stale', value: analytics.healthCounts.Stale, color: '#64748b' },
              { key: 'Unreachable', label: 'Offline', value: analytics.healthCounts.Unreachable, color: '#dc2626' },
            ]}
          />
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col gap-3">
          {analytics.applicablePairs > 0 && !readOnlyMode ? (
            <>
              <RadialGauge
            embedded
                title="Verified Compliance"
                value={analytics.compliancePct}
                unit="%"
                subtitle={
                  analytics.missingKevCount > 0 ? `${analytics.missingKevCount} KEV open` : 'Assessed pairs'
                }
                detailLine={`${analytics.compliantPairs}/${analytics.applicablePairs} compliant`}
                onClick={() => onNavigate('compliance')}
              />
              <StackedSegmentBar
                segments={[
                  { key: 'Compliant', label: 'Compliant', value: analytics.compliantPairs, color: '#16a34a' },
                  {
                    key: 'Open',
                    label: 'Open',
                    value: Math.max(0, analytics.applicablePairs - analytics.compliantPairs),
                    color: '#dc2626',
                  },
                  { key: 'Excluded', label: 'Excluded', value: analytics.excludedPairs, color: '#94a3b8' },
                ]}
              />
            </>
          ) : (
            <>
              <RadialGauge
                embedded
                title="Hardware Coverage"
                value={analytics.totalAssets > 0 ? analytics.hardwareCoveragePct : null}
                unit="%"
                subtitle={
                  analytics.totalAssets > 0 && analytics.hardwareScannedCount === analytics.totalAssets
                    ? 'Complete'
                    : 'Pending detail'
                }
                detailLine={
                  analytics.totalAssets > 0
                    ? `${analytics.hardwareScannedCount} of ${analytics.totalAssets} with full specs`
                    : 'No assets scanned yet'
                }
                tone="blue"
                onClick={() => onNavigate('assets')}
              />
              <StackedSegmentBar
                segments={[
                  { key: 'Scanned', label: 'Scanned', value: analytics.hardwareScannedCount, color: '#1d4ed8' },
                  {
                    key: 'Pending',
                    label: 'Pending',
                    value: Math.max(0, analytics.totalAssets - analytics.hardwareScannedCount),
                    color: '#cbd5e1',
                  },
                ]}
              />
            </>
          )}
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col gap-3">
          <RadialGauge
            embedded
            title="Version Precision"
            value={analytics.totalSoftware > 0 ? analytics.softwareVersionPct : null}
            unit="%"
            subtitle={`${analytics.totalSoftware.toLocaleString()} items`}
            detailLine={
              analytics.totalSoftware > 0
                ? `${analytics.verifiedVersionCount.toLocaleString()} exact versions`
                : 'No software scanned yet'
            }
            tone="emerald"
            onClick={() => onNavigate('assets')}
          />
          <StackedSegmentBar
            segments={[
              {
                key: 'Registry',
                label: 'Reg',
                value: analytics.sourceCounts.get('Registry') || 0,
                color: '#1d4ed8',
              },
              {
                key: 'Package Manager',
                label: 'Pkg',
                value: analytics.sourceCounts.get('Package Manager') || 0,
                color: '#0d9488',
              },
              {
                key: 'On-Device',
                label: 'Dev',
                value: analytics.sourceCounts.get('On-Device') || 0,
                color: '#4f46e5',
              },
              {
                key: 'Runtime',
                label: 'RT',
                value: analytics.sourceCounts.get('Runtime') || 0,
                color: '#d97706',
              },
            ]}
          />
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col gap-3">
          <RadialGauge
            embedded
            title="Fleet Storage Used"
            value={analytics.totalDiskGb > 0 ? analytics.fleetDiskUsedPct : null}
            unit="%"
            subtitle={
              analytics.highDiskVolumes.length > 0
                ? `${analytics.highDiskVolumes.length} vol ≥75%`
                : 'Healthy headroom'
            }
            detailLine={
              analytics.totalDiskGb > 0
                ? `${formatCapacityGb(analytics.usedDiskGb)} / ${formatCapacityGb(analytics.totalDiskGb)}`
                : 'No volumes scanned'
            }
            invertTone
            onClick={() => setQueueTab('disk')}
          />
          <StackedSegmentBar
            segments={[
              {
                key: 'Used',
                label: 'Used',
                value: Math.round(analytics.usedDiskGb),
                color:
                  (analytics.fleetDiskUsedPct || 0) >= 85
                    ? '#dc2626'
                    : (analytics.fleetDiskUsedPct || 0) >= 70
                      ? '#d97706'
                      : '#16a34a',
              },
              {
                key: 'Free',
                label: 'Free GB',
                value: Math.max(0, Math.round(analytics.totalDiskGb - analytics.usedDiskGb)),
                color: '#cbd5e1',
              },
            ]}
          />
        </div>
      </section>

      {/* Unified Operational Posture Strip (single hairline container, divided cells) */}
      <section className="rounded-lg border border-slate-200 bg-white grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 divide-y md:divide-y-0 md:divide-x divide-slate-200">
        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">
            Total Memory
          </div>
          <div className="font-display text-base font-bold text-slate-900 tabular-nums mt-0.5">
            {analytics.totalRamGb > 0 ? `${analytics.totalRamGb.toFixed(1)} GB` : '—'}
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            {analytics.totalAvailableRamGb > 0
              ? `${analytics.totalAvailableRamGb.toFixed(1)} GB free`
              : 'RAM inventory'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">
            Compute / GPUs
          </div>
          <div className="font-display text-base font-bold text-slate-900 tabular-nums mt-0.5">
            {analytics.totalCores > 0 ? `${analytics.totalCores.toLocaleString()} cores` : '—'}
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            {analytics.gpuCount > 0 ? `${analytics.gpuCount} GPU adapter(s)` : 'CPU telemetry'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">
            Drives / SMART Risk
          </div>
          <div className="font-display text-base font-bold text-slate-900 tabular-nums mt-0.5">
            {analytics.totalPhysicalDisks || analytics.totalLogicalVolumes
              ? `${analytics.totalPhysicalDisks} phys · ${analytics.totalLogicalVolumes} vol`
              : '—'}
          </div>
          <div
            className={`text-[10px] tabular-nums ${
              analytics.unhealthyDisks > 0 ? 'text-red-700 font-semibold' : 'text-slate-500'
            }`}
          >
            {analytics.unhealthyDisks > 0
              ? `${analytics.unhealthyDisks} unhealthy drive(s)`
              : 'All reported healthy'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">
            Physical / Virtual
          </div>
          <div className="font-display text-base font-bold text-slate-900 tabular-nums mt-0.5">
            {analytics.physicalCount + analytics.virtualCount > 0
              ? `${analytics.physicalCount} / ${analytics.virtualCount}`
              : '—'}
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            {analytics.batteryAlerts > 0
              ? `${analytics.batteryAlerts} low battery`
              : 'Host platform mix'}
          </div>
        </div>

        <div className="px-4 py-3">
          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">
            Lifecycle Risk
          </div>
          <div
            className={`font-display text-base font-bold tabular-nums mt-0.5 ${
              analytics.lifecycleRiskCount > 0 ? 'text-amber-700' : 'text-slate-900'
            }`}
          >
            {analytics.totalAssets > 0 ? analytics.lifecycleRiskCount : '—'}
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            {analytics.totalAssets > 0
              ? `${analytics.lifecycleCounts['End of Life']} EOL · ${analytics.lifecycleCounts['End of Support Soon']} EOS soon`
              : 'No assets scanned yet'}
          </div>
        </div>

        <button
          type="button"
          onClick={() => onNavigate(analytics.missingCriticalCount > 0 ? 'compliance' : 'updates')}
          className="px-4 py-3 text-left hover:bg-slate-50 transition-colors"
        >
          <div className="text-[10px] font-semibold uppercase tracking-wide text-slate-400">
            {analytics.missingCriticalCount > 0 ? 'Critical Exposure' : 'Advisories'}
          </div>
          <div
            className={`font-display text-base font-bold tabular-nums mt-0.5 flex items-center gap-1.5 ${
              analytics.missingCriticalCount > 0 ? 'text-red-700' : 'text-slate-900'
            }`}
          >
            {analytics.missingCriticalCount > 0 && <AlertTriangle className="w-4 h-4 shrink-0" />}
            <span>
              {analytics.missingCriticalCount > 0
                ? `${analytics.missingCriticalCount} open`
                : `${updates.length} tracked`}
            </span>
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            {analytics.missingKevCount > 0
              ? `${analytics.missingKevCount} CISA KEV`
              : 'Security feed catalog'}
          </div>
        </button>
      </section>

      {/* Analytics Row A: 3-column executive breakdown */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Fleet Distribution</h3>
              <p className="text-[11px] text-slate-500">Click any bar to cross-filter this view</p>
            </div>
            <SegmentedToggle
              value={breakdownMode}
              onChange={setBreakdownMode}
              options={[
                { value: 'group', label: 'Group' },
                { value: 'os', label: 'OS' },
                { value: 'type', label: 'Type' },
                { value: 'site', label: 'Site' },
              ]}
            />
          </div>
          <InteractiveBarChart
            data={breakdownData}
            emptyMessage="Run a manual scan to populate fleet distribution."
            onSelect={handleBreakdownClick}
          />
        </div>

        <div className="lg:col-span-4 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                {postureMode === 'freshness' ? 'Scan Freshness' : 'Support Lifecycle'}
              </h3>
              <p className="text-[11px] text-slate-500">
                {postureMode === 'freshness'
                  ? 'Time since last verified read-only scan'
                  : 'OS / firmware vendor support posture'}
              </p>
            </div>
            <SegmentedToggle
              value={postureMode}
              onChange={setPostureMode}
              options={[
                { value: 'freshness', label: 'Freshness' },
                { value: 'lifecycle', label: 'Lifecycle' },
              ]}
            />
          </div>
          <InteractiveBarChart
            data={postureMode === 'freshness' ? freshnessData : lifecycleData}
            maxValue={Math.max(1, analytics.totalAssets)}
            emptyMessage="No devices in current scope."
          />
        </div>

        <div className="lg:col-span-3 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Software Sources</h3>
            <p className="text-[11px] text-slate-500">Discovery provenance share</p>
          </div>
          <InteractiveDonutChart
            data={softwareSourceData}
            centerLabel="items"
            emptyMessage="No software items collected yet."
          />
        </div>
      </section>

      {/* Analytics Row B: Capacity/Exposure Graphs + Intelligence Queue */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                {analyticsTab === 'storage'
                  ? 'Storage Utilization by Device'
                  : analyticsTab === 'memory'
                    ? 'Installed RAM by Device'
                    : analyticsTab === 'severity'
                      ? 'Patch Exposure by Severity'
                      : '30-Day Compliance Trend'}
              </h3>
              <p className="text-[11px] text-slate-500">
                {analyticsTab === 'severity'
                  ? 'Hover segments to inspect compliant, open, and excluded counts'
                  : analyticsTab === 'compliance'
                    ? 'Historical verified compliance across assessed pairs'
                    : 'Click a device bar to inspect hardware & software details'}
              </p>
            </div>
            <SegmentedToggle
              value={analyticsTab}
              onChange={setAnalyticsTab}
              options={[
                { value: 'storage', label: 'Disk %' },
                { value: 'memory', label: 'RAM GB' },
                { value: 'severity', label: 'Exposure' },
                { value: 'compliance', label: 'Trend' },
              ]}
            />
          </div>

          {analyticsTab === 'storage' && (
            <InteractiveBarChart
              data={deviceStorageData}
              valueUnit="%"
              maxValue={100}
              emptyMessage="No logical volumes reported for scoped assets."
              onSelect={(d) => {
                const a = scopedAssets.find((x) => x.id === d.key);
                if (a) onSelectAsset(a);
              }}
            />
          )}

          {analyticsTab === 'memory' && (
            <InteractiveBarChart
              data={deviceMemoryData}
              valueUnit=" GB"
              emptyMessage="No RAM telemetry reported for scoped assets."
              onSelect={(d) => {
                const a = scopedAssets.find((x) => x.id === d.key);
                if (a) onSelectAsset(a);
              }}
            />
          )}

          {analyticsTab === 'severity' && (
            <div className="space-y-4">
              {analytics.severityExposure.every((r) => r.total === 0) ? (
                <div className="py-10 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-lg">
                  Sync security feeds to populate severity exposure across your inventory.
                </div>
              ) : (
                analytics.severityExposure.map((row) => (
                  <StackedSegmentBar
                    key={row.severity}
                    label={row.severity}
                    segments={[
                      { key: 'compliant', label: 'Compliant', value: row.compliant, color: '#16a34a' },
                      { key: 'open', label: 'Open', value: row.open, color: row.severity === 'Critical' ? '#dc2626' : '#d97706' },
                      { key: 'excluded', label: 'Excluded', value: row.excluded, color: '#94a3b8' },
                    ]}
                    onSelect={() => onNavigate('compliance', { severity: row.severity })}
                  />
                ))
              )}
            </div>
          )}

          {analyticsTab === 'compliance' && (
            <InteractiveAreaChart
              points={trendPoints}
              unit="%"
              color="#1d4ed8"
              emptyMessage="Historical compliance points appear as scans and feed syncs accumulate."
            />
          )}
        </div>

        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-5 flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Operational Intelligence</h3>
            <SegmentedToggle
              value={queueTab}
              onChange={setQueueTab}
              options={[
                { value: 'attention', label: `Attn (${analytics.attentionAssets.length})` },
                { value: 'disk', label: `Disk (${analytics.highDiskVolumes.length})` },
                { value: 'sprawl', label: 'Sprawl' },
                { value: 'cves', label: `CVEs (${scopedCriticalCves.length})` },
              ]}
            />
          </div>

          {queueTab === 'attention' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[260px] overflow-y-auto">
              {analytics.attentionAssets.length === 0 ? (
                <div className="py-8 text-center text-slate-500">
                  All scoped devices are online with full hardware details.
                </div>
              ) : (
                analytics.attentionAssets.slice(0, 12).map((a) => (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => onSelectAsset(a)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 -mx-2 px-2 rounded"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">{a.hostname}</div>
                      <div className="text-[11px] text-slate-500 truncate">
                        {a.hardware ? a.discoveryError || a.connectorHealth : 'Hardware specs not scanned yet'}
                      </div>
                    </div>
                    <StatusBadge label={a.connectorHealth} compact />
                  </button>
                ))
              )}
            </div>
          )}

          {queueTab === 'disk' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[260px] overflow-y-auto">
              {analytics.highDiskVolumes.length === 0 ? (
                <div className="py-8 text-center text-slate-500">
                  No volumes in current scope are at or above 75% utilization.
                </div>
              ) : (
                analytics.highDiskVolumes.slice(0, 12).map((v, i) => (
                  <button
                    key={`${v.asset.id}-${v.mount}-${i}`}
                    type="button"
                    onClick={() => onSelectAsset(v.asset)}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 -mx-2 px-2 rounded"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">
                        {v.asset.hostname} · <span className="font-mono">{v.mount}</span>
                      </div>
                      <div className="text-[11px] text-slate-500 tabular-nums">
                        {formatCapacityGb(v.usedGb)} / {formatCapacityGb(v.totalGb)}
                        {v.label ? ` · ${v.label}` : ''}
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

          {queueTab === 'sprawl' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[260px] overflow-y-auto">
              {analytics.softwareSprawl.length === 0 ? (
                <div className="py-8 text-center text-slate-500">
                  Software version sprawl appears after scanning devices.
                </div>
              ) : (
                analytics.softwareSprawl.map((app) => (
                  <div
                    key={app.name}
                    className="py-2.5 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">{app.name}</div>
                      <div className="font-mono text-[10px] text-slate-400 truncate">
                        {app.versionsSample.join(', ') || 'Installed'}
                      </div>
                    </div>
                    <div className="text-right shrink-0 tabular-nums">
                      <div className="font-mono text-[11px] font-semibold text-slate-800">
                        {app.distinctVersions} ver
                      </div>
                      <div className="text-[10px] text-slate-400">{app.installCount} host(s)</div>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {queueTab === 'cves' && (
            <div className="divide-y divide-slate-100 text-xs max-h-[260px] overflow-y-auto">
              {scopedCriticalCves.length === 0 ? (
                <div className="py-8 text-center text-slate-500">
                  No open critical CVEs matched in current scope.
                </div>
              ) : (
                scopedCriticalCves.slice(0, 12).map((item) => (
                  <button
                    key={item.assetUpdateId}
                    type="button"
                    onClick={() => {
                      const upd = updates.find((u) => u.id === item.updateId);
                      if (upd) onSelectUpdate(upd);
                    }}
                    className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 -mx-2 px-2 rounded"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900 truncate">
                        <span className="font-mono text-red-700">{item.externalId}</span> · {item.hostname}
                      </div>
                      <div className="text-[11px] text-slate-500 truncate">{item.title}</div>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                      {item.ageDays}d
                    </span>
                  </button>
                ))
              )}
            </div>
          )}

          {!readOnlyMode && summary.failedDeployments.length > 0 && (
            <div className="pt-2 border-t border-slate-100 space-y-1">
              <div className="text-[11px] font-semibold text-red-700">Failed Deployments</div>
              {summary.failedDeployments.slice(0, 2).map((dep) => (
                <button
                  key={dep.id}
                  type="button"
                  onClick={() => onSelectDeployment(dep)}
                  className="w-full flex items-center justify-between text-xs text-left hover:underline"
                >
                  <span className="truncate font-medium text-slate-800">{dep.name}</span>
                  <span className="font-mono text-[11px] text-slate-500 shrink-0">
                    {formatShortDate(dep.createdAt)}
                  </span>
                </button>
              ))}
            </div>
          )}

          <button
            type="button"
            onClick={() => onNavigate('assets')}
            className="mt-auto pt-2 border-t border-slate-100 inline-flex items-center gap-1 text-[11px] font-medium text-blue-700 hover:underline self-start"
          >
            <span>Open full inventory</span>
            <ArrowRight className="w-3 h-3" />
          </button>
        </div>
      </section>

      {/* High-Density Interactive Fleet Matrix */}
      <DashboardFleetTable
        rows={analytics.matrixRows}
        onSelectAsset={onSelectAsset}
        onOpenAllAssets={() => onNavigate('assets')}
      />
    </div>
  );
}
