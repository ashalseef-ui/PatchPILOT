import React from 'react';
import type { Asset } from '../../../shared/types.ts';
import type { DashboardScopeFilters } from '../../utils/dashboardAnalytics.ts';
import type { NavView } from '../DashboardView.tsx';
import {
  type AreaPoint,
  type ChartDatum,
  InteractiveAreaChart,
  InteractiveBarChart,
  InteractiveDonutChart,
  RadialGauge,
  SegmentedToggle,
  StackedSegmentBar,
} from '../ui/DashboardCharts.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';
import type { DashboardAnalyticsResult } from './DashboardKpiStrip.tsx';

export function DashboardAnalyticsBand({
  analytics,
  scopedAssets,
  installedSoftwareCount,
  postureTab,
  onChangePostureTab,
  mixDimension,
  onChangeMixDimension,
  chartTab,
  onChangeChartTab,
  donutData,
  trendPoints,
  capacityData,
  lifecycleBarData,
  complianceTrendDelta,
  formatStorage,
  onNavigate,
  onSelectAsset,
  onFilterAttention,
  onFilterMatrixSearch,
  onToggleEnvironmentFilter,
}: {
  analytics: DashboardAnalyticsResult;
  scopedAssets: Asset[];
  installedSoftwareCount: number;
  postureTab: 'gauges' | 'mix' | 'rings';
  onChangePostureTab: (tab: 'gauges' | 'mix' | 'rings') => void;
  mixDimension: 'os' | 'category' | 'environment';
  onChangeMixDimension: (dim: 'os' | 'category' | 'environment') => void;
  chartTab: 'exposure' | 'trend' | 'capacity' | 'lifecycle';
  onChangeChartTab: (tab: 'exposure' | 'trend' | 'capacity' | 'lifecycle') => void;
  donutData: ChartDatum[];
  trendPoints: AreaPoint[];
  capacityData: ChartDatum[];
  lifecycleBarData: ChartDatum[];
  complianceTrendDelta: { diff: number; daysSpan: number } | null;
  formatStorage: (gb: number) => string;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onSelectAsset: (asset: Asset) => void;
  onFilterAttention: () => void;
  onFilterMatrixSearch: (q: string) => void;
  onToggleEnvironmentFilter: (updater: (prev: DashboardScopeFilters) => DashboardScopeFilters) => void;
}) {
  return (
    <section className="grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-start">
      {/* Left: Fleet Gauges, Composition & Rollout Rings */}
      <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-3 space-y-2">
        <div className="space-y-2">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">Telemetry &amp; fleet mix</h3>
            <span className="text-[11px] text-slate-500 tabular-nums">
              {installedSoftwareCount.toLocaleString()} cataloged packages
            </span>
          </div>
          <SectionTabs
            ariaLabel="Telemetry views"
            active={postureTab}
            onChange={onChangePostureTab}
            tabs={[
              { id: 'gauges', label: 'Posture gauges' },
              { id: 'mix', label: 'Fleet mix' },
              { id: 'rings', label: 'Rollout rings', count: analytics.ringRolloutStats.length },
            ]}
          />
        </div>

        {postureTab === 'gauges' && (
          <div className="space-y-2.5">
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
                    onFilterAttention();
                  } else {
                    onNavigate('assets');
                  }
                }}
              />
            </div>
          </div>
        )}

        {postureTab === 'mix' && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <SegmentedToggle
                value={mixDimension}
                onChange={onChangeMixDimension}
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
                  onToggleEnvironmentFilter((prev) => ({
                    ...prev,
                    environment: prev.environment === datum.label ? 'ALL' : datum.label,
                  }));
                } else {
                  onFilterMatrixSearch(datum.label === 'Workstations' ? 'Windows' : datum.label);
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
      <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-3 space-y-2">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              Vulnerability exposure &amp; capacity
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
            onChange={onChangeChartTab}
            tabs={[
              { id: 'exposure', label: 'Severity exposure' },
              { id: 'trend', label: '30-day trend' },
              { id: 'capacity', label: 'Disk usage' },
              { id: 'lifecycle', label: 'OS lifecycle' },
            ]}
          />
        </div>

        {chartTab === 'exposure' && (
          <div className="space-y-2.5">
            {analytics.severityExposure.every((r) => r.total === 0) ? (
              <div className="py-10 text-center text-xs text-slate-500 border border-dashed border-slate-200 rounded-lg">
                Sync CISA KEV / MSRC feeds or scan local host packages to map vulnerability exposure
                across your endpoints.
              </div>
            ) : (
              <div className="space-y-2.5">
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
                {analytics.compliantPairs} verified compliant · {analytics.missingUpdatePairs} open
                gaps · {analytics.excludedPairs} excluded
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
          <div className="space-y-2.5">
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
          <div className="space-y-2.5">
            <InteractiveBarChart
              data={lifecycleBarData}
              emptyMessage="No OS or firmware lifecycle classifications recorded yet."
              onSelect={(d) => onNavigate('assets', { supportStatus: d.label })}
            />
            <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 tabular-nums">
              <span>
                Architecture: {analytics.physicalCount} physical · {analytics.virtualCount} virtual
                · {analytics.totalCores} total CPU cores
              </span>
              <span>{analytics.totalRamGb.toFixed(0)} GB fleet RAM</span>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
