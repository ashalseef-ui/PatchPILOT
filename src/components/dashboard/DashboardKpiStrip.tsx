import type { computeDashboardAnalytics } from '../../utils/dashboardAnalytics.ts';
import type { NavView } from './DashboardView.tsx';

export type DashboardAnalyticsResult = ReturnType<typeof computeDashboardAnalytics>;

export function DashboardKpiStrip({
  analytics,
  complianceTrendDelta,
  onNavigate,
  onFocusQueueTab,
}: {
  analytics: DashboardAnalyticsResult;
  complianceTrendDelta: { diff: number; daysSpan: number } | null;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onFocusQueueTab: (tab: 'cves' | 'rollouts' | 'endpoints' | 'disk') => void;
}) {
  return (
    <section className="rounded-lg border border-slate-200 bg-slate-200 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-px overflow-hidden">
      {/* KPI 1: Patch Compliance */}
      <button
        type="button"
        onClick={() => onNavigate(analytics.applicablePairs > 0 ? 'compliance' : 'assets')}
        className="bg-white p-3 text-left hover:bg-slate-50/70 transition-colors"
      >
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-medium text-slate-500">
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
          className={`mt-1 font-display text-2xl font-bold tabular-nums ${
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
        <div className="mt-0.5 text-[11px] text-slate-500 tabular-nums truncate">
          {analytics.applicablePairs > 0
            ? `${analytics.compliantPairs}/${analytics.applicablePairs} verified`
            : `${analytics.hardwareScannedCount}/${analytics.totalAssets} scanned`}
        </div>
      </button>

      {/* KPI 2: Critical & Actively Exploited */}
      <button
        type="button"
        onClick={() => onNavigate('compliance', { severity: 'Critical' })}
        title="Critical security fixes, including vulnerabilities actively used in real-world attacks (CISA KEV)"
        className="bg-white p-3 text-left hover:bg-slate-50/70 transition-colors"
      >
        <div className="text-[11px] font-medium text-slate-500">Critical &amp; exploited</div>
        <div
          className={`mt-1 font-display text-2xl font-bold tabular-nums ${
            analytics.missingCriticalCount > 0 || analytics.missingKevCount > 0
              ? 'text-red-700'
              : 'text-emerald-700'
          }`}
        >
          {analytics.missingCriticalCount}
        </div>
        <div className="mt-0.5 text-[11px] text-slate-500 tabular-nums truncate">
          {analytics.missingKevCount} actively exploited
        </div>
      </button>

      {/* KPI 3: Overdue Fixes */}
      <button
        type="button"
        onClick={() => onFocusQueueTab('cves')}
        title="Missing updates that have passed your target fix window (SLA)"
        className="bg-white p-3 text-left hover:bg-slate-50/70 transition-colors"
      >
        <div className="text-[11px] font-medium text-slate-500">Overdue fixes</div>
        <div
          className={`mt-1 font-display text-2xl font-bold tabular-nums ${
            analytics.slaMetrics.breachedCount > 0
              ? 'text-red-700'
              : analytics.slaMetrics.dueSoonCount > 0
                ? 'text-amber-700'
                : 'text-emerald-700'
          }`}
        >
          {analytics.slaMetrics.breachedCount}
        </div>
        <div className="mt-0.5 text-[11px] text-slate-500 tabular-nums truncate">
          {analytics.slaMetrics.dueSoonCount} due within 3 days
        </div>
      </button>

      {/* KPI 4: Devices Online */}
      <button
        type="button"
        onClick={() => onNavigate('assets')}
        className="bg-white p-3 text-left hover:bg-slate-50/70 transition-colors"
      >
        <div className="text-[11px] font-medium text-slate-500">Devices online</div>
        <div
          className={`mt-1 font-display text-2xl font-bold tabular-nums ${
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
        <div className="mt-0.5 text-[11px] text-slate-500 tabular-nums truncate">
          {analytics.totalAssets > 0
            ? `${analytics.healthCounts.Healthy}/${analytics.totalAssets} online · ${analytics.rebootRequiredHosts.length} need restart`
            : 'No devices scanned yet'}
        </div>
      </button>
    </section>
  );
}
