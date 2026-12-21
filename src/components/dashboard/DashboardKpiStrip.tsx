import React from 'react';
import type { computeDashboardAnalytics } from '../../utils/dashboardAnalytics.ts';
import type { NavView } from '../DashboardView.tsx';

export type DashboardAnalyticsResult = ReturnType<typeof computeDashboardAnalytics>;

export function DashboardKpiStrip({
  analytics,
  readOnlyMode,
  complianceTrendDelta,
  onNavigate,
  onFocusQueueTab,
  onFocusChartTab,
}: {
  analytics: DashboardAnalyticsResult;
  readOnlyMode: boolean;
  complianceTrendDelta: { diff: number; daysSpan: number } | null;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onFocusQueueTab: (tab: 'cves' | 'rollouts' | 'endpoints' | 'disk') => void;
  onFocusChartTab: (tab: 'exposure' | 'trend' | 'capacity' | 'lifecycle') => void;
}) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 divide-y md:divide-y-0 divide-x divide-slate-100">
      {/* KPI 1: Patch Compliance */}
      <button
        type="button"
        onClick={() => onNavigate(analytics.applicablePairs > 0 ? 'compliance' : 'assets')}
        className="p-2.5 text-left hover:bg-slate-50/70 transition-colors"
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
        className="p-2.5 text-left hover:bg-slate-50/70 transition-colors"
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
        onClick={() => onFocusQueueTab('cves')}
        className="p-2.5 text-left hover:bg-slate-50/70 transition-colors"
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
        className="p-2.5 text-left hover:bg-slate-50/70 transition-colors"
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
          onFocusQueueTab(analytics.rebootRequiredHosts.length > 0 ? 'endpoints' : 'rollouts');
        }}
        className="p-2.5 text-left hover:bg-slate-50/70 transition-colors"
      >
        <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
          Pending reboots
        </div>
        <div
          className={`mt-1.5 font-display text-2xl font-bold tabular-nums ${
            analytics.jobQueue.failedRollouts.length > 0
              ? 'text-red-700'
              : analytics.rebootRequiredHosts.length > 0
                ? 'text-amber-700'
                : 'text-slate-900'
          }`}
        >
          {analytics.rebootRequiredHosts.length}
        </div>
        <div className="mt-1 text-[11px] text-slate-500 tabular-nums truncate">
          {readOnlyMode
            ? 'Read-only inventory mode'
            : `${analytics.deploymentStats.active} active · ${analytics.jobQueue.failedRollouts.length} failed`}
        </div>
      </button>

      {/* KPI 6: Backup & EOL Readiness */}
      <button
        type="button"
        onClick={() => {
          onFocusChartTab('lifecycle');
        }}
        className="p-2.5 text-left hover:bg-slate-50/70 transition-colors"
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
  );
}
