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
import type { Dispatch, SetStateAction } from 'react';
import {
  downloadDashboardSnapshotCsv,
  EMPTY_DASHBOARD_FILTERS,
  type DashboardScopeFilters,
  type FleetMatrixRow,
} from '../../utils/dashboardAnalytics.ts';
import type { SetupStepStatus, WizardStepId } from '../SetupWizardModal.tsx';

export function DashboardCommandHeader({
  lastRefreshedAt,
  activeFilterCount,
  scopedAssetsCount,
  totalAssetsCount,
  lastScanLabel,
  lastFeedSyncAge,
  lastDiscoveryAge,
  readOnlyMode,
  canOperate,
  refreshing,
  autoRefreshSec,
  onChangeAutoRefresh,
  onManualRefresh,
  matrixRows,
  syncing,
  discoveringNet,
  scanningLocal,
  onSync,
  onNetDiscovery,
  onLocalScan,
  showRefreshControls,
  showAnyScopeSelect,
  filterOptions,
  scopeFilters,
  onChangeScopeFilters,
  setupRequiredIncomplete,
  checklistDismissed,
  setupSteps,
  setupCompletedCount,
  onOpenSetupWizard,
  onDismissChecklist,
}: {
  lastRefreshedAt: string;
  activeFilterCount: number;
  scopedAssetsCount: number;
  totalAssetsCount: number;
  lastScanLabel: string;
  lastFeedSyncAge: string;
  lastDiscoveryAge: string;
  readOnlyMode: boolean;
  canOperate: boolean;
  refreshing: boolean;
  autoRefreshSec: 0 | 30 | 60;
  onChangeAutoRefresh: (sec: 0 | 30 | 60) => void;
  onManualRefresh: () => void;
  matrixRows: FleetMatrixRow[];
  syncing: boolean;
  discoveringNet: boolean;
  scanningLocal: boolean;
  onSync: () => void;
  onNetDiscovery: () => void;
  onLocalScan: () => void;
  showRefreshControls: boolean;
  showAnyScopeSelect: boolean;
  filterOptions: {
    sites: string[];
    groups: string[];
    environments: string[];
    assetTypes: string[];
    criticalities: string[];
  };
  scopeFilters: DashboardScopeFilters;
  onChangeScopeFilters: Dispatch<SetStateAction<DashboardScopeFilters>>;
  setupRequiredIncomplete: boolean;
  checklistDismissed: boolean;
  setupSteps: SetupStepStatus[];
  setupCompletedCount: number;
  onOpenSetupWizard?: (step?: WizardStepId) => void;
  onDismissChecklist?: () => void;
}) {
  return (
    <>
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-2">
        <div className="space-y-1">
          <div className="flex flex-wrap items-baseline gap-3">
            <h2 className="font-display text-2xl font-bold text-slate-900 tracking-tight">
              Security &amp; Patch Overview
            </h2>
            <span className="text-xs text-slate-500 font-mono tabular-nums">
              Refreshed {lastRefreshedAt}
            </span>
          </div>
          <p className="text-xs text-slate-500 tabular-nums">
            {activeFilterCount > 0
              ? `${scopedAssetsCount} of ${totalAssetsCount} endpoints in scope`
              : `${totalAssetsCount} managed endpoint${totalAssetsCount === 1 ? '' : 's'}`}
            {' · '}Host scan {lastScanLabel}
            {' · '}Feeds {lastFeedSyncAge}
            {' · '}Discovery {lastDiscoveryAge}
            {readOnlyMode ? ' · Read-only audit mode' : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print">
          {showRefreshControls && (
            <div className="inline-flex items-center rounded-md border border-slate-200 bg-white divide-x divide-slate-200">
              <button
                type="button"
                disabled={refreshing}
                onClick={onManualRefresh}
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
                onChange={(e) => onChangeAutoRefresh(Number(e.target.value) as 0 | 30 | 60)}
                className="px-2 py-1.5 text-xs text-slate-600 bg-transparent focus:outline-none cursor-pointer"
              >
                <option value={0}>Auto: Off</option>
                <option value={30}>Auto: 30s</option>
                <option value={60}>Auto: 60s</option>
              </select>
            </div>
          )}

          {matrixRows.length > 0 && (
            <button
              type="button"
              onClick={() => downloadDashboardSnapshotCsv(matrixRows)}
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
                onClick={onSync}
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
                onClick={onNetDiscovery}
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
                onClick={onLocalScan}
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
          <span className="text-[11px] font-semibold uppercase tracking-wide text-slate-400 mr-1">
            Scope
          </span>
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
                onChange={(e) => onChangeScopeFilters((p) => ({ ...p, [s.key]: e.target.value }))}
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
              onClick={() => onChangeScopeFilters(EMPTY_DASHBOARD_FILTERS)}
              className="inline-flex items-center gap-1 ml-auto text-xs font-medium text-blue-700 hover:underline whitespace-nowrap shrink-0"
            >
              <RotateCcw className="w-3 h-3" />
              <span>Reset scope ({activeFilterCount})</span>
            </button>
          )}
        </section>
      )}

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
    </>
  );
}
