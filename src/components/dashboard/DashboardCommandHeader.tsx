import {
  ArrowRight,
  Filter,
  Monitor,
  Radar,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  SlidersHorizontal,
  Square,
  X,
} from 'lucide-react';
import { type Dispatch, type SetStateAction, useState } from 'react';
import { useActiveScan } from '../../utils/activityStore.ts';
import {
  EMPTY_DASHBOARD_FILTERS,
  type DashboardScopeFilters,
} from '../../utils/dashboardAnalytics.ts';
import type { SetupStepStatus, WizardStepId } from '../wizard/SetupWizardModal.tsx';

export function DashboardCommandHeader({
  activeFilterCount,
  scopedAssetsCount,
  totalAssetsCount,
  lastScanLabel,
  canOperate,
  refreshing,
  onManualRefresh,
  runningFullCheck,
  discoveringNet,
  onRunFullCheck,
  onNetDiscovery,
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
  onOpenNocWallboard,
}: {
  activeFilterCount: number;
  scopedAssetsCount: number;
  totalAssetsCount: number;
  lastScanLabel: string;
  canOperate: boolean;
  refreshing: boolean;
  onManualRefresh: () => void;
  runningFullCheck: boolean;
  discoveringNet: boolean;
  onRunFullCheck: () => void;
  onNetDiscovery: () => void;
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
  onOpenNocWallboard?: () => void;
}) {
  const [scopeOpen, setScopeOpen] = useState(false);
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const anyScanActive = Boolean(activeScan) || runningFullCheck || discoveringNet;
  const activeScanHint = activeScan
    ? `${activeScan.title} is already running. Stop it first or wait for it to finish.`
    : 'A scan is currently running.';

  return (
    <>
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-2.5">
        <div className="space-y-0.5">
          <h2 className="font-display text-xl font-bold text-slate-900 tracking-tight">
            Security &amp; Patch Overview
          </h2>
          <p className="text-xs text-slate-500 tabular-nums">
            {activeFilterCount > 0
              ? `${scopedAssetsCount} of ${totalAssetsCount} endpoints in scope`
              : `${totalAssetsCount} endpoint${totalAssetsCount === 1 ? '' : 's'}`}
            {' · '}Last scan {lastScanLabel}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 no-print">
          {showRefreshControls && (
            <button
              type="button"
              disabled={refreshing}
              onClick={onManualRefresh}
              title="Refresh live data"
              aria-label="Refresh overview"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 text-slate-500 ${refreshing ? 'animate-spin' : ''}`}
              />
              <span>Refresh</span>
            </button>
          )}

          {onOpenNocWallboard && (
            <button
              type="button"
              onClick={onOpenNocWallboard}
              title="Open full-screen Dark-Room / NOC Wallboard"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0 transition-colors"
            >
              <Monitor className="w-3.5 h-3.5 text-slate-500" />
              <span>NOC Wallboard</span>
            </button>
          )}

          {showAnyScopeSelect && (
            <button
              type="button"
              onClick={() => setScopeOpen((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                scopeOpen || activeFilterCount > 0
                  ? 'border-blue-300 bg-blue-50 text-blue-800'
                  : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              <Filter className="w-3.5 h-3.5" />
              <span>Filter{activeFilterCount > 0 ? ` (${activeFilterCount})` : ''}</span>
            </button>
          )}

          {canOperate && (
            <>
              <button
                type="button"
                disabled={anyScanActive}
                onClick={onNetDiscovery}
                title={anyScanActive ? activeScanHint : 'Discover devices across local subnets'}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
              >
                <Radar
                  className={`w-3.5 h-3.5 text-slate-500 ${discoveringNet ? 'animate-spin' : ''}`}
                />
                <span>{discoveringNet ? 'Searching…' : 'Find Devices'}</span>
              </button>
              <button
                type="button"
                disabled={anyScanActive}
                onClick={onRunFullCheck}
                title={
                  anyScanActive
                    ? activeScanHint
                    : 'Syncs latest threat feeds and refreshes missing patches across existing inventory (select devices in Endpoints to run device scans)'
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
              >
                {runningFullCheck || activeScan ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5" />
                )}
                <span>
                  {runningFullCheck
                    ? 'Checking…'
                    : activeScan
                      ? 'Scan Running…'
                      : 'Run Threat Check'}
                </span>
              </button>
              {anyScanActive && (
                <button
                  type="button"
                  disabled={stoppingScan}
                  onClick={() => void stopActiveScan()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-red-300 bg-red-50 text-red-800 text-xs font-semibold hover:bg-red-100 disabled:opacity-60 whitespace-nowrap shrink-0 transition-colors"
                >
                  <Square className="w-3 h-3 fill-current" />
                  <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
                </button>
              )}
            </>
          )}
        </div>
      </div>

      {(scopeOpen || activeFilterCount > 0) && showAnyScopeSelect && (
        <section className="rounded-lg border border-slate-200 bg-white px-3 py-2 flex flex-wrap items-center gap-2 no-print">
          {(
            [
              { key: 'site', aria: 'Filter by site', allLabel: `All sites (${filterOptions.sites.length})`, options: filterOptions.sites, prefix: 'Site: ' },
              { key: 'groupTag', aria: 'Filter by group', allLabel: `All groups (${filterOptions.groups.length})`, options: filterOptions.groups, prefix: 'Group: ' },
              { key: 'environment', aria: 'Filter by environment', allLabel: 'All environments', options: filterOptions.environments, prefix: 'Env: ' },
              { key: 'assetType', aria: 'Filter by endpoint type', allLabel: 'All types', options: filterOptions.assetTypes, prefix: '' },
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
              <span>Reset ({activeFilterCount})</span>
            </button>
          )}
        </section>
      )}

      {setupRequiredIncomplete && !checklistDismissed && (
        <section className="rounded-lg border border-slate-200 bg-white px-3.5 py-2 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0 text-xs">
            <SlidersHorizontal className="w-3.5 h-3.5 text-blue-700 shrink-0" />
            <span className="font-medium text-slate-900 truncate">
              Finish initial setup ({setupCompletedCount}/{setupSteps.length} complete)
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {onOpenSetupWizard && (
              <button
                type="button"
                onClick={() => {
                  const nextStep =
                    setupSteps.find((s) => s.id === 'credentials' && !s.complete)?.id ||
                    setupSteps.find((s) => s.id !== 'policy' && !s.optional && !s.complete)?.id ||
                    'credentials';
                  onOpenSetupWizard(nextStep);
                }}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 whitespace-nowrap"
              >
                <span>Resume Setup</span>
                <ArrowRight className="w-3 h-3" />
              </button>
            )}
            {onDismissChecklist && (
              <button
                type="button"
                onClick={onDismissChecklist}
                aria-label="Dismiss setup reminder"
                className="p-1 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100 shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </section>
      )}
    </>
  );
}
