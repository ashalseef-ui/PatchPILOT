import {
  Maximize2,
  Minimize2,
  Monitor,
  RefreshCw,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { isPairVerifiedCompliant } from '../../../shared/compliance.ts';
import { summarizeFleetHardwareLifecycle } from '../../../shared/hardwareLifecycle.ts';
import type { Asset, Deployment, UpdateItem } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import { computeDashboardAnalytics } from '../../utils/dashboardAnalytics.ts';

type AutoRefreshInterval = 30 | 60 | 0;

export function NocWallboardView({
  workspace,
  onRefreshWorkspace,
  onClose,
  onSelectAsset,
  onSelectUpdate,
  onSelectDeployment,
}: {
  workspace: WorkspacePayload;
  onRefreshWorkspace: () => Promise<void>;
  onClose: () => void;
  onSelectAsset?: (asset: Asset) => void;
  onSelectUpdate?: (update: UpdateItem) => void;
  onSelectDeployment?: (deployment: Deployment) => void;
}) {
  const [refreshEverySec, setRefreshEverySec] = useState<AutoRefreshInterval>(30);
  const [secondsToRefresh, setSecondsToRefresh] = useState<number>(30);
  const [refreshing, setRefreshing] = useState(false);
  const [nowClock, setNowClock] = useState(() => new Date());
  const [isFullscreen, setIsFullscreen] = useState<boolean>(() =>
    Boolean(typeof document !== 'undefined' && document.fullscreenElement)
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !document.fullscreenElement) {
        e.preventDefault();
        onClose();
      }
    };
    const onFsChange = () => {
      setIsFullscreen(Boolean(document.fullscreenElement));
    };
    window.addEventListener('keydown', onKeyDown);
    document.addEventListener('fullscreenchange', onFsChange);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('fullscreenchange', onFsChange);
    };
  }, [onClose]);

  useEffect(() => {
    const id = window.setInterval(() => {
      setNowClock(new Date());
      if (refreshEverySec > 0) {
        setSecondsToRefresh((prev) => {
          if (prev <= 1) {
            void onRefreshWorkspace().catch(() => {});
            return refreshEverySec;
          }
          return prev - 1;
        });
      }
    }, 1000);
    return () => window.clearInterval(id);
  }, [refreshEverySec, onRefreshWorkspace]);

  const handleIntervalChange = (next: AutoRefreshInterval) => {
    setRefreshEverySec(next);
    setSecondsToRefresh(next);
  };

  const handleManualRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefreshWorkspace();
      if (refreshEverySec > 0) setSecondsToRefresh(refreshEverySec);
    } finally {
      setRefreshing(false);
    }
  };

  const toggleFullscreen = async () => {
    try {
      if (!document.fullscreenElement) {
        await document.documentElement.requestFullscreen?.();
      } else {
        await document.exitFullscreen?.();
      }
    } catch {
      // Fullscreen may be blocked inside embedded frames; overlay still fills viewport.
    }
  };

  const staleHours = workspace.settings.staleAssetHours || 72;
  const analytics = useMemo(
    () =>
      computeDashboardAnalytics({
        assets: workspace.assets,
        installedSoftware: workspace.installedSoftware,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        connectors: workspace.connectors,
        jobs: workspace.jobs,
        deployments: workspace.deployments,
        deploymentTargets: workspace.deploymentTargets,
        configurationBackups: workspace.configurationBackups,
        approvals: workspace.approvals,
        maintenanceWindows: workspace.maintenanceWindows,
        domainScanJobs: workspace.domainScanJobSummaries,
        staleHours,
        riskSlaDays: workspace.settings.riskSlaDays,
      }),
    [workspace, staleHours]
  );

  const siteRows = useMemo(() => {
    const bySite = new Map<
      string,
      { site: string; totalHosts: number; onlineHosts: number; applicable: number; compliant: number }
    >();
    const assetById = new Map(workspace.assets.map((a) => [a.id, a]));
    for (const a of workspace.assets) {
      const site = a.site || 'Unassigned';
      const entry = bySite.get(site) ?? { site, totalHosts: 0, onlineHosts: 0, applicable: 0, compliant: 0 };
      entry.totalHosts++;
      if (a.connectorHealth === 'Healthy') entry.onlineHosts++;
      bySite.set(site, entry);
    }
    for (const au of workspace.assetUpdates) {
      if (au.status === 'Not applicable' || au.status === 'Excluded' || au.status === 'Not assessed') {
        continue;
      }
      const asset = assetById.get(au.assetId);
      if (!asset) continue;
      const entry = bySite.get(asset.site || 'Unassigned');
      if (!entry) continue;
      entry.applicable++;
      if (isPairVerifiedCompliant(au, asset, staleHours)) entry.compliant++;
    }
    return Array.from(bySite.values())
      .map((s) => ({
        ...s,
        compliancePct: s.applicable > 0 ? Math.round((s.compliant / s.applicable) * 100) : 100,
      }))
      .sort((a, b) => a.compliancePct - b.compliancePct || b.totalHosts - a.totalHosts)
      .slice(0, 8);
  }, [workspace.assets, workspace.assetUpdates, staleHours]);

  const priorityRollouts = useMemo(
    () =>
      workspace.deployments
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
        })
        .slice(0, 7),
    [workspace.deployments]
  );

  const lifecycleAlerts = useMemo(() => {
    const fleet = summarizeFleetHardwareLifecycle(workspace.assets);
    return {
      fleet,
      watchlist: fleet.assessments
        .filter((a) => a.overallHealth !== 'Healthy')
        .slice(0, 7),
    };
  }, [workspace.assets]);

  const assetMap = useMemo(
    () => new Map(workspace.assets.map((a) => [a.id, a])),
    [workspace.assets]
  );

  const totalAssets = workspace.assets.length;
  const onlineAssets = workspace.assets.filter((a) => a.connectorHealth === 'Healthy').length;
  const compliancePct = analytics.compliancePct;
  const targetsByDeploymentId = useMemo(() => {
    const map = new Map<string, number>();
    for (const dt of workspace.deploymentTargets) {
      map.set(dt.deploymentId, (map.get(dt.deploymentId) ?? 0) + 1);
    }
    return map;
  }, [workspace.deploymentTargets]);

  return (
    <div
      role="region"
      aria-label="NOC Wallboard Mode"
      className="fixed inset-0 z-[65] bg-[#090d16] text-slate-100 flex flex-col overflow-hidden"
    >
      <header className="px-5 py-3 border-b border-slate-800 bg-[#0f172a] flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <div className="p-2 rounded-lg bg-slate-800 border border-slate-700 text-sky-400">
            <Monitor className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight text-white truncate">
              {workspace.tenant.name} — NOC Operations Wallboard
            </div>
            <div className="text-xs text-slate-400 font-mono tabular-nums">
              {nowClock.toLocaleDateString()} · {nowClock.toLocaleTimeString()} ·{' '}
              {refreshEverySec > 0 ? `Next refresh in ${secondsToRefresh}s` : 'Auto-refresh paused'}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center rounded-md border border-slate-700 bg-slate-900 p-0.5 text-xs">
            {([30, 60, 0] as const).map((sec) => (
              <button
                key={sec}
                type="button"
                onClick={() => handleIntervalChange(sec)}
                className={`px-2.5 py-1 rounded font-mono transition-colors ${
                  refreshEverySec === sec
                    ? 'bg-sky-600 text-white font-semibold'
                    : 'text-slate-300 hover:text-white'
                }`}
              >
                {sec === 0 ? 'Off' : `${sec}s`}
              </button>
            ))}
          </div>

          <button
            type="button"
            disabled={refreshing}
            onClick={() => void handleManualRefresh()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-700 bg-slate-900 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            onClick={() => void toggleFullscreen()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-700 bg-slate-900 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
            <span>{isFullscreen ? 'Windowed' : 'Fullscreen'}</span>
          </button>

          <button
            type="button"
            onClick={onClose}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-800 border border-slate-700 text-xs font-semibold text-white hover:bg-slate-700"
          >
            <X className="w-3.5 h-3.5" />
            <span>Exit Wallboard</span>
          </button>
        </div>
      </header>

      <div className="flex-1 overflow-y-auto p-5 space-y-4">
        {/* Top 4 High-Contrast Wallboard KPIs */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
          <div className="rounded-lg border border-slate-800 bg-[#0f172a] p-4">
            <div className="text-xs font-medium text-slate-400 uppercase tracking-wider">
              Fleet Compliance
            </div>
            <div
              className={`text-3xl font-bold mt-1 tabular-nums font-mono ${
                compliancePct === null
                  ? 'text-slate-300'
                  : compliancePct >= 90
                    ? 'text-emerald-400'
                    : compliancePct >= 70
                      ? 'text-amber-400'
                      : 'text-red-400'
              }`}
            >
              {compliancePct !== null ? `${compliancePct}%` : '—'}
            </div>
            <div className="text-xs text-slate-400 mt-1 tabular-nums">
              {analytics.compliantPairs}/{analytics.applicablePairs} verified pairs compliant
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#0f172a] p-4">
            <div className="text-xs font-medium text-slate-400 uppercase tracking-wider">
              Reachable Fleet
            </div>
            <div className="text-3xl font-bold mt-1 tabular-nums font-mono text-sky-400">
              {onlineAssets}
              <span className="text-lg text-slate-400">/{totalAssets}</span>
            </div>
            <div className="text-xs text-slate-400 mt-1 tabular-nums">
              {analytics.attentionAssets.length} endpoint(s) need attention
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#0f172a] p-4">
            <div className="text-xs font-medium text-slate-400 uppercase tracking-wider">
              Critical &amp; KEV Open
            </div>
            <div
              className={`text-3xl font-bold mt-1 tabular-nums font-mono ${
                analytics.missingCriticalCount > 0 ? 'text-red-400' : 'text-emerald-400'
              }`}
            >
              {analytics.missingCriticalCount}
            </div>
            <div className="text-xs text-slate-400 mt-1 tabular-nums">
              {analytics.slaMetrics.breachedCount} SLA breached · {analytics.missingKevCount} KEV active
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#0f172a] p-4">
            <div className="text-xs font-medium text-slate-400 uppercase tracking-wider">
              Reboots &amp; Rollouts
            </div>
            <div
              className={`text-3xl font-bold mt-1 tabular-nums font-mono ${
                analytics.rebootRequiredHosts.length > 0 ? 'text-amber-400' : 'text-emerald-400'
              }`}
            >
              {analytics.rebootRequiredHosts.length}
            </div>
            <div className="text-xs text-slate-400 mt-1 tabular-nums">
              {analytics.deploymentStats.active} active · {analytics.jobQueue.failedRollouts.length} failed rollout(s)
            </div>
          </div>
        </div>

        {/* Middle Row: Site Compliance + Active/Failed Rollouts */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <section className="rounded-lg border border-slate-800 bg-[#0f172a] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Site Compliance Matrix</h2>
              <span className="text-xs text-slate-400 font-mono tabular-nums">
                {siteRows.length} site(s)
              </span>
            </div>
            {siteRows.length === 0 ? (
              <p className="text-xs text-slate-400">No sites enrolled yet.</p>
            ) : (
              <div className="space-y-2.5">
                {siteRows.map((s) => (
                  <div key={s.site} className="space-y-1">
                    <div className="flex items-center justify-between text-xs tabular-nums">
                      <span className="font-medium text-slate-100">{s.site}</span>
                      <span className="font-mono text-slate-300">
                        {s.onlineHosts}/{s.totalHosts} online ·{' '}
                        <strong
                          className={
                            s.compliancePct >= 90
                              ? 'text-emerald-400'
                              : s.compliancePct >= 70
                                ? 'text-amber-400'
                                : 'text-red-400'
                          }
                        >
                          {s.compliancePct}%
                        </strong>
                      </span>
                    </div>
                    <div className="h-2 rounded bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full ${
                          s.compliancePct >= 90
                            ? 'bg-emerald-500'
                            : s.compliancePct >= 70
                              ? 'bg-amber-500'
                              : 'bg-red-500'
                        }`}
                        style={{ width: `${s.compliancePct}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="rounded-lg border border-slate-800 bg-[#0f172a] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Deployments &amp; Rollout Health</h2>
              <span className="text-xs text-slate-400 font-mono tabular-nums">
                {workspace.deployments.length} total
              </span>
            </div>
            {priorityRollouts.length === 0 ? (
              <p className="text-xs text-slate-400">No deployments scheduled yet.</p>
            ) : (
              <div className="divide-y divide-slate-800">
                {priorityRollouts.map((dep) => {
                  const tone =
                    dep.status === 'Failed' || dep.status === 'Partially Completed'
                      ? 'text-red-400'
                      : dep.status === 'Running' || dep.status === 'Queued'
                        ? 'text-sky-400'
                        : dep.status === 'Completed'
                          ? 'text-emerald-400'
                          : 'text-amber-400';
                  return (
                    <div
                      key={dep.id}
                      className="py-2 flex items-center justify-between gap-3 text-xs"
                    >
                      <button
                        type="button"
                        onClick={() => {
                          if (onSelectDeployment) {
                            onClose();
                            onSelectDeployment(dep);
                          }
                        }}
                        className="font-medium text-slate-100 hover:text-sky-300 text-left truncate"
                      >
                        {dep.name}
                      </button>
                      <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums">
                        <span className="text-slate-400">
                          {dep.successCount}/{targetsByDeploymentId.get(dep.id) ?? (dep.successCount + dep.failureCount)} ok
                        </span>
                        <span className={`font-semibold ${tone}`}>{dep.status}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>

        {/* Bottom Row: Top Exploited Advisories + Hardware & Warranty Watchlist */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <section className="rounded-lg border border-slate-800 bg-[#0f172a] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Top Critical &amp; Exploited Gaps</h2>
              <span className="text-xs text-slate-400 font-mono tabular-nums">
                {analytics.topRiskPriorities.length} prioritized
              </span>
            </div>
            {analytics.topRiskPriorities.length === 0 ? (
              <p className="text-xs text-slate-400">No open security advisories detected.</p>
            ) : (
              <div className="divide-y divide-slate-800">
                {analytics.topRiskPriorities.slice(0, 7).map((row) => (
                  <div
                    key={row.update.id}
                    className="py-2 flex items-center justify-between gap-3 text-xs"
                  >
                    <button
                      type="button"
                      onClick={() => {
                        if (onSelectUpdate) {
                          onClose();
                          onSelectUpdate(row.update);
                        }
                      }}
                      className="min-w-0 text-left hover:text-sky-300"
                    >
                      <span className="font-mono font-semibold text-sky-400">
                        {row.update.externalId}
                      </span>{' '}
                      <span className="text-slate-200 truncate">{row.update.title}</span>
                    </button>
                    <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums">
                      <span className="text-slate-400">{row.exposedAssetCount} host(s)</span>
                      <span
                        className={
                          row.risk.score >= 80
                            ? 'text-red-400 font-bold'
                            : row.risk.score >= 60
                              ? 'text-amber-400 font-semibold'
                              : 'text-slate-300'
                        }
                      >
                        {row.risk.score}/100
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="rounded-lg border border-slate-800 bg-[#0f172a] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Hardware, Warranty &amp; Disk Alerts</h2>
              <span className="text-xs text-slate-400 font-mono tabular-nums">
                {lifecycleAlerts.fleet.warrantyExpiredCount} expired · {lifecycleAlerts.fleet.lowDiskOrSmartCount} storage
              </span>
            </div>
            {lifecycleAlerts.watchlist.length === 0 ? (
              <p className="text-xs text-slate-400">
                All scanned hardware, warranties, BIOS revisions, and disks look healthy.
              </p>
            ) : (
              <div className="divide-y divide-slate-800">
                {lifecycleAlerts.watchlist.map((item) => {
                  const asset = assetMap.get(item.assetId);
                  return (
                    <div
                      key={item.assetId}
                      className="py-2 flex items-center justify-between gap-3 text-xs"
                    >
                      <div className="min-w-0">
                        <button
                          type="button"
                          onClick={() => {
                            if (asset && onSelectAsset) {
                              onClose();
                              onSelectAsset(asset);
                            }
                          }}
                          className="font-mono font-semibold text-slate-100 hover:text-sky-300"
                        >
                          {item.hostname}
                        </button>
                        <div className="text-[11px] text-slate-400 truncate">
                          {item.reasons.join(' · ')}
                        </div>
                      </div>
                      <span
                        className={`shrink-0 font-mono text-[11px] font-semibold ${
                          item.overallHealth === 'Action Required' ? 'text-red-400' : 'text-amber-400'
                        }`}
                      >
                        {item.overallHealth}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
