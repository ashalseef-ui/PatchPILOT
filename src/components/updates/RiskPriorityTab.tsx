import {
  AlertTriangle,
  CheckCircle2,
  DownloadCloud,
  HardDriveDownload,
  Search,
  ShieldAlert,
  Square,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { findMatchingStagedPatch, formatByteSize, resolvePatchSizeBytes } from '../../../shared/patchRepoUtils.ts';
import { rankVulnerabilitiesByRisk, type RiskTier } from '../../../shared/risk.ts';
import type { UpdateItem } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { usePatchDownloadProgress } from '../../hooks/usePatchDownloadProgress.ts';
import { useActiveScan } from '../../utils/activityStore.ts';
import { PatchDownloadProgressBar } from './PatchDownloadProgressBar.tsx';
import { RiskPriorityList } from './RiskPriorityList.tsx';

export function RiskPriorityTab({
  workspace,
  canOperate,
  syncing,
  precomputedRisk,
  onSyncFeeds,
  onCollectRequiredPatches,
  onSelectUpdate,
  onScheduleDeployment,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  syncing: boolean;
  precomputedRisk?: ReturnType<typeof rankVulnerabilitiesByRisk>;
  onSyncFeeds: () => Promise<void>;
  onCollectRequiredPatches?: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onSelectUpdate: (update: UpdateItem) => void;
  onScheduleDeployment?: (updateId: string) => void;
}) {
  const [search, setSearch] = useState('');
  const [tierFilter, setTierFilter] = useState<'ALL' | RiskTier>('ALL');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [kevOnly, setKevOnly] = useState(false);
  const [exposedOnly, setExposedOnly] = useState(true);
  const [showFilters, setShowFilters] = useState(false);
  const [downloadingGroup, setDownloadingGroup] = useState<'all' | null>(null);
  const [prechecking, setPrechecking] = useState(false);
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const scanActive = syncing || Boolean(activeScan);

  const downloadProgress = usePatchDownloadProgress(downloadingGroup !== null && !prechecking);

  const manifestStats = useMemo(() => {
    const missingIds: string[] = [];
    let totalBytes = 0;

    for (const r of workspace.requiredPatchManifest) {
      const sz = resolvePatchSizeBytes({
        stagedFile: r.stagedFile,
        maxDownloadSizeBytes: r.estimatedSizeBytes,
      });
      if (sz > 0) totalBytes += sz;
      if (!r.stagedFile) missingIds.push(r.updateId);
    }

    return {
      missingIds,
      totalBytes,
      totalCount: workspace.requiredPatchManifest.length,
    };
  }, [workspace.requiredPatchManifest]);

  const runDownloadMissing = async () => {
    if (!onCollectRequiredPatches || manifestStats.missingIds.length === 0) return;
    setDownloadingGroup('all');
    setPrechecking(true);
    try {
      const scanRes = await api.scanPatchRepo();
      const remaining = manifestStats.missingIds.filter((id) => {
        const upd = workspace.updates.find((u) => u.id === id);
        return !findMatchingStagedPatch(scanRes.stagedPatches, upd ?? { id });
      });
      setPrechecking(false);
      await onCollectRequiredPatches(
        remaining.length > 0 ? remaining : manifestStats.missingIds,
        'Missing Updates'
      );
    } finally {
      setPrechecking(false);
      setDownloadingGroup(null);
    }
  };

  const staleHours = workspace.settings.staleAssetHours || 72;

  const windowsAttentionHosts = useMemo(
    () =>
      workspace.assets.filter(
        (a) =>
          `${a.assetType} ${a.osOrFirmwareVersion}`.toLowerCase().includes('windows') &&
          (a.pendingUpdatesRebootPending || a.pendingUpdatesWuaOk === false)
      ),
    [workspace.assets]
  );

  const { rows, summary } = useMemo(
    () =>
      precomputedRisk ??
      rankVulnerabilitiesByRisk({
        assets: workspace.assets,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        stagedPatches: workspace.stagedPatches,
        staleHours,
        riskSlaDays: workspace.settings.riskSlaDays,
      }),
    [
      precomputedRisk,
      workspace.assets,
      workspace.updates,
      workspace.assetUpdates,
      workspace.stagedPatches,
      staleHours,
      workspace.settings.riskSlaDays,
    ]
  );

  const effectiveExposedOnly = exposedOnly && summary.exposedUpdatesCount > 0;

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rows.filter((row) => {
      if (effectiveExposedOnly && row.exposedAssetCount === 0) return false;
      if (tierFilter !== 'ALL' && row.risk.tier !== tierFilter) return false;
      if (ransomwareOnly && !row.update.knownRansomwareCampaign) return false;
      if (kevOnly && !row.update.knownExploited) return false;
      if (
        q &&
        !row.update.externalId.toLowerCase().includes(q) &&
        !row.update.title.toLowerCase().includes(q) &&
        !row.update.vendor.toLowerCase().includes(q) &&
        !(row.update.cves || []).some((c) => c.toLowerCase().includes(q)) &&
        !row.exposedAssetNames.some((h) => h.toLowerCase().includes(q))
      ) {
        return false;
      }
      return true;
    });
  }, [rows, search, tierFilter, ransomwareOnly, kevOnly, effectiveExposedOnly]);

  const hasExtraFilters =
    tierFilter !== 'ALL' || ransomwareOnly || kevOnly || !exposedOnly;

  return (
    <div className="space-y-3">
      {/* Compact single-line summary strip */}
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 text-xs text-slate-600 px-1">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums">
          <span>
            <strong className={summary.criticalRiskCount > 0 ? 'text-red-700 font-semibold' : 'text-slate-900 font-semibold'}>
              {summary.criticalRiskCount}
            </strong>{' '}
            critical
          </span>
          <span aria-hidden="true" className="text-slate-300">·</span>
          <button
            type="button"
            onClick={() => setKevOnly((v) => !v)}
            className={`hover:underline ${kevOnly ? 'text-amber-800 font-semibold underline' : ''}`}
          >
            <strong className={summary.kevOpenCount > 0 ? 'text-amber-700 font-semibold' : 'text-slate-900 font-semibold'}>
              {summary.kevOpenCount}
            </strong>{' '}
            exploited
          </button>
          <span aria-hidden="true" className="text-slate-300">·</span>
          <button
            type="button"
            onClick={() => setRansomwareOnly((v) => !v)}
            className={`hover:underline ${ransomwareOnly ? 'text-red-800 font-semibold underline' : ''}`}
          >
            <strong className={summary.ransomwareOpenCount > 0 ? 'text-red-700 font-semibold' : 'text-slate-900 font-semibold'}>
              {summary.ransomwareOpenCount}
            </strong>{' '}
            ransomware
          </button>
          <span aria-hidden="true" className="text-slate-300">·</span>
          <span>
            <strong className="text-slate-900 font-semibold">{summary.totalExposedPairs}</strong>{' '}
            open fix{summary.totalExposedPairs === 1 ? '' : 'es'}
          </span>
          {manifestStats.totalBytes > 0 && (
            <>
              <span aria-hidden="true" className="text-slate-300">·</span>
              <span className="font-mono text-[11px]">{formatByteSize(manifestStats.totalBytes)} total</span>
            </>
          )}
        </div>
      </div>

      {/* Focused search + primary actions bar */}
      <div className="bg-white border border-slate-200 rounded-lg p-3 space-y-2.5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2 flex-1 min-w-0">
            <div className="relative flex-1 min-w-[200px] max-w-sm">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search update, CVE, or device…"
                className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
              />
            </div>
            <button
              type="button"
              onClick={() => setShowFilters((v) => !v)}
              className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border whitespace-nowrap ${
                showFilters || hasExtraFilters
                  ? 'border-blue-200 bg-blue-50 text-blue-800'
                  : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              {showFilters ? 'Hide filters' : hasExtraFilters ? 'Filters (active)' : 'Filters'}
            </button>
          </div>

          {canOperate && (
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {manifestStats.totalCount > 0 && onCollectRequiredPatches && (
                <button
                  type="button"
                  disabled={downloadingGroup !== null || manifestStats.missingIds.length === 0}
                  onClick={() => void runDownloadMissing()}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                    manifestStats.missingIds.length === 0
                      ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                      : 'bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45'
                  }`}
                >
                  {manifestStats.missingIds.length === 0 ? (
                    <CheckCircle2 className="w-3.5 h-3.5" />
                  ) : (
                    <HardDriveDownload className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {downloadingGroup !== null
                      ? 'Downloading…'
                      : manifestStats.missingIds.length === 0
                        ? 'All downloaded'
                        : `Download Missing (${manifestStats.missingIds.length})`}
                  </span>
                </button>
              )}
              <button
                type="button"
                disabled={scanActive}
                onClick={onSyncFeeds}
                title={activeScan ? `${activeScan.title} is already running` : 'Sync threat feeds'}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
              >
                <DownloadCloud className="w-3.5 h-3.5" />
                <span>{syncing ? 'Syncing…' : activeScan ? 'Scan Running…' : 'Sync Feeds'}</span>
              </button>
              {scanActive && (
                <button
                  type="button"
                  disabled={stoppingScan}
                  onClick={() => void stopActiveScan()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-red-300 bg-red-50 text-red-800 hover:bg-red-100 disabled:opacity-60 whitespace-nowrap"
                >
                  <Square className="w-3 h-3 fill-current" />
                  <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
                </button>
              )}
            </div>
          )}
        </div>

        {showFilters && (
          <div className="flex flex-wrap items-center gap-3 pt-2.5 border-t border-slate-100 text-xs">
            <select
              aria-label="Filter by risk tier"
              value={tierFilter}
              onChange={(e) => setTierFilter(e.target.value as 'ALL' | RiskTier)}
              className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="ALL">All risk levels</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={exposedOnly}
                onChange={(e) => setExposedOnly(e.target.checked)}
              />
              <span>Affected devices only</span>
            </label>
            <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={kevOnly}
                onChange={(e) => setKevOnly(e.target.checked)}
              />
              <span>Exploited only</span>
            </label>
            <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={ransomwareOnly}
                onChange={(e) => setRansomwareOnly(e.target.checked)}
              />
              <span>Ransomware only</span>
            </label>
            {hasExtraFilters && (
              <button
                type="button"
                onClick={() => {
                  setTierFilter('ALL');
                  setExposedOnly(true);
                  setKevOnly(false);
                  setRansomwareOnly(false);
                }}
                className="text-blue-700 hover:underline font-medium"
              >
                Reset
              </button>
            )}
          </div>
        )}
      </div>

      {downloadingGroup !== null && (
        <div className="rounded-lg border border-blue-200 overflow-hidden">
          <PatchDownloadProgressBar
            precheckingExisting={prechecking}
            progress={downloadProgress}
          />
        </div>
      )}

      {workspace.settings.feedStale && (
        <div role="status" className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-amber-950">
          <div className="flex items-start gap-2 min-w-0">
            <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-semibold">
                Threat feed snapshot is stale — showing last good copy
              </div>
              <div className="text-[11px] text-amber-900">
                Last successful sync:{' '}
                {workspace.settings.lastGoodFeedSyncAt
                  ? new Date(workspace.settings.lastGoodFeedSyncAt).toLocaleString()
                  : 'Never'}
                {workspace.settings.lastFeedSyncError ? ` · ${workspace.settings.lastFeedSyncError}` : ''}
              </div>
            </div>
          </div>
          {canOperate && (
            <button
              type="button"
              disabled={scanActive}
              onClick={onSyncFeeds}
              className="px-2.5 py-1 rounded border border-amber-400 bg-white text-amber-900 font-medium hover:bg-amber-100 disabled:opacity-50 whitespace-nowrap"
            >
              Retry Feed Sync
            </button>
          )}
        </div>
      )}

      {windowsAttentionHosts.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/80 px-3.5 py-2 flex items-center gap-2 text-xs text-amber-950">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-700 shrink-0" />
          <span>
            <strong>{windowsAttentionHosts.length} Windows device{windowsAttentionHosts.length === 1 ? ' needs' : 's need'} a restart or re-check</strong>{' '}
            ({windowsAttentionHosts.slice(0, 3).map((a) => a.hostname).join(', ')}
            {windowsAttentionHosts.length > 3 ? ` +${windowsAttentionHosts.length - 3}` : ''}).
          </span>
        </div>
      )}

      {summary.exposedUpdatesCount === 0 && exposedOnly && rows.length > 0 && (
        <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-3.5 py-2 flex items-center gap-2">
          <ShieldAlert className="w-3.5 h-3.5 text-slate-500 shrink-0" />
          <span>No affected devices matched right now — showing catalog advisories instead.</span>
        </div>
      )}

      <RiskPriorityList
        filtered={filtered}
        totalRowsCount={rows.length}
        hasActiveFilters={Boolean(search || tierFilter !== 'ALL' || ransomwareOnly || kevOnly)}
        canOperate={canOperate}
        syncing={syncing}
        onSyncFeeds={onSyncFeeds}
        onResetFilters={() => {
          setSearch('');
          setTierFilter('ALL');
          setRansomwareOnly(false);
          setKevOnly(false);
        }}
        onSelectUpdate={onSelectUpdate}
        onScheduleDeployment={onScheduleDeployment}
      />
    </div>
  );
}
