import {
  AlertTriangle,
  CheckCircle2,
  DownloadCloud,
  Flame,
  HardDriveDownload,
  Play,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  findMatchingStagedPatch,
  formatByteSize,
  resolvePatchSizeBytes,
} from '../../../shared/patchRepoUtils.ts';
import {
  rankVulnerabilitiesByRisk,
  type RiskTier,
} from '../../../shared/risk.ts';
import type { UpdateItem } from '../../../shared/types.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { usePatchDownloadProgress } from '../../hooks/usePatchDownloadProgress.ts';
import { PatchDownloadProgressBar } from './PatchDownloadProgressBar.tsx';
import { StatusBadge } from '../ui/StatusBadge.tsx';

function tierBarColor(tier: RiskTier): string {
  if (tier === 'Critical') return 'bg-red-600';
  if (tier === 'High') return 'bg-amber-500';
  if (tier === 'Medium') return 'bg-blue-600';
  return 'bg-slate-400';
}

function tierTextColor(tier: RiskTier): string {
  if (tier === 'Critical') return 'text-red-700';
  if (tier === 'High') return 'text-amber-700';
  if (tier === 'Medium') return 'text-blue-700';
  return 'text-slate-600';
}

export function RiskPriorityTab({
  workspace,
  canOperate,
  isAdmin = false,
  isReadOnly = false,
  syncing,
  onSyncFeeds,
  onCollectRequiredPatches,
  onEnableManagedMode,
  onSelectUpdate,
  onScheduleDeployment,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isAdmin?: boolean;
  isReadOnly?: boolean;
  syncing: boolean;
  onSyncFeeds: () => Promise<void>;
  onCollectRequiredPatches?: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onEnableManagedMode?: () => Promise<void>;
  onSelectUpdate: (update: UpdateItem) => void;
  onScheduleDeployment?: (updateId: string) => void;
}) {
  const [search, setSearch] = useState('');
  const [tierFilter, setTierFilter] = useState<'ALL' | RiskTier>('ALL');
  const [ransomwareOnly, setRansomwareOnly] = useState(false);
  const [kevOnly, setKevOnly] = useState(false);
  const [exposedOnly, setExposedOnly] = useState(true);
  const [downloadingGroup, setDownloadingGroup] = useState<'os' | 'drivers' | 'other' | null>(null);
  const [prechecking, setPrechecking] = useState(false);

  const downloadProgress = usePatchDownloadProgress(downloadingGroup !== null && !prechecking);

  const manifestStats = useMemo(() => {
    const missingOsIds: string[] = [];
    const missingDriverIds: string[] = [];
    const missingOtherIds: string[] = [];
    let osTotalCount = 0;
    let driverTotalCount = 0;
    let totalBytes = 0;
    let sizedCount = 0;

    for (const r of workspace.requiredPatchManifest) {
      const sz = resolvePatchSizeBytes({
        stagedFile: r.stagedFile,
        maxDownloadSizeBytes: r.estimatedSizeBytes,
      });
      if (sz > 0) {
        totalBytes += sz;
        sizedCount++;
      }
      if (r.updateType === 'Driver') {
        driverTotalCount++;
        if (!r.stagedFile) missingDriverIds.push(r.updateId);
      } else if (r.updateType === 'OS Patch') {
        osTotalCount++;
        if (!r.stagedFile) missingOsIds.push(r.updateId);
      } else if (!r.stagedFile) {
        missingOtherIds.push(r.updateId);
      }
    }

    return {
      missingOsIds,
      missingDriverIds,
      missingOtherIds,
      osTotalCount,
      driverTotalCount,
      totalBytes,
      sizedCount,
      totalCount: workspace.requiredPatchManifest.length,
    };
  }, [workspace.requiredPatchManifest]);

  const runGroupDownload = async (
    group: 'os' | 'drivers' | 'other',
    ids: string[],
    label: string
  ) => {
    if (!onCollectRequiredPatches || ids.length === 0) return;
    setDownloadingGroup(group);
    setPrechecking(true);
    try {
      const scanRes = await api.scanPatchRepo();
      const remaining = ids.filter((id) => {
        const upd = workspace.updates.find((u) => u.id === id);
        return !findMatchingStagedPatch(scanRes.stagedPatches, upd ?? { id });
      });
      setPrechecking(false);
      await onCollectRequiredPatches(remaining.length > 0 ? remaining : ids, label);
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
      rankVulnerabilitiesByRisk({
        assets: workspace.assets,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        stagedPatches: workspace.stagedPatches,
        staleHours,
        riskSlaDays: workspace.settings.riskSlaDays,
      }),
    [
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

  return (
    <div className="space-y-4">
      {/* Top Risk Intelligence Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Critical Risk (≥80)</div>
          <div
            className={`mt-1 font-display text-2xl font-bold tabular-nums ${
              summary.criticalRiskCount > 0 ? 'text-red-700' : 'text-slate-900'
            }`}
          >
            {summary.criticalRiskCount}
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums mt-0.5">
            {summary.exposedUpdatesCount} exposed advisor{summary.exposedUpdatesCount === 1 ? 'y' : 'ies'}
          </div>
        </div>
        <button
          type="button"
          onClick={() => setRansomwareOnly((v) => !v)}
          className={`p-4 text-left transition-colors ${
            ransomwareOnly ? 'bg-red-50/70' : 'hover:bg-slate-50/70'
          }`}
        >
          <div className="text-xs font-medium text-slate-500 flex items-center gap-1">
            <Flame className="w-3.5 h-3.5 text-red-600" />
            <span>Ransomware-Linked</span>
          </div>
          <div
            className={`mt-1 font-display text-2xl font-bold tabular-nums ${
              summary.ransomwareOpenCount > 0 ? 'text-red-700' : 'text-slate-900'
            }`}
          >
            {summary.ransomwareOpenCount}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Confirmed exploited (CISA KEV)
          </div>
        </button>
        <button
          type="button"
          onClick={() => setKevOnly((v) => !v)}
          className={`p-4 text-left transition-colors ${
            kevOnly ? 'bg-amber-50/70' : 'hover:bg-slate-50/70'
          }`}
        >
          <div className="text-xs font-medium text-slate-500">Actively Exploited</div>
          <div
            className={`mt-1 font-display text-2xl font-bold tabular-nums ${
              summary.kevOpenCount > 0 ? 'text-amber-700' : 'text-slate-900'
            }`}
          >
            {summary.kevOpenCount}
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums mt-0.5">
            {summary.overdueKevCount} past due date
          </div>
        </button>
        <div className="p-4" title="Estimated likelihood an attacker exploits this flaw within 30 days (EPSS ≥50%)">
          <div className="text-xs font-medium text-slate-500">Likely Attacked (≥50%)</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-slate-900">
            {summary.highEpssCount}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            30-day risk score (EPSS)
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500">Open Device Fixes</div>
          <div className="mt-1 font-display text-2xl font-bold tabular-nums text-slate-900">
            {summary.totalExposedPairs}
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums mt-0.5">
            {summary.slaBreachedCount > 0
              ? `${summary.slaBreachedCount} overdue`
              : summary.avgOpenRiskScore !== null
                ? `Avg risk ${summary.avgOpenRiskScore}/100`
                : 'No missing fixes'}
          </div>
        </div>
      </div>

      {/* Filter & Sync Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-white border border-slate-200 rounded-lg p-3.5">
        <div className="flex flex-wrap items-center gap-2.5 flex-1">
          <div className="relative flex-1 min-w-[200px] max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search CVE, host, vendor..."
              className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
            />
          </div>
          <select
            aria-label="Filter by risk tier"
            value={tierFilter}
            onChange={(e) => setTierFilter(e.target.value as 'ALL' | RiskTier)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Risk Tiers</option>
            <option value="Critical">Critical (80–100)</option>
            <option value="High">High (58–79)</option>
            <option value="Medium">Medium (35–57)</option>
            <option value="Low">Low (0–34)</option>
          </select>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={ransomwareOnly}
              onChange={(e) => setRansomwareOnly(e.target.checked)}
            />
            <span>Ransomware Only</span>
          </label>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => setKevOnly(e.target.checked)}
            />
            <span title="Confirmed actively exploited in real attacks (CISA KEV)">Exploited Only</span>
          </label>
          <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={exposedOnly}
              onChange={(e) => setExposedOnly(e.target.checked)}
            />
            <span>Affected PCs Only</span>
          </label>
        </div>

        {canOperate && (
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {manifestStats.totalCount > 0 && manifestStats.totalBytes > 0 && (
              <span className="font-mono text-[11px] font-medium text-slate-700 bg-slate-100 border border-slate-200 rounded px-2 py-1 tabular-nums">
                Total: {formatByteSize(manifestStats.totalBytes)}
              </span>
            )}
            {(manifestStats.missingOsIds.length > 0 ||
              manifestStats.missingDriverIds.length > 0 ||
              manifestStats.missingOtherIds.length > 0 ||
              manifestStats.osTotalCount > 0 ||
              manifestStats.driverTotalCount > 0) &&
              (isReadOnly ? (
                isAdmin &&
                onEnableManagedMode && (
                  <button
                    type="button"
                    onClick={() => void onEnableManagedMode()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-amber-300 bg-amber-50 text-amber-900 hover:bg-amber-100 whitespace-nowrap"
                  >
                    <span>Enable Managed Mode</span>
                  </button>
                )
              ) : (
                onCollectRequiredPatches && (
                  <>
                    {manifestStats.osTotalCount > 0 && (
                      <button
                        type="button"
                        disabled={
                          downloadingGroup !== null ||
                          manifestStats.missingOsIds.length === 0
                        }
                        title={
                          manifestStats.missingOsIds.length === 0
                            ? 'All missing OS patches are already in local storage.'
                            : 'Check existing files first, then download missing OS patches.'
                        }
                        onClick={() =>
                          void runGroupDownload(
                            'os',
                            manifestStats.missingOsIds,
                            'OS Patches'
                          )
                        }
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                          manifestStats.missingOsIds.length === 0
                            ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                            : 'bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 disabled:cursor-not-allowed'
                        }`}
                      >
                        {manifestStats.missingOsIds.length === 0 ? (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        ) : (
                          <HardDriveDownload className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {downloadingGroup === 'os'
                            ? 'Downloading OS…'
                            : manifestStats.missingOsIds.length === 0
                              ? `OS Downloaded (${manifestStats.osTotalCount})`
                              : `Download OS Patches (${manifestStats.missingOsIds.length})`}
                        </span>
                      </button>
                    )}
                    {manifestStats.driverTotalCount > 0 && (
                      <button
                        type="button"
                        disabled={
                          downloadingGroup !== null ||
                          manifestStats.missingDriverIds.length === 0
                        }
                        title={
                          manifestStats.missingDriverIds.length === 0
                            ? 'All missing drivers are already in local storage.'
                            : 'Check existing files first, then download missing drivers.'
                        }
                        onClick={() =>
                          void runGroupDownload(
                            'drivers',
                            manifestStats.missingDriverIds,
                            'Drivers'
                          )
                        }
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                          manifestStats.missingDriverIds.length === 0
                            ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                            : 'border border-blue-300 bg-blue-50 text-blue-900 hover:bg-blue-100 disabled:opacity-45 disabled:cursor-not-allowed'
                        }`}
                      >
                        {manifestStats.missingDriverIds.length === 0 ? (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        ) : (
                          <HardDriveDownload className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {downloadingGroup === 'drivers'
                            ? 'Downloading Drivers…'
                            : manifestStats.missingDriverIds.length === 0
                              ? `Drivers Downloaded (${manifestStats.driverTotalCount})`
                              : `Download Drivers (${manifestStats.missingDriverIds.length})`}
                        </span>
                      </button>
                    )}
                    {manifestStats.missingOtherIds.length > 0 && (
                      <button
                        type="button"
                        disabled={downloadingGroup !== null}
                        onClick={() =>
                          void runGroupDownload(
                            'other',
                            manifestStats.missingOtherIds,
                            'Software & Firmware'
                          )
                        }
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap"
                      >
                        <HardDriveDownload className="w-3.5 h-3.5" />
                        <span>
                          {downloadingGroup === 'other'
                            ? 'Downloading…'
                            : `Download Apps/FW (${manifestStats.missingOtherIds.length})`}
                        </span>
                      </button>
                    )}
                  </>
                )
              ))}
            <button
              type="button"
              disabled={syncing}
              onClick={onSyncFeeds}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
            >
              <DownloadCloud className="w-3.5 h-3.5" />
              <span>{syncing ? 'Syncing…' : 'Sync Threat Feeds'}</span>
            </button>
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

      {windowsAttentionHosts.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/80 px-3.5 py-2.5 flex items-start gap-2.5 text-xs text-amber-950">
          <AlertTriangle className="w-4 h-4 text-amber-700 shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold">
              {windowsAttentionHosts.length} Windows device{windowsAttentionHosts.length === 1 ? ' has a pending restart or incomplete update check' : 's have a pending restart or incomplete update check'}:
            </span>{' '}
            {windowsAttentionHosts
              .slice(0, 4)
              .map((a) => a.hostname)
              .join(', ')}
            {windowsAttentionHosts.length > 4 ? ` +${windowsAttentionHosts.length - 4} more` : ''}.
            Recently uninstalled updates may not reappear as missing until the device restarts or Windows Update completes cleanly.
          </div>
        </div>
      )}

      {summary.exposedUpdatesCount === 0 && exposedOnly && rows.length > 0 && (
        <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-slate-500 shrink-0" />
            <span>
              Zero open vulnerable hosts matched right now — showing catalog advisories ranked by
              threat severity, KEV, ransomware linkage, and EPSS.
            </span>
          </div>
        </div>
      )}

      {/* Ranked Risk Table (Desktop) */}
      <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2.5 font-medium w-28">Rank / Score</th>
                <th className="px-3 py-2.5 font-medium">CVE / Advisory &amp; Why Fix First</th>
                <th className="px-3 py-2.5 font-medium">Intel Signals</th>
                <th className="px-3 py-2.5 font-medium">Exposed Hosts</th>
                <th className="px-3 py-2.5 font-medium">Repo</th>
                <th className="px-3 py-2.5 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500 space-y-2.5">
                    <div>
                      {rows.length === 0
                        ? 'No security advisories loaded yet.'
                        : 'No advisories match your active filters.'}
                    </div>
                    <div className="flex items-center justify-center gap-2">
                      {rows.length === 0 && canOperate && (
                        <button
                          type="button"
                          disabled={syncing}
                          onClick={onSyncFeeds}
                          className="px-3.5 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
                        >
                          {syncing ? 'Checking…' : 'Check Latest Threats'}
                        </button>
                      )}
                      {(search || tierFilter !== 'ALL' || ransomwareOnly || kevOnly) && (
                        <button
                          type="button"
                          onClick={() => {
                            setSearch('');
                            setTierFilter('ALL');
                            setRansomwareOnly(false);
                            setKevOnly(false);
                          }}
                          className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                        >
                          Reset Filters
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ) : (
                filtered.map((row) => {
                  const upd = row.update;
                  const epssPct =
                    typeof upd.epssScore === 'number'
                      ? `${(upd.epssScore * 100).toFixed(1)}%`
                      : null;
                  return (
                    <tr key={upd.id} className="hover:bg-slate-50">
                      <td className="px-3 py-3 align-top">
                        <div className="flex items-baseline gap-1.5 font-mono tabular-nums">
                          <span className="text-[11px] text-slate-400">#{row.rank}</span>
                          <span className={`text-sm font-bold ${tierTextColor(row.risk.tier)}`}>
                            {row.risk.score}
                          </span>
                          <span className="text-[10px] text-slate-400">/100</span>
                        </div>
                        <div className="mt-1 h-1.5 w-20 rounded-full bg-slate-100 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${tierBarColor(row.risk.tier)}`}
                            style={{ width: `${row.risk.score}%` }}
                          />
                        </div>
                        <div className={`mt-1 text-[10px] font-medium ${tierTextColor(row.risk.tier)}`}>
                          {row.risk.tier} Risk
                        </div>
                      </td>

                      <td className="px-3 py-3 align-top max-w-md">
                        <button
                          type="button"
                          onClick={() => onSelectUpdate(upd)}
                          className="font-mono font-semibold text-blue-700 hover:underline text-left"
                        >
                          {upd.externalId}
                        </button>
                        <div className="text-slate-900 font-medium mt-0.5">{upd.title}</div>
                        <div className="mt-1 flex flex-wrap gap-x-2.5 gap-y-0.5 text-[11px] text-slate-500">
                          {row.risk.factors.length > 0 ? (
                            row.risk.factors.map((f) => (
                              <span key={f} className="font-mono">
                                {f}
                              </span>
                            ))
                          ) : (
                            <span>Standard severity ranking</span>
                          )}
                        </div>
                      </td>

                      <td className="px-3 py-3 align-top">
                        <div className="flex flex-col gap-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <StatusBadge label={upd.severity} compact />
                            {upd.knownRansomwareCampaign && (
                              <StatusBadge label="Ransomware" toneOverride="danger" compact />
                            )}
                            {upd.knownExploited && (
                              <StatusBadge label="KEV" toneOverride="danger" compact />
                            )}
                          </div>
                          <div className="font-mono text-[11px] text-slate-600 tabular-nums">
                            CVSS {upd.cvssScore.toFixed(1)}
                            {epssPct ? ` · EPSS ${epssPct}` : ''}
                          </div>
                          {upd.kevDueDate && (
                            <div
                              className={`font-mono text-[10px] tabular-nums ${
                                row.risk.isOverdueKev ? 'text-red-700 font-semibold' : 'text-slate-500'
                              }`}
                            >
                              CISA Due: {upd.kevDueDate}
                              {row.risk.isOverdueKev ? ' (Overdue)' : ''}
                            </div>
                          )}
                          {row.risk.slaDaysRemaining !== null && (
                            <div
                              className={`font-mono text-[10px] tabular-nums ${
                                row.risk.isSlaBreached ? 'text-red-700 font-semibold' : 'text-slate-500'
                              }`}
                            >
                              {row.risk.isSlaBreached
                                ? `SLA Breached ${Math.abs(row.risk.slaDaysRemaining)}d (${row.risk.slaTargetDays}d target)`
                                : `SLA ${row.risk.slaDaysRemaining}d/${row.risk.slaTargetDays}d left`}
                            </div>
                          )}
                        </div>
                      </td>

                      <td className="px-3 py-3 align-top font-mono tabular-nums">
                        <div
                          className={`font-semibold ${
                            row.exposedAssetCount > 0 ? 'text-red-700' : 'text-slate-500'
                          }`}
                        >
                          {row.exposedAssetCount} exposed
                          {row.internetFacingAssetCount > 0
                            ? ` (${row.internetFacingAssetCount} DMZ)`
                            : ''}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {row.criticalAssetCount > 0
                            ? `${row.criticalAssetCount} critical · `
                            : ''}
                          {row.verifiedCompliantCount}/{row.applicableAssetCount} verified
                        </div>
                        {row.unassessedAssetCount > 0 && (
                          <div className="text-[10px] text-amber-700 mt-0.5">
                            +{row.unassessedAssetCount} matched (manual check)
                          </div>
                        )}
                        {row.exposedAssetNames.length > 0 && (
                          <div className="text-[10px] text-slate-400 truncate max-w-[160px] mt-0.5">
                            {row.exposedAssetNames.join(', ')}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-3 align-top text-[11px]">
                        {row.hasStagedArtifact ? (
                          <StatusBadge label="Verified" compact />
                        ) : (
                          <span className="text-slate-400">Not downloaded</span>
                        )}
                        {upd.downloadSizeMb > 0 && (
                          <div className="font-mono text-[10px] text-slate-500 mt-0.5 tabular-nums">
                            {formatByteSize(Math.round(upd.downloadSizeMb * 1024 * 1024))}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-3 align-top text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onSelectUpdate(upd)}
                            className="px-2.5 py-1 text-[11px] font-medium rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                          >
                            Details
                          </button>
                          {canOperate && onScheduleDeployment && row.exposedAssetCount > 0 && (
                            <button
                              type="button"
                              disabled={!row.hasStagedArtifact}
                              title={
                                row.hasStagedArtifact
                                  ? 'Deploy from local Patch Storage'
                                  : 'Download to local repo first — Patch does not install from online'
                              }
                              onClick={() => onScheduleDeployment(upd.id)}
                              className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded ${
                                row.hasStagedArtifact
                                  ? 'bg-blue-700 text-white hover:bg-blue-800'
                                  : 'border border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
                              }`}
                            >
                              <Play className="w-3 h-3" />
                              <span>Patch</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Ranked Risk Cards (Mobile) */}
      <div className="md:hidden space-y-2.5">
        {filtered.length === 0 ? (
          <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500">
            No advisories match your active risk filters.
          </div>
        ) : (
          filtered.map((row) => {
            const upd = row.update;
            const epssPct =
              typeof upd.epssScore === 'number' ? `${(upd.epssScore * 100).toFixed(1)}%` : null;
            return (
              <div
                key={upd.id}
                className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => onSelectUpdate(upd)}
                    className="font-mono text-xs font-semibold text-blue-700"
                  >
                    #{row.rank} · {upd.externalId}
                  </button>
                  <div className={`font-mono text-sm font-bold tabular-nums ${tierTextColor(row.risk.tier)}`}>
                    {row.risk.score}/100
                  </div>
                </div>
                <div className="text-xs font-medium text-slate-900">{upd.title}</div>
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge label={upd.severity} compact />
                  {upd.knownRansomwareCampaign && (
                    <StatusBadge label="Ransomware" toneOverride="danger" compact />
                  )}
                  {upd.knownExploited && (
                    <StatusBadge label="KEV" toneOverride="danger" compact />
                  )}
                </div>
                <div className="text-[11px] font-mono text-slate-500 tabular-nums">
                  CVSS {upd.cvssScore.toFixed(1)}
                  {epssPct ? ` · EPSS ${epssPct}` : ''} · {row.exposedAssetCount} exposed
                  {row.unassessedAssetCount > 0 ? ` (+${row.unassessedAssetCount} unassessed)` : ''}
                </div>
                {(upd.kevDueDate || row.risk.slaDaysRemaining !== null) && (
                  <div
                    className={`font-mono text-[10px] tabular-nums ${
                      row.risk.isOverdueKev || row.risk.isSlaBreached
                        ? 'text-red-700 font-semibold'
                        : 'text-slate-500'
                    }`}
                  >
                    {upd.kevDueDate
                      ? `CISA Due: ${upd.kevDueDate}${row.risk.isOverdueKev ? ' (Overdue)' : ''}`
                      : ''}
                    {upd.kevDueDate && row.risk.slaDaysRemaining !== null ? ' · ' : ''}
                    {row.risk.slaDaysRemaining !== null
                      ? row.risk.isSlaBreached
                        ? `SLA Breached ${Math.abs(row.risk.slaDaysRemaining)}d`
                        : `SLA ${row.risk.slaDaysRemaining}d/${row.risk.slaTargetDays}d`
                      : ''}
                  </div>
                )}
                {canOperate && onScheduleDeployment && row.exposedAssetCount > 0 && (
                  <div className="pt-1 flex items-center justify-end">
                    <button
                      type="button"
                      disabled={!row.hasStagedArtifact}
                      title={
                        row.hasStagedArtifact
                          ? 'Deploy from local Patch Storage'
                          : 'Download to local repo first — Patch does not install from online'
                      }
                      onClick={() => onScheduleDeployment(upd.id)}
                      className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded ${
                        row.hasStagedArtifact
                          ? 'bg-blue-700 text-white hover:bg-blue-800'
                          : 'border border-slate-200 bg-slate-100 text-slate-400 cursor-not-allowed'
                      }`}
                    >
                      <Play className="w-3 h-3" />
                      <span>Patch</span>
                    </button>
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Scoring Formula Caption */}
      <div className="text-[11px] text-slate-500 leading-relaxed px-1">
        Risk Score (0–100) weights CVSS severity (0–28), CISA KEV active exploitation (+28),
        confirmed ransomware campaign linkage (+20), live FIRST.org EPSS probability (0–12), CISA
        remediation due-date urgency (0–6), fleet blast radius across Critical/Production/Network
        assets (0–12), and Internet-Facing/DMZ exposure (+4), tracked against configurable SLA
        targets.
      </div>
    </div>
  );
}
