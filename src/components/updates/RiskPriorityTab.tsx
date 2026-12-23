import {
  AlertTriangle,
  CheckCircle2,
  DownloadCloud,
  Flame,
  HardDriveDownload,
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
import { RiskPriorityList } from './RiskPriorityList.tsx';

export function RiskPriorityTab({
  workspace,
  canOperate,
  syncing,
  onSyncFeeds,
  onCollectRequiredPatches,
  onSelectUpdate,
  onScheduleDeployment,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  syncing: boolean;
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
              )}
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
