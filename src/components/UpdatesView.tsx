import {
  CheckCircle2,
  DownloadCloud,
  FolderOpen,
  HardDriveDownload,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Upload,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { rankVulnerabilitiesByRisk } from '../../shared/risk.ts';
import type { Asset, Severity, UpdateItem, UpdateType } from '../../shared/types.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  type FleetInstalledPatchGroup,
  type UninstallBatchOutcome,
} from '../../shared/uninstall.ts';
import type { WorkspacePayload } from '../api.ts';
import { ComplianceView } from './ComplianceView.tsx';
import { InstalledPatchesTab } from './InstalledPatchesTab.tsx';
import { RiskPriorityTab } from './RiskPriorityTab.tsx';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import { SectionTabs } from './ui/SectionTabs.tsx';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function UpdatesView({
  workspace,
  canOperate,
  isAdmin = false,
  initialTab,
  canManageExclusions,
  canRevokeExclusions,
  onSelectUpdate,
  onSelectAsset,
  onOpenExclude,
  onRevokeExclusion,
  onScheduleDeployment,
  onSyncFeeds,
  onImportUpdate,
  onSavePatchRepoConfig,
  onScanPatchRepo,
  onCollectRequiredPatches,
  onStagePatchFile,
  onCollectPatchFromUrl,
  onDeleteStagedPatch,
  onOpenSettings,
  onEnableManagedMode,
  onUninstallPatches,
  onRollbackDeployment,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isAdmin?: boolean;
  initialTab?: 'risk' | 'compliance' | 'catalog' | 'installed' | 'repo';
  canManageExclusions?: boolean;
  canRevokeExclusions?: boolean;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectAsset?: (asset: Asset) => void;
  onOpenExclude?: (assetId: string, updateId: string) => void;
  onRevokeExclusion?: (exclusionId: string) => Promise<void>;
  onScheduleDeployment?: (updateId: string) => void;
  onSyncFeeds: () => Promise<void>;
  onImportUpdate: (payload: Partial<UpdateItem>) => Promise<void>;
  onSavePatchRepoConfig: (payload: {
    localPatchRepoPath?: string;
    patchRepoMode?: 'local' | 'shared';
    sharedPatchFolderPath?: string;
    organizeByUpdateFolders?: boolean;
    preferLocalPatchRepo?: boolean;
    requireCentralRepoOnly?: boolean;
    requireStagedPackageChecksum?: boolean;
  }) => Promise<void>;
  onScanPatchRepo: () => Promise<void>;
  onCollectRequiredPatches: (updateIds?: string[]) => Promise<void>;
  onStagePatchFile: (payload: {
    filename: string;
    contentBase64: string;
    updateId?: string | null;
    expectedSha256?: string;
  }) => Promise<void>;
  onCollectPatchFromUrl: (payload: {
    url: string;
    updateId?: string | null;
    filename?: string;
    expectedSha256?: string;
  }) => Promise<void>;
  onDeleteStagedPatch: (id: string) => Promise<void>;
  onOpenSettings?: () => void;
  onEnableManagedMode?: () => Promise<void>;
  onUninstallPatches?: (
    patches: FleetInstalledPatchGroup[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
  onRollbackDeployment?: (deploymentId: string) => Promise<void>;
}) {
  const [activeTab, setActiveTab] = useState<'risk' | 'compliance' | 'catalog' | 'installed' | 'repo'>(
    initialTab || 'risk'
  );
  useEffect(() => {
    if (initialTab) setActiveTab(initialTab);
  }, [initialTab]);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [kevOnly, setKevOnly] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const [extId, setExtId] = useState('');
  const [title, setTitle] = useState('');
  const [uType, setUType] = useState<UpdateType>('Application Update');
  const [vendor, setVendor] = useState('');
  const [sev, setSev] = useState<Severity>('Important');
  const [cvss, setCvss] = useState('7.5');
  const [targetVer, setTargetVer] = useState('');
  const [cvesInput, setCvesInput] = useState('');
  const [importKev, setImportKev] = useState(false);
  const [importRansomware, setImportRansomware] = useState(false);
  const [importEpssPct, setImportEpssPct] = useState('');
  const [importing, setImporting] = useState(false);

  const riskBadgeCount = useMemo(() => {
    const { summary } = rankVulnerabilitiesByRisk({
      assets: workspace.assets,
      updates: workspace.updates,
      assetUpdates: workspace.assetUpdates,
      stagedPatches: workspace.stagedPatches,
      staleHours: workspace.settings.staleAssetHours || 72,
    });
    return summary.exposedUpdatesCount > 0
      ? summary.exposedUpdatesCount
      : workspace.updates.filter((u) => u.knownExploited).length;
  }, [
    workspace.assets,
    workspace.updates,
    workspace.assetUpdates,
    workspace.stagedPatches,
    workspace.settings.staleAssetHours,
  ]);

  const installedPatchCount = useMemo(
    () =>
      aggregateInstalledPatchesAndUpdates({
        assets: workspace.assets,
        installedSoftware: workspace.installedSoftware,
        updates: workspace.updates,
        assetUpdates: workspace.assetUpdates,
        deployments: workspace.deployments,
        deploymentTargets: workspace.deploymentTargets,
      }).length,
    [
      workspace.assets,
      workspace.installedSoftware,
      workspace.updates,
      workspace.assetUpdates,
      workspace.deployments,
      workspace.deploymentTargets,
    ]
  );

  // Local Patch Storage state
  const [repoBusy, setRepoBusy] = useState<'scan' | 'collect' | 'stage' | 'config' | null>(null);
  const [repoModeDraft, setRepoModeDraft] = useState<'local' | 'shared'>(
    workspace.settings.patchRepoMode === 'shared' ? 'shared' : 'local'
  );
  const [repoPathDraft, setRepoPathDraft] = useState(workspace.settings.localPatchRepoPath);
  const [sharedUncDraft, setSharedUncDraft] = useState(
    workspace.settings.sharedPatchFolderPath || ''
  );
  const [organizeFoldersDraft, setOrganizeFoldersDraft] = useState(
    Boolean(
      workspace.settings.organizeByUpdateFolders || workspace.settings.patchRepoMode === 'shared'
    )
  );
  const [preferRepoDraft, setPreferRepoDraft] = useState(workspace.settings.preferLocalPatchRepo);
  const [requireRepoOnlyDraft, setRequireRepoOnlyDraft] = useState(
    Boolean(workspace.settings.requireCentralRepoOnly)
  );
  const [requireShaDraft, setRequireShaDraft] = useState(
    workspace.settings.requireStagedPackageChecksum
  );
  const [repoConfigError, setRepoConfigError] = useState<string | null>(null);
  const [showStageModal, setShowStageModal] = useState(false);
  const [stageMode, setStageMode] = useState<'file' | 'url'>('file');
  const [stageUpdateId, setStageUpdateId] = useState('');
  const [stageUrl, setStageUrl] = useState('');
  const [stageFilename, setStageFilename] = useState('');
  const [stageExpectedSha, setStageExpectedSha] = useState('');
  const [stageFileObj, setStageFileObj] = useState<File | null>(null);
  const [stageFormError, setStageFormError] = useState<string | null>(null);
  const isReadOnly = Boolean(workspace.settings.readOnlyMode);
  const canMutateRepo = canOperate && !isReadOnly;
  const folderOrgActive = Boolean(
    workspace.settings.organizeByUpdateFolders || workspace.settings.patchRepoMode === 'shared'
  );

  useEffect(() => {
    setRepoModeDraft(workspace.settings.patchRepoMode === 'shared' ? 'shared' : 'local');
    setRepoPathDraft(workspace.settings.localPatchRepoPath);
    setSharedUncDraft(workspace.settings.sharedPatchFolderPath || '');
    setOrganizeFoldersDraft(
      Boolean(
        workspace.settings.organizeByUpdateFolders || workspace.settings.patchRepoMode === 'shared'
      )
    );
    setPreferRepoDraft(workspace.settings.preferLocalPatchRepo);
    setRequireRepoOnlyDraft(Boolean(workspace.settings.requireCentralRepoOnly));
    setRequireShaDraft(workspace.settings.requireStagedPackageChecksum);
  }, [
    workspace.settings.patchRepoMode,
    workspace.settings.localPatchRepoPath,
    workspace.settings.sharedPatchFolderPath,
    workspace.settings.organizeByUpdateFolders,
    workspace.settings.preferLocalPatchRepo,
    workspace.settings.requireCentralRepoOnly,
    workspace.settings.requireStagedPackageChecksum,
  ]);

  const stagedByUpdateId = useMemo(() => {
    const map = new Map<string, WorkspacePayload['stagedPatches'][number]>();
    for (const s of workspace.stagedPatches) {
      if (s.updateId && s.verified && !map.has(s.updateId)) {
        map.set(s.updateId, s);
      }
    }
    return map;
  }, [workspace.stagedPatches]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return workspace.updates.filter((u) => {
      if (
        q &&
        !u.externalId.toLowerCase().includes(q) &&
        !u.title.toLowerCase().includes(q) &&
        !u.vendor.toLowerCase().includes(q) &&
        !u.cves.some((c) => c.toLowerCase().includes(q))
      ) {
        return false;
      }
      if (typeFilter !== 'ALL' && u.updateType !== typeFilter) return false;
      if (severityFilter !== 'ALL' && u.severity !== severityFilter) return false;
      if (kevOnly && !u.knownExploited) return false;
      return true;
    });
  }, [workspace.updates, search, typeFilter, severityFilter, kevOnly]);

  const hasActiveFilters =
    Boolean(search.trim()) || typeFilter !== 'ALL' || severityFilter !== 'ALL' || kevOnly;

  const resetFilters = () => {
    setSearch('');
    setTypeFilter('ALL');
    setSeverityFilter('ALL');
    setKevOnly(false);
  };

  const openStageModalFor = (preselectedUpdateId = '') => {
    setStageUpdateId(preselectedUpdateId);
    setStageUrl('');
    setStageFilename('');
    setStageExpectedSha('');
    setStageFileObj(null);
    setStageFormError(null);
    setShowStageModal(true);
  };

  const readFileBase64 = (file: File): Promise<string> =>
    new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error('Failed to read selected file.'));
      reader.onload = () => {
        const result = typeof reader.result === 'string' ? reader.result : '';
        const commaIdx = result.indexOf(',');
        resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
      };
      reader.readAsDataURL(file);
    });

  const handleStageSubmit = async () => {
    setStageFormError(null);
    const linkedId = stageUpdateId || null;
    const expectedSha = stageExpectedSha.trim() || undefined;

    if (stageMode === 'file') {
      if (!stageFileObj) {
        setStageFormError('Choose a patch/installer file to stage.');
        return;
      }
      if (stageFileObj.size > 25 * 1024 * 1024) {
        setStageFormError(
          'Browser upload limit is 25 MB. For larger ISOs/packages, copy them directly into the local repository folder and click Scan Local Folder.'
        );
        return;
      }
      setRepoBusy('stage');
      try {
        const contentBase64 = await readFileBase64(stageFileObj);
        await onStagePatchFile({
          filename: stageFileObj.name,
          contentBase64,
          updateId: linkedId,
          expectedSha256: expectedSha,
        });
        setShowStageModal(false);
      } catch (err) {
        setStageFormError(err instanceof Error ? err.message : 'Staging failed');
      } finally {
        setRepoBusy(null);
      }
      return;
    }

    if (!stageUrl.trim()) {
      setStageFormError('Enter an HTTPS vendor package URL.');
      return;
    }
    setRepoBusy('stage');
    try {
      await onCollectPatchFromUrl({
        url: stageUrl.trim(),
        updateId: linkedId,
        filename: stageFilename.trim() || undefined,
        expectedSha256: expectedSha,
      });
      setShowStageModal(false);
    } catch (err) {
      setStageFormError(err instanceof Error ? err.message : 'Download failed');
    } finally {
      setRepoBusy(null);
    }
  };

  return (
    <div className="space-y-3">
      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <SectionTabs
          ariaLabel="Updates and vulnerability views"
          active={activeTab}
          onChange={setActiveTab}
          tabs={[
            { id: 'risk', label: 'Priority Vulnerabilities', count: riskBadgeCount },
            { id: 'compliance', label: 'Compliance Matrix', count: workspace.summary.applicableNonExcludedPairs },
            { id: 'catalog', label: 'Advisory Catalog', count: workspace.updates.length },
            { id: 'installed', label: 'Installed Patches', count: installedPatchCount },
            { id: 'repo', label: 'Patch Storage', count: workspace.stagedPatches.length },
          ]}
        />
        <div className="text-[11px] text-slate-500 font-mono truncate max-w-full pb-2">
          Repo: {workspace.resolvedPatchRepoPath}
        </div>
      </div>

      {activeTab === 'risk' ? (
        <RiskPriorityTab
          workspace={workspace}
          canOperate={canOperate}
          syncing={syncing}
          onSyncFeeds={async () => {
            setSyncing(true);
            try {
              await onSyncFeeds();
            } finally {
              setSyncing(false);
            }
          }}
          onSelectUpdate={onSelectUpdate}
          onScheduleDeployment={onScheduleDeployment}
        />
      ) : activeTab === 'compliance' ? (
        <ComplianceView
          workspace={workspace}
          canManageExclusions={Boolean(canManageExclusions)}
          canRevokeExclusions={Boolean(canRevokeExclusions)}
          onSelectAsset={onSelectAsset || (() => {})}
          onSelectUpdate={onSelectUpdate}
          onOpenExclude={onOpenExclude || (() => {})}
          onRevokeExclusion={onRevokeExclusion || (async () => {})}
        />
      ) : activeTab === 'catalog' ? (
        <>
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 bg-white border border-slate-200 rounded-lg p-3.5">
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5 flex-1">
              <div className="sm:col-span-2 relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search KB, CVE, vendor, firmware..."
                  className="w-full pl-9 pr-3 py-1.5 text-xs rounded-lg border border-slate-300"
                />
              </div>
              <select
                aria-label="Filter by update type"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value)}
                className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="ALL">All Update Types</option>
                <option value="OS Patch">OS Patch</option>
                <option value="Application Update">Application Update</option>
                <option value="Driver">Driver</option>
                <option value="Firmware">Firmware</option>
                <option value="Config Backup">Config Backup</option>
              </select>
              <select
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
                className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
              >
                <option value="ALL">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="Important">Important</option>
                <option value="Moderate">Moderate</option>
                <option value="Low">Low</option>
              </select>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={kevOnly}
                  onChange={(e) => setKevOnly(e.target.checked)}
                />
                <span>Known Exploited Only</span>
              </label>
              {hasActiveFilters && (
                <button
                  onClick={resetFilters}
                  className="px-2.5 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 whitespace-nowrap"
                >
                  Reset Filters
                </button>
              )}
              {canOperate && (
                <>
                  <button
                    disabled={syncing}
                    onClick={async () => {
                      setSyncing(true);
                      try {
                        await onSyncFeeds();
                      } finally {
                        setSyncing(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 disabled:opacity-50 whitespace-nowrap"
                  >
                    <DownloadCloud className="w-3.5 h-3.5" />
                    <span>{syncing ? 'Syncing Feeds...' : 'Sync Live CISA/MSRC Feeds'}</span>
                  </button>
                  <button
                    onClick={() => setShowImport(true)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 whitespace-nowrap"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Import Advisory</span>
                  </button>
                </>
              )}
            </div>
          </div>

          {/* Desktop Table */}
          <div className="hidden md:block rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3 py-2.5 font-medium">Bulletin / ID</th>
                    <th className="px-3 py-2.5 font-medium">Update Title &amp; CVEs</th>
                    <th className="px-3 py-2.5 font-medium">Type &amp; Vendor</th>
                    <th className="px-3 py-2.5 font-medium">Severity / CVSS</th>
                    <th className="px-3 py-2.5 font-medium">Prerequisites / Reboot</th>
                    <th className="px-3 py-2.5 font-medium text-right">Compliance</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {filtered.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-4 text-center text-slate-500 space-y-1.5">
                        <div>No updates match your active filters.</div>
                        {hasActiveFilters && (
                          <button
                            onClick={resetFilters}
                            className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                          >
                            Reset Filters
                          </button>
                        )}
                      </td>
                    </tr>
                  ) : (
                    filtered.map((upd) => {
                      const pairs = workspace.assetUpdates.filter((au) => au.updateId === upd.id);
                      const compliant = pairs.filter((p) => p.status === 'Compliant').length;
                      const applicable = pairs.filter(
                        (p) => p.status !== 'Not applicable' && p.status !== 'Excluded'
                      ).length;
                      const staged = stagedByUpdateId.get(upd.id);
                      return (
                        <tr key={upd.id} className="hover:bg-slate-50">
                          <td className="px-3 py-2.5 align-top">
                            <button
                              onClick={() => onSelectUpdate(upd)}
                              className="font-mono font-semibold text-blue-700 hover:underline"
                            >
                              {upd.externalId}
                            </button>
                            <div className="mt-1 flex flex-wrap gap-1">
                              <span className="inline-flex items-center rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[11px] font-mono text-slate-600 whitespace-nowrap shrink-0">
                                {upd.source}
                              </span>
                              {staged && (
                                <span
                                  title={`Staged: ${staged.filename}`}
                                  className="inline-flex items-center gap-1 rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[11px] font-medium text-emerald-800 whitespace-nowrap shrink-0"
                                >
                                  Staged Locally
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-3 py-2.5 align-top max-w-sm">
                            <button
                              onClick={() => onSelectUpdate(upd)}
                              className="font-medium text-slate-900 hover:text-blue-700 text-left"
                            >
                              {upd.title}
                            </button>
                            {upd.cves.length > 0 && (
                              <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                                {upd.cves.join(', ')}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2.5 align-top text-slate-700">
                            <div>{upd.updateType}</div>
                            <div className="text-[11px] text-slate-500">{upd.vendor}</div>
                          </td>
                          <td className="px-3 py-2.5 align-top">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <StatusBadge label={upd.severity} compact />
                              {upd.knownRansomwareCampaign && (
                                <StatusBadge label="Ransomware" toneOverride="danger" compact />
                              )}
                              {upd.knownExploited && (
                                <StatusBadge label="KEV" toneOverride="danger" compact />
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-slate-600 mt-0.5 tabular-nums">
                              CVSS {upd.cvssScore.toFixed(1)}
                              {typeof upd.epssScore === 'number'
                                ? ` · EPSS ${(upd.epssScore * 100).toFixed(1)}%`
                                : ''}
                              {` · ${upd.downloadSizeMb} MB`}
                            </div>
                          </td>
                          <td className="px-3 py-2.5 align-top text-[11px] text-slate-600">
                            <div>{upd.rebootRequired ? 'Reboot required' : 'No reboot'}</div>
                            {upd.prerequisites.length > 0 && (
                              <div className="font-mono text-amber-800">
                                Prereq: {upd.prerequisites.join(', ')}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2.5 align-top text-right font-mono tabular-nums">
                            <div className="font-semibold text-slate-900">
                              {compliant}/{applicable}
                            </div>
                            <div className="text-[11px] text-slate-500">verified</div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Mobile Cards */}
          <div className="md:hidden space-y-2.5">
            {filtered.length === 0 ? (
              <div className="rounded-lg border border-slate-200 bg-white p-4 text-center text-xs text-slate-500 space-y-1.5">
                <div>No updates match your active filters.</div>
                {hasActiveFilters && (
                  <button
                    onClick={resetFilters}
                    className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 font-medium"
                  >
                    Reset Filters
                  </button>
                )}
              </div>
            ) : (
              filtered.map((upd) => {
                const pairs = workspace.assetUpdates.filter((au) => au.updateId === upd.id);
                const compliant = pairs.filter((p) => p.status === 'Compliant').length;
                const applicable = pairs.filter(
                  (p) => p.status !== 'Not applicable' && p.status !== 'Excluded'
                ).length;
                const staged = stagedByUpdateId.get(upd.id);
                return (
                  <button
                    key={upd.id}
                    onClick={() => onSelectUpdate(upd)}
                    className="w-full text-left rounded-lg border border-slate-200 bg-white p-3.5 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-blue-700">
                        {upd.externalId}
                      </span>
                      <div className="flex items-center gap-1.5 flex-wrap justify-end">
                        {staged && (
                          <span className="rounded border border-emerald-200 bg-emerald-50 px-1.5 py-0.5 text-[10px] font-medium text-emerald-800">
                            Staged Locally
                          </span>
                        )}
                        <StatusBadge label={upd.severity} compact />
                        {upd.knownRansomwareCampaign && (
                          <StatusBadge label="Ransomware" toneOverride="danger" compact />
                        )}
                        {upd.knownExploited && (
                          <StatusBadge label="KEV" toneOverride="danger" compact />
                        )}
                      </div>
                    </div>
                    <div className="text-xs font-medium text-slate-900">{upd.title}</div>
                    <div className="text-[11px] text-slate-500 flex items-center gap-2 flex-wrap">
                      <span>{upd.updateType}</span>
                      <span>·</span>
                      <span>{upd.vendor}</span>
                      <span>·</span>
                      <span className="font-mono tabular-nums">
                        CVSS {upd.cvssScore.toFixed(1)}
                        {typeof upd.epssScore === 'number'
                          ? ` · EPSS ${(upd.epssScore * 100).toFixed(1)}%`
                          : ''}
                      </span>
                      <span>·</span>
                      <span className="font-mono tabular-nums text-slate-700">
                        {compliant}/{applicable} verified
                      </span>
                      <span className="font-mono text-slate-500">{upd.source}</span>
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </>
      ) : activeTab === 'installed' ? (
        <InstalledPatchesTab
          workspace={workspace}
          canOperate={canOperate}
          isAdmin={isAdmin}
          readOnlyMode={isReadOnly}
          onOpenSettings={onOpenSettings}
          onEnableManagedMode={onEnableManagedMode}
          onSelectUpdate={onSelectUpdate}
          onBulkUninstallPatches={onUninstallPatches}
          onRollbackDeployment={onRollbackDeployment}
        />
      ) : (
        <div className="space-y-4">
          {/* Central Repository & Local Shared Folder Configuration */}
          <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
              <div className="space-y-0.5">
                <div className="text-sm font-semibold text-slate-900 flex items-center gap-2">
                  <FolderOpen className="w-4 h-4 text-blue-700" />
                  <span>Central Repository &amp; Local Shared Folder</span>
                </div>
                <p className="text-xs text-slate-500">
                  Download and organize required patches into dedicated folders on server storage or
                  a mounted local shared folder so domain-blocked devices do not need direct update
                  access.
                </p>
              </div>
              {workspace.patchRepoHealth && (
                <div className="text-[11px] font-mono tabular-nums text-right shrink-0">
                  <div
                    className={
                      workspace.patchRepoHealth.error || !workspace.patchRepoHealth.writable
                        ? 'text-red-700 font-semibold'
                        : 'text-emerald-700 font-semibold'
                    }
                  >
                    {workspace.patchRepoHealth.error
                      ? 'Path Error'
                      : workspace.patchRepoHealth.exists
                        ? 'Verified & Writable'
                        : 'Will Create on Save'}
                  </div>
                  <div className="text-slate-500">
                    {workspace.patchRepoHealth.fileCount} file(s) ·{' '}
                    {formatBytes(workspace.patchRepoHealth.totalBytes)}
                    {workspace.patchRepoHealth.freeBytes !== null
                      ? ` · ${formatBytes(workspace.patchRepoHealth.freeBytes)} free`
                      : ''}
                  </div>
                </div>
              )}
            </div>

            <form
              onSubmit={async (e) => {
                e.preventDefault();
                setRepoConfigError(null);
                setRepoBusy('config');
                try {
                  await onSavePatchRepoConfig({
                    patchRepoMode: repoModeDraft,
                    localPatchRepoPath: repoPathDraft,
                    sharedPatchFolderPath: repoModeDraft === 'shared' ? sharedUncDraft : '',
                    organizeByUpdateFolders: organizeFoldersDraft,
                    preferLocalPatchRepo: requireRepoOnlyDraft ? true : preferRepoDraft,
                    requireCentralRepoOnly: requireRepoOnlyDraft,
                    requireStagedPackageChecksum: requireShaDraft,
                  });
                } catch (err) {
                  setRepoConfigError(
                    err instanceof Error ? err.message : 'Failed to save repository path.'
                  );
                } finally {
                  setRepoBusy(null);
                }
              }}
              className="space-y-3"
            >
              {/* Storage Mode Switch */}
              <div className="space-y-1.5">
                <div className="text-[11px] font-medium text-slate-700">Storage Mode</div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <button
                    type="button"
                    disabled={!isAdmin || repoBusy !== null}
                    onClick={() => setRepoModeDraft('local')}
                    className={`text-left px-3 py-2 rounded-md border text-xs transition-colors ${
                      repoModeDraft === 'local'
                        ? 'border-blue-600 bg-blue-50 text-blue-900'
                        : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <div className="font-semibold">Server Local Folder</div>
                    <div className="text-[11px] text-slate-500">
                      Store packages on this server&apos;s local disk or attached volume
                    </div>
                  </button>
                  <button
                    type="button"
                    disabled={!isAdmin || repoBusy !== null}
                    onClick={() => {
                      setRepoModeDraft('shared');
                      setOrganizeFoldersDraft(true);
                    }}
                    className={`text-left px-3 py-2 rounded-md border text-xs transition-colors ${
                      repoModeDraft === 'shared'
                        ? 'border-blue-600 bg-blue-50 text-blue-900'
                        : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                    }`}
                  >
                    <div className="font-semibold">Local Shared Folder (SMB / UNC / NFS)</div>
                    <div className="text-[11px] text-slate-500">
                      Organize patches into per-update folders on a shared network drive
                    </div>
                  </button>
                </div>
              </div>

              <div className="space-y-1">
                <label className="block text-[11px] font-medium text-slate-700">
                  {repoModeDraft === 'shared'
                    ? 'Server Local / Mounted Share Path'
                    : 'Central Repository Folder Path'}
                </label>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    disabled={!isAdmin || repoBusy !== null}
                    aria-label="Central repository folder path"
                    value={repoPathDraft}
                    onChange={(e) => setRepoPathDraft(e.target.value)}
                    placeholder={
                      repoModeDraft === 'shared'
                        ? '/mnt/patch-share or \\\\FILESERVER\\PatchShare (Windows server)'
                        : './patch-repository or /srv/patchpilot-repo or /mnt/nas/patches'
                    }
                    className="flex-1 font-mono text-xs border border-slate-300 rounded-md px-3 py-1.5 text-slate-900 bg-white disabled:bg-slate-50"
                  />
                  {isAdmin && (
                    <button
                      type="submit"
                      disabled={repoBusy !== null || !repoPathDraft.trim()}
                      className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>{repoBusy === 'config' ? 'Verifying…' : 'Save & Verify Folder'}</span>
                    </button>
                  )}
                </div>
                {repoModeDraft === 'shared' && (
                  <p className="text-[11px] text-slate-500">
                    On Linux/macOS servers, enter the mounted SMB/NFS folder path (for example{' '}
                    <span className="font-mono">/mnt/patch-share</span>). On Windows servers, you
                    can enter a local drive or UNC path directly.
                  </p>
                )}
              </div>

              {repoModeDraft === 'shared' && (
                <div className="space-y-1">
                  <label className="block text-[11px] font-medium text-slate-700">
                    Network Share Path for Domain Endpoints (Optional UNC Display Path)
                  </label>
                  <input
                    type="text"
                    disabled={!isAdmin || repoBusy !== null}
                    aria-label="Network share path UNC"
                    value={sharedUncDraft}
                    onChange={(e) => setSharedUncDraft(e.target.value)}
                    placeholder="\\\\FILESERVER\\PatchShare"
                    className="w-full font-mono text-xs border border-slate-300 rounded-md px-3 py-1.5 text-slate-900 bg-white disabled:bg-slate-50"
                  />
                  <p className="text-[11px] text-slate-500">
                    Shown alongside each update&apos;s subfolder so admins and scripts know the
                    exact share path (e.g.{' '}
                    <span className="font-mono">
                      {(sharedUncDraft || '\\\\FILESERVER\\PatchShare').replace(/[\\/]+$/, '')}
                      \OS_Patches\KB5034763
                    </span>
                    ).
                  </p>
                </div>
              )}

              <div className="text-[11px] font-mono text-slate-500 break-all">
                Resolved server path: {workspace.resolvedPatchRepoPath}
                {workspace.settings.patchRepoMode === 'shared' &&
                workspace.settings.sharedPatchFolderPath
                  ? ` · Network share: ${workspace.settings.sharedPatchFolderPath}`
                  : ''}
              </div>

              {(repoConfigError || workspace.patchRepoHealth?.error) && (
                <div className="text-[11px] text-red-700 bg-red-50 border border-red-200 rounded px-2.5 py-1.5">
                  {repoConfigError || workspace.patchRepoHealth?.error}
                </div>
              )}

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5 text-xs">
                <label className="flex items-start gap-2 p-2.5 rounded border border-slate-200">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={organizeFoldersDraft}
                    onChange={(e) => setOrganizeFoldersDraft(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    <span className="font-medium text-slate-800 block">
                      Organize into per-update folders
                    </span>
                    <span className="text-[10px] text-slate-500">
                      Save into OS_Patches/&lt;ID&gt;/, Application_Updates/&lt;ID&gt;/, etc.
                    </span>
                  </span>
                </label>

                <label className="flex items-start gap-2 p-2.5 rounded border border-slate-200">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={requireRepoOnlyDraft || preferRepoDraft}
                    onChange={(e) => setPreferRepoDraft(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    <span className="font-medium text-slate-800 block">
                      Deliver from this repo first
                    </span>
                    <span className="text-[10px] text-slate-500">
                      Avoid separate WAN downloads across devices
                    </span>
                  </span>
                </label>

                <label className="flex items-start gap-2 p-2.5 rounded border border-slate-200">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={requireRepoOnlyDraft}
                    onChange={(e) => {
                      setRequireRepoOnlyDraft(e.target.checked);
                      if (e.target.checked) setPreferRepoDraft(true);
                    }}
                    className="mt-0.5"
                  />
                  <span>
                    <span className="font-medium text-slate-800 block">
                      Require repo artifact for all updates
                    </span>
                    <span className="text-[10px] text-slate-500">
                      Pause deployments if package is not staged here
                    </span>
                  </span>
                </label>

                <label className="flex items-start gap-2 p-2.5 rounded border border-slate-200">
                  <input
                    type="checkbox"
                    disabled={!isAdmin}
                    checked={requireShaDraft}
                    onChange={(e) => setRequireShaDraft(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    <span className="font-medium text-slate-800 block">
                      Require SHA-256 verification
                    </span>
                    <span className="text-[10px] text-slate-500">
                      Block tampered or mismatched staged files
                    </span>
                  </span>
                </label>
              </div>
            </form>
          </div>

          {/* Central Local Patch Storage Toolbar */}
          <div className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="text-sm font-semibold text-slate-900">
                Staged Artifacts &amp; Sync Actions
              </div>
              <p className="text-xs text-slate-600">
                Scan the central folder, collect required packages, upload local installers, or
                fetch from verified HTTPS vendor URLs.
              </p>
              {isReadOnly && (
                <p className="text-[11px] font-medium text-amber-800 bg-amber-50 border border-amber-200 rounded px-2.5 py-1 inline-block">
                  Read-Only Inventory Mode is active: collecting, uploading, replacing, and deleting
                  patch files are disabled until Managed Mode is enabled in Settings.
                </p>
              )}
            </div>
            {canOperate && (
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  disabled={repoBusy !== null}
                  onClick={async () => {
                    setRepoBusy('scan');
                    try {
                      await onScanPatchRepo();
                    } finally {
                      setRepoBusy(null);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>{repoBusy === 'scan' ? 'Scanning...' : 'Scan Local Folder'}</span>
                </button>
                {canMutateRepo && (
                  <>
                    <button
                      disabled={repoBusy !== null || workspace.requiredPatchManifest.length === 0}
                      onClick={async () => {
                        setRepoBusy('collect');
                        try {
                          await onCollectRequiredPatches();
                        } finally {
                          setRepoBusy(null);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 disabled:opacity-50"
                    >
                      <HardDriveDownload className="w-3.5 h-3.5" />
                      <span>
                        {repoBusy === 'collect'
                          ? folderOrgActive
                            ? 'Downloading & Organizing...'
                            : 'Collecting...'
                          : folderOrgActive
                            ? 'Download Required to Folders'
                            : 'Collect Required Patches'}
                      </span>
                    </button>
                    <button
                      disabled={repoBusy !== null}
                      onClick={() => openStageModalFor('')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
                    >
                      <Upload className="w-3.5 h-3.5" />
                      <span>Stage File / URL</span>
                    </button>
                  </>
                )}
              </div>
            )}
          </div>

          {/* Required Patches Manifest */}
          <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex items-center justify-between gap-2">
              <div>
                <h3 className="text-xs font-semibold text-slate-900">
                  Required Patches Manifest ({workspace.requiredPatchManifest.length})
                </h3>
                <p className="text-[11px] text-slate-500">
                  Updates currently required across managed endpoints (Pending, Approved, Scheduled,
                  Failed, or Reboot required).
                </p>
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3 py-2 font-medium">Update ID &amp; Title</th>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">Affected Assets</th>
                    <th className="px-3 py-2 font-medium">Target Folder</th>
                    <th className="px-3 py-2 font-medium">Local Storage Status</th>
                    <th className="px-3 py-2 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {workspace.requiredPatchManifest.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                        No pending updates currently require staging. Sync live feeds and discover
                        hosts to populate the manifest.
                      </td>
                    </tr>
                  ) : (
                    workspace.requiredPatchManifest.map((row) => (
                      <tr key={row.updateId} className="hover:bg-slate-50">
                        <td className="px-3 py-2.5 align-top">
                          <div className="font-mono font-semibold text-slate-900">
                            {row.externalId}
                          </div>
                          <div className="text-slate-700">{row.title}</div>
                          <div className="text-[11px] text-slate-500">
                            {row.updateType ? `${row.updateType} · ` : ''}
                            {row.vendor}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 align-top">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <StatusBadge label={row.severity} compact />
                            {row.knownExploited && (
                              <StatusBadge label="KEV" toneOverride="danger" compact />
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 align-top font-mono tabular-nums text-slate-800">
                          {row.affectedAssets} endpoint(s)
                        </td>
                        <td className="px-3 py-2.5 align-top font-mono text-[11px] text-slate-700">
                          <div>{row.recommendedFolder || 'Root'}</div>
                          {workspace.settings.patchRepoMode === 'shared' &&
                            workspace.settings.sharedPatchFolderPath &&
                            row.recommendedFolder && (
                              <div className="text-[10px] text-slate-500 break-all">
                                {workspace.settings.sharedPatchFolderPath.replace(/[\\/]+$/, '')}\
                                {row.recommendedFolder.replace(/\//g, '\\')}
                              </div>
                            )}
                        </td>
                        <td className="px-3 py-2.5 align-top">
                          {row.stagedFile ? (
                            <div className="space-y-0.5">
                              <div className="inline-flex items-center gap-1 text-emerald-800 font-medium">
                                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                                <span className="font-mono">
                                  {row.stagedFile.relativePath || row.stagedFile.filename}
                                </span>
                              </div>
                              <div className="font-mono text-[11px] text-slate-500">
                                SHA-256 {row.stagedFile.sha256.slice(0, 12)}… ·{' '}
                                {formatBytes(row.stagedFile.sizeBytes)}
                              </div>
                            </div>
                          ) : (
                            <span className="text-amber-800 font-medium">
                              Awaiting local package
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 align-top text-right">
                          {canMutateRepo ? (
                            <button
                              onClick={() => openStageModalFor(row.updateId)}
                              className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 font-medium"
                            >
                              {row.stagedFile ? 'Replace' : 'Stage'}
                            </button>
                          ) : (
                            <span className="text-[11px] text-slate-400">Read-Only</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* Staged Files on Disk */}
          <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 bg-slate-50">
              <h3 className="text-xs font-semibold text-slate-900">
                Staged Patch Files on Disk ({workspace.stagedPatches.length})
              </h3>
              <p className="text-[11px] text-slate-500">
                Every file in <span className="font-mono">{workspace.resolvedPatchRepoPath}</span>{' '}
                (including update subfolders) is indexed with a live SHA-256 digest and served
                strictly to authenticated operators and site connectors.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3 py-2 font-medium">Folder / Filename</th>
                    <th className="px-3 py-2 font-medium">Linked Update</th>
                    <th className="px-3 py-2 font-medium">Size</th>
                    <th className="px-3 py-2 font-medium">SHA-256</th>
                    <th className="px-3 py-2 font-medium">Source &amp; Staged At</th>
                    <th className="px-3 py-2 font-medium text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {workspace.stagedPatches.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                        No patch packages staged yet. Click Download Required to Folders, Stage
                        File / URL, or drop packages into {workspace.resolvedPatchRepoPath} and Scan
                        Local Folder.
                      </td>
                    </tr>
                  ) : (
                    workspace.stagedPatches.map((file) => (
                      <tr key={file.id} className="hover:bg-slate-50">
                        <td className="px-3 py-2.5 align-top font-mono text-slate-900">
                          {file.folderName && (
                            <div className="text-[11px] text-blue-700">{file.folderName}/</div>
                          )}
                          <div className="font-semibold">{file.filename}</div>
                        </td>
                        <td className="px-3 py-2.5 align-top font-mono text-slate-700">
                          {file.externalId || 'Unlinked'}
                        </td>
                        <td className="px-3 py-2.5 align-top font-mono tabular-nums text-slate-700">
                          {formatBytes(file.sizeBytes)}
                        </td>
                        <td
                          title={file.sha256}
                          className="px-3 py-2.5 align-top font-mono text-[11px] text-slate-600"
                        >
                          {file.sha256.slice(0, 12)}…
                        </td>
                        <td className="px-3 py-2.5 align-top text-[11px] text-slate-600">
                          <div className="font-medium text-slate-800">{file.sourceType}</div>
                          <div>{formatShortDate(file.stagedAt)}</div>
                        </td>
                        <td className="px-3 py-2.5 align-top text-right">
                          {canMutateRepo ? (
                            <button
                              onClick={() => onDeleteStagedPatch(file.id)}
                              aria-label={`Delete staged file ${file.filename}`}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-red-200 bg-red-50 text-red-700 hover:bg-red-100"
                            >
                              <Trash2 className="w-3 h-3" />
                              <span>Delete</span>
                            </button>
                          ) : (
                            <span className="text-[11px] text-slate-400">Read-Only</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* Stage Patch File / URL Modal */}
      {showStageModal && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget && repoBusy !== 'stage') setShowStageModal(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl text-xs">
            <h3 className="text-base font-semibold text-slate-900">
              Stage Patch to Central Local Storage
            </h3>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => {
                  setStageMode('file');
                  setStageFormError(null);
                }}
                className={`px-3 py-2 rounded-lg border font-medium ${
                  stageMode === 'file'
                    ? 'border-blue-600 bg-blue-50 text-blue-800'
                    : 'border-slate-300 bg-white text-slate-700'
                }`}
              >
                Upload Local File
              </button>
              <button
                type="button"
                onClick={() => {
                  setStageMode('url');
                  setStageFormError(null);
                }}
                className={`px-3 py-2 rounded-lg border font-medium ${
                  stageMode === 'url'
                    ? 'border-blue-600 bg-blue-50 text-blue-800'
                    : 'border-slate-300 bg-white text-slate-700'
                }`}
              >
                Fetch HTTPS URL
              </button>
            </div>

            <div>
              <label className="block font-medium text-slate-700 mb-1">
                Link to Advisory / Update (optional)
              </label>
              <select
                value={stageUpdateId}
                onChange={(e) => setStageUpdateId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 px-2.5 py-2 bg-white"
              >
                <option value="">Auto-match by filename</option>
                {workspace.updates.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.externalId} — {u.title}
                  </option>
                ))}
              </select>
            </div>

            {stageMode === 'file' ? (
              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Installer / Package File (.deb, .msi, .msu, .bin, .tar.gz)
                </label>
                <input
                  type="file"
                  onChange={(e) => {
                    setStageFileObj(e.target.files?.[0] ?? null);
                    setStageFormError(null);
                  }}
                  className="w-full rounded-lg border border-slate-300 px-2.5 py-2 bg-white"
                />
                {stageFileObj && (
                  <div className="mt-1 font-mono text-[11px] text-slate-600">
                    Selected: {stageFileObj.name} ({formatBytes(stageFileObj.size)})
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-2.5">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">
                    Verified Vendor HTTPS URL
                  </label>
                  <input
                    type="url"
                    value={stageUrl}
                    onChange={(e) => setStageUrl(e.target.value)}
                    placeholder="https://download.vendor.com/patches/security-update.deb"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">
                    Save As Filename (optional)
                  </label>
                  <input
                    type="text"
                    value={stageFilename}
                    onChange={(e) => setStageFilename(e.target.value)}
                    placeholder="Defaults to URL filename"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                  />
                </div>
              </div>
            )}

            <div>
              <label className="block font-medium text-slate-700 mb-1">
                Expected SHA-256 Checksum (optional)
              </label>
              <input
                type="text"
                value={stageExpectedSha}
                onChange={(e) => setStageExpectedSha(e.target.value)}
                placeholder="64-character hex digest for strict verification"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
              />
            </div>

            {stageFormError && (
              <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-900">
                {stageFormError}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={repoBusy === 'stage'}
                onClick={() => setShowStageModal(false)}
                className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={repoBusy === 'stage'}
                onClick={handleStageSubmit}
                className="px-4 py-2 font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                {repoBusy === 'stage'
                  ? 'Staging...'
                  : stageMode === 'file'
                    ? 'Upload & Verify'
                    : 'Download & Verify'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Import Update Metadata Modal */}
      {showImport && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setShowImport(false);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl">
            <h3 className="text-base font-semibold text-slate-900">
              Import Update Catalog Metadata
            </h3>
            <div className="space-y-2.5 text-xs">
              <input
                value={extId}
                onChange={(e) => setExtId(e.target.value)}
                placeholder="Update ID (e.g. FIREFOX-133.0.3)"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
              />
              <input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Update Title"
                className="w-full rounded-lg border border-slate-300 px-3 py-2"
              />
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={uType}
                  onChange={(e) => setUType(e.target.value as UpdateType)}
                  className="rounded-lg border border-slate-300 px-2.5 py-2"
                >
                  <option value="OS Patch">OS Patch</option>
                  <option value="Application Update">Application Update</option>
                  <option value="Driver">Driver</option>
                  <option value="Firmware">Firmware</option>
                </select>
                <select
                  value={sev}
                  onChange={(e) => setSev(e.target.value as Severity)}
                  className="rounded-lg border border-slate-300 px-2.5 py-2"
                >
                  <option value="Critical">Critical</option>
                  <option value="Important">Important</option>
                  <option value="Moderate">Moderate</option>
                  <option value="Low">Low</option>
                </select>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <input
                  value={vendor}
                  onChange={(e) => setVendor(e.target.value)}
                  placeholder="Vendor"
                  className="rounded-lg border border-slate-300 px-3 py-2"
                />
                <input
                  value={cvss}
                  onChange={(e) => setCvss(e.target.value)}
                  placeholder="CVSS (e.g. 8.1)"
                  className="rounded-lg border border-slate-300 px-3 py-2 font-mono"
                />
              </div>
              <input
                value={targetVer}
                onChange={(e) => setTargetVer(e.target.value)}
                placeholder="Target Version"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
              />
              <div className="grid grid-cols-2 gap-2">
                <input
                  value={cvesInput}
                  onChange={(e) => setCvesInput(e.target.value)}
                  placeholder="CVEs (comma-separated)"
                  className="rounded-lg border border-slate-300 px-3 py-2 font-mono"
                />
                <input
                  value={importEpssPct}
                  onChange={(e) => setImportEpssPct(e.target.value)}
                  placeholder="EPSS % (optional)"
                  className="rounded-lg border border-slate-300 px-3 py-2 font-mono"
                />
              </div>
              <div className="flex flex-wrap items-center gap-4 pt-1">
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={importKev || importRansomware}
                    onChange={(e) => setImportKev(e.target.checked)}
                  />
                  <span>Active Exploitation (KEV)</span>
                </label>
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={importRansomware}
                    onChange={(e) => setImportRansomware(e.target.checked)}
                  />
                  <span>Ransomware-Linked</span>
                </label>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowImport(false)}
                className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                disabled={importing || !extId.trim() || !title.trim()}
                onClick={async () => {
                  if (importing || !extId.trim() || !title.trim()) return;
                  setImporting(true);
                  try {
                    const parsedCves = cvesInput
                      .split(/[,\s]+/)
                      .map((c) => c.trim().toUpperCase())
                      .filter(Boolean);
                    const epssNum = Number.parseFloat(importEpssPct);
                    const epssScore =
                      importEpssPct.trim() && Number.isFinite(epssNum)
                        ? Math.min(1, Math.max(0, epssNum / 100))
                        : null;
                    await onImportUpdate({
                      externalId: extId.trim(),
                      title: title.trim(),
                      updateType: uType,
                      vendor: vendor || 'Custom Vendor',
                      severity: sev,
                      cvssScore: Number(cvss) || 7.0,
                      targetVersion: targetVer || '1.0.0',
                      cves: parsedCves,
                      knownExploited: importKev || importRansomware,
                      knownRansomwareCampaign: importRansomware,
                      epssScore,
                    });
                    setExtId('');
                    setTitle('');
                    setVendor('');
                    setCvss('7.5');
                    setTargetVer('');
                    setCvesInput('');
                    setImportKev(false);
                    setImportRansomware(false);
                    setImportEpssPct('');
                    setShowImport(false);
                  } finally {
                    setImporting(false);
                  }
                }}
                className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
              >
                {importing ? 'Importing...' : 'Import Metadata'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
