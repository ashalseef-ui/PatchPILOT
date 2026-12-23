import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FolderOpen,
  HardDriveDownload,
  RefreshCw,
  Settings2,
  Upload,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { findMatchingStagedPatch, formatByteSize } from '../../../shared/patchRepoUtils.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { usePatchDownloadProgress } from '../../hooks/usePatchDownloadProgress.ts';
import { PatchDownloadProgressBar } from './PatchDownloadProgressBar.tsx';
import { RequiredPatchesManifestTable, StagedFilesTable } from './PatchStorageTables.tsx';

export function PatchStorageTab({
  workspace,
  canOperate,
  isAdmin,
  repoBusy,
  setRepoBusy,
  onSavePatchRepoConfig,
  onScanPatchRepo,
  onCollectRequiredPatches,
  onOpenStageModal,
  onDeleteStagedPatch,
  onScheduleDeployment,
  onOpenUpdateSources,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isAdmin: boolean;
  repoBusy: 'scan' | 'collect' | 'stage' | 'config' | null;
  setRepoBusy: (busy: 'scan' | 'collect' | 'stage' | 'config' | null) => void;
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
  onCollectRequiredPatches: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onOpenStageModal: (preselectedUpdateId?: string) => void;
  onDeleteStagedPatch: (id: string) => Promise<void>;
  onScheduleDeployment?: (updateId: string) => void;
  onOpenUpdateSources?: () => void;
}) {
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
  const [showStorageSettings, setShowStorageSettings] = useState(
    Boolean(workspace.patchRepoHealth?.error)
  );
  const [showAdvancedOptions, setShowAdvancedOptions] = useState(false);
  const [prechecking, setPrechecking] = useState(false);

  const downloadProgress = usePatchDownloadProgress(repoBusy === 'collect' && !prechecking);

  const canMutateRepo = canOperate;
  const healthError = Boolean(repoConfigError || workspace.patchRepoHealth?.error);
  const missingOsRows = workspace.requiredPatchManifest.filter(
    (r) => r.updateType === 'OS Patch' && !r.stagedFile
  );
  const missingDriverRows = workspace.requiredPatchManifest.filter(
    (r) => r.updateType === 'Driver' && !r.stagedFile
  );
  const osRowsCount = workspace.requiredPatchManifest.filter(
    (r) => r.updateType === 'OS Patch'
  ).length;
  const driverRowsCount = workspace.requiredPatchManifest.filter(
    (r) => r.updateType === 'Driver'
  ).length;
  const missingOtherRows = workspace.requiredPatchManifest.filter(
    (r) => r.updateType !== 'OS Patch' && r.updateType !== 'Driver' && !r.stagedFile
  );
  const missingDownloadCount = workspace.requiredPatchManifest.filter((r) => !r.stagedFile).length;
  const readyCount = workspace.requiredPatchManifest.length - missingDownloadCount;
  const { savedWanBytes, totalDirectBytes, uniqueKnownBytes } =
    workspace.requiredPatchManifest.reduce(
      (acc, row) => {
        const size = row.estimatedSizeBytes || row.stagedFile?.sizeBytes || 0;
        if (size > 0) {
          acc.uniqueKnownBytes += size;
          acc.totalDirectBytes += size * row.affectedAssets;
          if (row.affectedAssets > 1) {
            acc.savedWanBytes += size * (row.affectedAssets - 1);
          }
        }
        return acc;
      },
      { savedWanBytes: 0, totalDirectBytes: 0, uniqueKnownBytes: 0 }
    );

  const runPrecheckedCollect = async (targetIds: string[], label: string) => {
    setRepoBusy('collect');
    setPrechecking(true);
    try {
      const scanRes = await api.scanPatchRepo();
      const remaining = targetIds.filter((id) => {
        const upd = workspace.updates.find((u) => u.id === id);
        return !findMatchingStagedPatch(scanRes.stagedPatches, upd ?? { id });
      });
      setPrechecking(false);
      await onCollectRequiredPatches(remaining.length > 0 ? remaining : targetIds, label);
    } finally {
      setPrechecking(false);
      setRepoBusy(null);
    }
  };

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

  useEffect(() => {
    if (workspace.patchRepoHealth?.error) {
      setShowStorageSettings(true);
    }
  }, [workspace.patchRepoHealth?.error]);

  return (
    <div className="space-y-3">
      {/* Compact Action-First Bar */}
      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        <div className="px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <FolderOpen className="w-4 h-4 text-blue-700 shrink-0" />
              <span className="font-mono text-slate-900 truncate max-w-[340px]">
                {workspace.resolvedPatchRepoPath}
              </span>
              {workspace.patchRepoHealth && (
                <span
                  className={`font-medium ${
                    workspace.patchRepoHealth.error || !workspace.patchRepoHealth.writable
                      ? 'text-red-700'
                      : 'text-emerald-700'
                  }`}
                >
                  {workspace.patchRepoHealth.error
                    ? '· Path Error'
                    : workspace.patchRepoHealth.exists
                      ? '· Ready'
                      : '· Will Create'}
                </span>
              )}
              <button
                type="button"
                onClick={() => setShowStorageSettings((v) => !v)}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-200 bg-slate-50 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
              >
                <Settings2 className="w-3 h-3" />
                <span>{showStorageSettings ? 'Hide Settings' : 'Change Folder'}</span>
              </button>
            </div>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-500">
              <span className="tabular-nums">
                {missingDownloadCount} to download · {readyCount} ready
              </span>
              {workspace.patchRepoHealth && (
                <span className="tabular-nums">
                  · {workspace.patchRepoHealth.fileCount} file(s) (
                  {formatByteSize(workspace.patchRepoHealth.totalBytes)})
                </span>
              )}
              {savedWanBytes > 0 && (
                <span
                  title={`Downloading each unique file once (${formatByteSize(uniqueKnownBytes)}) instead of per endpoint (${formatByteSize(totalDirectBytes)})`}
                  className="font-medium text-emerald-700 tabular-nums"
                >
                  · {formatByteSize(savedWanBytes)} internet download avoided
                </span>
              )}
              {onOpenUpdateSources && (
                <button
                  type="button"
                  onClick={onOpenUpdateSources}
                  className="font-medium text-blue-700 hover:underline"
                >
                  · Sources &amp; Allowlist
                </button>
              )}
            </div>
          </div>

          {canOperate && (
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {canMutateRepo && (
                <>
                  {osRowsCount > 0 && (
                    <button
                      type="button"
                      disabled={repoBusy !== null || missingOsRows.length === 0}
                      title={
                        missingOsRows.length === 0
                          ? 'All required OS patches are already in storage.'
                          : 'Check existing files first, then download missing OS patches.'
                      }
                      onClick={() =>
                        void runPrecheckedCollect(
                          missingOsRows.map((r) => r.updateId),
                          'OS Patches'
                        )
                      }
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                        missingOsRows.length === 0
                          ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                          : 'bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 disabled:cursor-not-allowed'
                      }`}
                    >
                      {missingOsRows.length === 0 ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : (
                        <HardDriveDownload className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {repoBusy === 'collect'
                          ? 'Downloading…'
                          : missingOsRows.length === 0
                            ? `OS Downloaded (${osRowsCount})`
                            : `Download OS Patches (${missingOsRows.length})`}
                      </span>
                    </button>
                  )}
                  {driverRowsCount > 0 && (
                    <button
                      type="button"
                      disabled={repoBusy !== null || missingDriverRows.length === 0}
                      title={
                        missingDriverRows.length === 0
                          ? 'All required drivers are already in storage.'
                          : 'Check existing files first, then download missing drivers.'
                      }
                      onClick={() =>
                        void runPrecheckedCollect(
                          missingDriverRows.map((r) => r.updateId),
                          'Drivers'
                        )
                      }
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                        missingDriverRows.length === 0
                          ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                          : 'border border-blue-300 bg-blue-50 text-blue-900 hover:bg-blue-100 disabled:opacity-45 disabled:cursor-not-allowed'
                      }`}
                    >
                      {missingDriverRows.length === 0 ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : (
                        <HardDriveDownload className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {repoBusy === 'collect'
                          ? 'Downloading…'
                          : missingDriverRows.length === 0
                            ? `Drivers Downloaded (${driverRowsCount})`
                            : `Download Drivers (${missingDriverRows.length})`}
                      </span>
                    </button>
                  )}
                  {(missingOtherRows.length > 0 || (osRowsCount === 0 && driverRowsCount === 0)) && (
                    <button
                      type="button"
                      disabled={
                        repoBusy !== null ||
                        workspace.requiredPatchManifest.length === 0 ||
                        missingDownloadCount === 0
                      }
                      title={
                        workspace.requiredPatchManifest.length === 0
                          ? 'Scan a device first to populate missing patches.'
                          : missingDownloadCount === 0
                            ? 'All required packages are already in storage.'
                            : 'Check existing files first, then download missing updates.'
                      }
                      onClick={() =>
                        void runPrecheckedCollect(
                          missingOtherRows.length > 0
                            ? missingOtherRows.map((r) => r.updateId)
                            : workspace.requiredPatchManifest.map((r) => r.updateId),
                          'Required Patches'
                        )
                      }
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg whitespace-nowrap ${
                        workspace.requiredPatchManifest.length > 0 && missingDownloadCount === 0
                          ? 'border border-emerald-300 bg-emerald-50 text-emerald-800 cursor-default'
                          : 'border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-45 disabled:cursor-not-allowed'
                      }`}
                    >
                      {workspace.requiredPatchManifest.length > 0 && missingDownloadCount === 0 ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : (
                        <HardDriveDownload className="w-3.5 h-3.5" />
                      )}
                      <span>
                        {repoBusy === 'collect'
                          ? 'Downloading…'
                          : missingOtherRows.length > 0
                            ? `Download Apps/FW (${missingOtherRows.length})`
                            : missingDownloadCount === 0 && workspace.requiredPatchManifest.length > 0
                              ? `All Downloaded (${readyCount})`
                              : 'Collect Required'}
                      </span>
                    </button>
                  )}
                </>
              )}
              {canMutateRepo && (
                <button
                  type="button"
                  disabled={repoBusy !== null}
                  onClick={() => onOpenStageModal('')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
                >
                  <Upload className="w-3.5 h-3.5" />
                  <span>Upload / URL</span>
                </button>
              )}
              <button
                type="button"
                disabled={repoBusy !== null}
                onClick={async () => {
                  setRepoBusy('scan');
                  try {
                    await onScanPatchRepo();
                  } finally {
                    setRepoBusy(null);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{repoBusy === 'scan' ? 'Scanning…' : 'Rescan'}</span>
              </button>
            </div>
          )}
        </div>

        {repoBusy === 'collect' && (
          <PatchDownloadProgressBar
            precheckingExisting={prechecking}
            progress={downloadProgress}
            className="border-t border-blue-200"
          />
        )}

        {/* Collapsible Storage Settings Panel (hidden by default for a clean daily workflow) */}
        {(showStorageSettings || healthError) && (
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
            className="border-t border-slate-200 bg-slate-50/60 p-4 space-y-3"
          >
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
                  Save patches directly on this server&apos;s disk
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
                <div className="font-semibold">Shared Network Folder (SMB / UNC / NFS)</div>
                <div className="text-[11px] text-slate-500">
                  Organize per-update folders on a shared drive
                </div>
              </button>
            </div>

            <div className="flex flex-col sm:flex-row gap-2">
              <input
                type="text"
                disabled={!isAdmin || repoBusy !== null}
                aria-label="Central repository folder path"
                value={repoPathDraft}
                onChange={(e) => setRepoPathDraft(e.target.value)}
                placeholder={
                  repoModeDraft === 'shared'
                    ? '/mnt/patch-share or \\\\FILESERVER\\PatchShare'
                    : './patch-repository or /srv/patchpilot-repo'
                }
                className="flex-1 font-mono text-xs border border-slate-300 rounded-md px-3 py-1.5 text-slate-900 bg-white disabled:bg-slate-100"
              />
              {isAdmin && (
                <button
                  type="submit"
                  disabled={repoBusy !== null || !repoPathDraft.trim()}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>{repoBusy === 'config' ? 'Saving…' : 'Save & Verify'}</span>
                </button>
              )}
            </div>

            {repoModeDraft === 'shared' && (
              <input
                type="text"
                disabled={!isAdmin || repoBusy !== null}
                aria-label="Network share path UNC"
                value={sharedUncDraft}
                onChange={(e) => setSharedUncDraft(e.target.value)}
                placeholder="Optional UNC path for endpoints, e.g. \\\\FILESERVER\\PatchShare"
                className="w-full font-mono text-xs border border-slate-300 rounded-md px-3 py-1.5 text-slate-900 bg-white disabled:bg-slate-100"
              />
            )}

            {healthError && (
              <div className="text-[11px] text-red-700 bg-red-50 border border-red-200 rounded px-2.5 py-1.5">
                {repoConfigError || workspace.patchRepoHealth?.error}
              </div>
            )}

            <div className="border border-slate-200 rounded-lg bg-white overflow-hidden">
              <button
                type="button"
                onClick={() => setShowAdvancedOptions((v) => !v)}
                className="w-full px-3 py-2 flex items-center justify-between text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                <span>Advanced options (folders, offline-only, SHA-256)</span>
                {showAdvancedOptions ? (
                  <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                )}
              </button>

              {showAdvancedOptions && (
                <div className="p-3 border-t border-slate-200 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5 text-xs">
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
                        Per-update folders
                      </span>
                      <span className="text-[10px] text-slate-500">
                        Group files under OS_Patches/, Applications/, etc.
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
                        Prefer local files first
                      </span>
                      <span className="text-[10px] text-slate-500">
                        Avoid duplicate internet downloads across devices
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
                        Local files only
                      </span>
                      <span className="text-[10px] text-slate-500">
                        Pause rollout if installer is not saved here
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
                        Verify SHA-256 hash
                      </span>
                      <span className="text-[10px] text-slate-500">
                        Block tampered or mismatched installers
                      </span>
                    </span>
                  </label>
                </div>
              )}
            </div>
          </form>
        )}
      </div>

      <RequiredPatchesManifestTable
        workspace={workspace}
        uniqueKnownBytes={uniqueKnownBytes}
        canMutateRepo={canMutateRepo}
        repoBusy={repoBusy}
        onCollectSingle={async (updateId) => {
          setRepoBusy('collect');
          try {
            await onCollectRequiredPatches([updateId]);
          } finally {
            setRepoBusy(null);
          }
        }}
        onOpenStageModal={onOpenStageModal}
        onScheduleDeployment={onScheduleDeployment}
      />

      <StagedFilesTable
        stagedPatches={workspace.stagedPatches}
        canMutateRepo={canMutateRepo}
        onDeleteStagedPatch={onDeleteStagedPatch}
      />
    </div>
  );
}
