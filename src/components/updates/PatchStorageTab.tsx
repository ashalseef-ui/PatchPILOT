import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FolderOpen,
  HardDriveDownload,
  RefreshCw,
  Trash2,
  Upload,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import type { WorkspacePayload } from '../../api.ts';
import { formatShortDate, StatusBadge } from '../StatusBadge.tsx';

export function formatRepoBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function PatchStorageTab({
  workspace,
  canOperate,
  isAdmin,
  isReadOnly,
  repoBusy,
  setRepoBusy,
  onSavePatchRepoConfig,
  onScanPatchRepo,
  onCollectRequiredPatches,
  onOpenStageModal,
  onDeleteStagedPatch,
  onOpenUpdateSources,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  isAdmin: boolean;
  isReadOnly: boolean;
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
  onCollectRequiredPatches: (updateIds?: string[]) => Promise<void>;
  onOpenStageModal: (preselectedUpdateId?: string) => void;
  onDeleteStagedPatch: (id: string) => Promise<void>;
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
  const [showAdvancedOptions, setShowAdvancedOptions] = useState(false);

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

  return (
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
              {onOpenUpdateSources && (
                <>
                  {' '}
                  <button
                    type="button"
                    onClick={onOpenUpdateSources}
                    className="font-medium text-blue-700 hover:underline"
                  >
                    Manage Update Sources &amp; Firewall Allowlist →
                  </button>
                </>
              )}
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
                {formatRepoBytes(workspace.patchRepoHealth.totalBytes)}
                {workspace.patchRepoHealth.freeBytes !== null
                  ? ` · ${formatRepoBytes(workspace.patchRepoHealth.freeBytes)} free`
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

          <div className="border border-slate-200 rounded-lg overflow-hidden">
            <button
              type="button"
              onClick={() => setShowAdvancedOptions((v) => !v)}
              className="w-full px-3 py-2 bg-slate-50/70 flex items-center justify-between text-xs font-medium text-slate-700 hover:bg-slate-50"
            >
              <span>Advanced repository options</span>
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
                      Organize into per-update folders
                    </span>
                    <span className="text-[10px] text-slate-500">
                      OS_Patches/&lt;ID&gt;/, Application_Updates/&lt;ID&gt;/, etc.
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
            )}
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
                  onClick={() => onOpenStageModal('')}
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
              Windows KBs, drivers, firmware, and third-party installers required across managed
              endpoints (Linux packages skipped during auto-download).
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
                            {row.stagedFile.sourceType} · SHA-256{' '}
                            {row.stagedFile.sha256.slice(0, 12)}… ·{' '}
                            {formatRepoBytes(row.stagedFile.sizeBytes)}
                          </div>
                        </div>
                      ) : (
                        <div className="space-y-0.5">
                          <span className="text-amber-800 font-medium block">
                            Awaiting local package
                          </span>
                          {row.downloadUrl && (
                            <span className="text-[11px] text-blue-700 block">
                              Vendor HTTPS URL saved
                            </span>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="px-3 py-2.5 align-top text-right">
                      {canMutateRepo ? (
                        <div className="inline-flex items-center justify-end gap-1.5">
                          {!row.stagedFile && (
                            <button
                              disabled={repoBusy !== null}
                              onClick={async () => {
                                setRepoBusy('collect');
                                try {
                                  await onCollectRequiredPatches([row.updateId]);
                                } finally {
                                  setRepoBusy(null);
                                }
                              }}
                              className="px-2.5 py-1 rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 font-medium disabled:opacity-50"
                            >
                              Download
                            </button>
                          )}
                          <button
                            onClick={() => onOpenStageModal(row.updateId)}
                            className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 font-medium"
                          >
                            {row.stagedFile ? 'Replace' : 'Stage'}
                          </button>
                        </div>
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
                      {formatRepoBytes(file.sizeBytes)}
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
  );
}
