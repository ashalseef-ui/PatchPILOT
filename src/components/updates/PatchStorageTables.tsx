import { CheckCircle2, Play, Trash2 } from 'lucide-react';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import type { WorkspacePayload } from '../../api.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

export function RequiredPatchesManifestTable({
  workspace,
  uniqueKnownBytes,
  canMutateRepo,
  repoBusy,
  onCollectSingle,
  onOpenStageModal,
  onScheduleDeployment,
}: {
  workspace: WorkspacePayload;
  uniqueKnownBytes: number;
  canMutateRepo: boolean;
  repoBusy: string | null;
  onCollectSingle: (updateId: string) => Promise<void>;
  onOpenStageModal: (updateId: string) => void;
  onScheduleDeployment?: (updateId: string) => void;
}) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
      <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-xs font-semibold text-slate-900">
              Required Patches ({workspace.requiredPatchManifest.length})
            </h3>
            {uniqueKnownBytes > 0 && (
              <span className="font-mono text-[11px] font-medium text-slate-700 bg-white border border-slate-200 rounded px-2 py-0.5 tabular-nums">
                Total Size: {formatByteSize(uniqueKnownBytes)}
              </span>
            )}
          </div>
          <p className="text-[11px] text-slate-500 mt-0.5">
            Merged by UpdateID + RevisionNumber — each unique file is downloaded once and copied to endpoints from storage.
          </p>
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
            <tr>
              <th className="px-3 py-2 font-medium">Update ID &amp; Title</th>
              <th className="px-3 py-2 font-medium">Severity</th>
              <th className="px-3 py-2 font-medium">Devices</th>
              <th className="px-3 py-2 font-medium">Folder</th>
              <th className="px-3 py-2 font-medium">Status</th>
              <th className="px-3 py-2 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {workspace.requiredPatchManifest.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No missing patches queued yet — scan an endpoint to populate automatically.
                </td>
              </tr>
            ) : (
              workspace.requiredPatchManifest.map((row) => (
                <tr key={row.updateId} className="hover:bg-slate-50">
                  <td className="px-3 py-2.5 align-top">
                    <div className="font-mono font-semibold text-slate-900">{row.externalId}</div>
                    <div className="text-slate-700">{row.title}</div>
                    <div className="text-[11px] text-slate-500">
                      {row.updateType ? `${row.updateType} · ` : ''}
                      {row.vendor}
                      {row.sourceUpdateId && (
                        <span
                          title={`Windows Update ID: ${row.sourceUpdateId} (Revision ${row.revisionNumber ?? 0})`}
                          className="font-mono text-slate-400"
                        >
                          {' '}
                          · {row.sourceUpdateId.slice(0, 8)}… · Rev {row.revisionNumber ?? 0}
                        </span>
                      )}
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
                    <div>{row.affectedAssets} endpoint(s)</div>
                    {row.estimatedSizeBytes && row.estimatedSizeBytes > 0 ? (
                      <div
                        title={
                          row.affectedAssets > 1
                            ? `1× ${formatByteSize(row.estimatedSizeBytes)} from repo instead of ${row.affectedAssets}× (${formatByteSize(row.estimatedSizeBytes * row.affectedAssets)}) from internet`
                            : `Package size: ${formatByteSize(row.estimatedSizeBytes)}`
                        }
                        className="text-[10px] text-slate-500 font-normal"
                      >
                        {formatByteSize(row.estimatedSizeBytes)} file
                      </div>
                    ) : null}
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
                          {formatByteSize(row.stagedFile.sizeBytes)}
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
                        {row.stagedFile && onScheduleDeployment ? (
                          <button
                            type="button"
                            onClick={() => onScheduleDeployment(row.updateId)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-blue-700 text-white hover:bg-blue-800 font-medium"
                          >
                            <Play className="w-3 h-3" />
                            <span>Deploy</span>
                          </button>
                        ) : (
                          !row.stagedFile && (
                            <button
                              disabled={repoBusy !== null}
                              onClick={() => void onCollectSingle(row.updateId)}
                              className="px-2.5 py-1 rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 font-medium disabled:opacity-50"
                            >
                              Download
                            </button>
                          )
                        )}
                        <button
                          onClick={() => onOpenStageModal(row.updateId)}
                          className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 font-medium"
                        >
                          {row.stagedFile ? 'Replace' : 'Upload'}
                        </button>
                      </div>
                    ) : (
                      <span className="text-[11px] text-slate-400">View only</span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function StagedFilesTable({
  stagedPatches,
  canMutateRepo,
  onDeleteStagedPatch,
}: {
  stagedPatches: WorkspacePayload['stagedPatches'];
  canMutateRepo: boolean;
  onDeleteStagedPatch: (patchId: string) => void;
}) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
      <div className="px-4 py-2.5 border-b border-slate-200 bg-slate-50">
        <h3 className="text-xs font-semibold text-slate-900">
          Downloaded Files ({stagedPatches.length})
        </h3>
        <p className="text-[11px] text-slate-500">
          SHA-256 verified installers ready for rollout.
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
              <th className="px-3 py-2 font-medium">Source &amp; Added</th>
              <th className="px-3 py-2 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {stagedPatches.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-5 text-center text-slate-500">
                  No files downloaded yet — click Collect Required or Upload / URL above.
                </td>
              </tr>
            ) : (
              stagedPatches.map((file) => (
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
                    {formatByteSize(file.sizeBytes)}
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
                      <span className="text-[11px] text-slate-400">View only</span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
