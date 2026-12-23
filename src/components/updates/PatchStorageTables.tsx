import { CheckCircle2, Play, Trash2 } from 'lucide-react';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import type { WorkspacePayload } from '../../api.ts';
import { formatShortDate } from '../ui/StatusBadge.tsx';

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
      <div className="px-3.5 py-2.5 border-b border-slate-200 bg-slate-50 flex items-center justify-between gap-2">
        <h3 className="text-xs font-semibold text-slate-900">
          Required Patches ({workspace.requiredPatchManifest.length})
        </h3>
        {uniqueKnownBytes > 0 && (
          <span className="font-mono text-[11px] text-slate-600 tabular-nums">
            {formatByteSize(uniqueKnownBytes)} total
          </span>
        )}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="bg-slate-50/70 border-b border-slate-200 text-slate-600">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">Update</th>
              <th scope="col" className="px-3 py-2 font-medium w-24">Devices</th>
              <th scope="col" className="px-3 py-2 font-medium w-36">File Status</th>
              <th scope="col" className="px-3 py-2 font-medium text-right w-40">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {workspace.requiredPatchManifest.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                  No missing patches queued yet. Scan a device to populate.
                </td>
              </tr>
            ) : (
              workspace.requiredPatchManifest.map((row) => (
                <tr key={row.updateId} className="hover:bg-slate-50">
                  <td className="px-3 py-2.5 align-middle">
                    <div className="font-medium text-slate-900">{row.title}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      <span className="font-mono text-slate-700">{row.externalId}</span>
                      <span aria-hidden="true"> · </span>
                      <span>{row.severity}</span>
                      {row.estimatedSizeBytes && row.estimatedSizeBytes > 0 ? (
                        <>
                          <span aria-hidden="true"> · </span>
                          <span className="font-mono tabular-nums">
                            {formatByteSize(row.estimatedSizeBytes)}
                          </span>
                        </>
                      ) : null}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 align-middle font-mono tabular-nums text-slate-700 whitespace-nowrap">
                    {row.affectedAssets}
                  </td>
                  <td className="px-3 py-2.5 align-middle text-[11px] whitespace-nowrap">
                    {row.stagedFile ? (
                      <span className="inline-flex items-center gap-1 text-emerald-700 font-medium">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                        <span>Ready ({formatByteSize(row.stagedFile.sizeBytes)})</span>
                      </span>
                    ) : (
                      <span className="text-amber-700 font-medium">Not downloaded</span>
                    )}
                  </td>
                  <td className="px-3 py-2.5 align-middle text-right whitespace-nowrap">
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
      <div className="px-3.5 py-2.5 border-b border-slate-200 bg-slate-50">
        <h3 className="text-xs font-semibold text-slate-900">
          Downloaded Files ({stagedPatches.length})
        </h3>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="bg-slate-50/70 border-b border-slate-200 text-slate-600">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">File</th>
              <th scope="col" className="px-3 py-2 font-medium w-28">Update</th>
              <th scope="col" className="px-3 py-2 font-medium w-24">Size</th>
              <th scope="col" className="px-3 py-2 font-medium w-32">Added</th>
              <th scope="col" className="px-3 py-2 font-medium text-right w-24">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {stagedPatches.length === 0 ? (
              <tr>
                <td colSpan={5} className="px-4 py-5 text-center text-slate-500">
                  No files downloaded yet.
                </td>
              </tr>
            ) : (
              stagedPatches.map((file) => (
                <tr key={file.id} className="hover:bg-slate-50">
                  <td className="px-3 py-2.5 font-mono text-slate-900 truncate max-w-xs">
                    {file.filename}
                  </td>
                  <td className="px-3 py-2.5 font-mono text-slate-600 whitespace-nowrap">
                    {file.externalId || 'Unlinked'}
                  </td>
                  <td className="px-3 py-2.5 font-mono tabular-nums text-slate-700 whitespace-nowrap">
                    {formatByteSize(file.sizeBytes)}
                  </td>
                  <td className="px-3 py-2.5 text-[11px] text-slate-500 tabular-nums whitespace-nowrap">
                    {formatShortDate(file.stagedAt)}
                  </td>
                  <td className="px-3 py-2.5 text-right whitespace-nowrap">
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
