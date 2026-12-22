import { ChevronDown, ChevronUp, HardDriveDownload } from 'lucide-react';
import { useState } from 'react';
import { findMatchingStagedPatch, formatByteSize } from '../../../shared/patchRepoUtils.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { usePatchDownloadProgress } from '../../hooks/usePatchDownloadProgress.ts';
import { PatchDownloadProgressBar } from '../updates/PatchDownloadProgressBar.tsx';

function computePriorRingBlockedReason(
  workspace: WorkspacePayload,
  schedUpdateId: string,
  schedRingId: string
): string | null {
  const schedRing = workspace.rings.find((r) => r.id === schedRingId);
  if (!schedUpdateId || !schedRing) return null;

  const earlierRings = workspace.rings
    .filter((r) => r.order < schedRing.order)
    .sort((a, b) => a.order - b.order);
  const failures: Array<{ hostname: string; ringName: string; status: string }> = [];
  const seen = new Set<string>();

  for (const pr of earlierRings) {
    const priorDeps = new Set(
      workspace.deployments
        .filter((d) => d.updateId === schedUpdateId && d.ringId === pr.id)
        .map((d) => d.id)
    );
    for (const a of workspace.assets.filter((x) => x.ringId === pr.id)) {
      if (seen.has(a.id)) continue;
      const au = workspace.assetUpdates.find(
        (x) => x.assetId === a.id && x.updateId === schedUpdateId
      );
      if (
        au &&
        (au.status === 'Failed' || au.status === 'Rolled back' || au.status === 'Verification pending')
      ) {
        seen.add(a.id);
        failures.push({ hostname: a.hostname, ringName: pr.name, status: au.status });
        continue;
      }
      if (au?.status !== 'Compliant') {
        const badTarget = workspace.deploymentTargets.find(
          (t) =>
            priorDeps.has(t.deploymentId) &&
            t.assetId === a.id &&
            (t.status === 'Failed' || t.status === 'Rolled Back')
        );
        if (badTarget) {
          seen.add(a.id);
          failures.push({ hostname: a.hostname, ringName: pr.name, status: badTarget.status });
        }
      }
    }
  }

  if (failures.length === 0) return null;
  return `Fix earlier ring failures first: ${failures
    .slice(0, 4)
    .map((f) => `${f.hostname} in ${f.ringName} (${f.status})`)
    .join(', ')}${failures.length > 4 ? ` (+${failures.length - 4} more)` : ''}.`;
}

export function ScheduleDeploymentModal({
  workspace,
  busy,
  schedUpdateId,
  schedRingId,
  rollbackPlan,
  onUpdateChange,
  onRingChange,
  onRollbackPlanChange,
  onDownloadUpdate,
  onClose,
  onSubmit,
}: {
  workspace: WorkspacePayload;
  busy: boolean;
  schedUpdateId: string;
  schedRingId: string;
  rollbackPlan: string;
  onUpdateChange: (id: string) => void;
  onRingChange: (id: string) => void;
  onRollbackPlanChange: (value: string) => void;
  onDownloadUpdate?: (updateId: string) => Promise<void>;
  onClose: () => void;
  onSubmit: () => Promise<void>;
}) {
  const [downloading, setDownloading] = useState(false);
  const [prechecking, setPrechecking] = useState(false);
  const [showNote, setShowNote] = useState(Boolean(rollbackPlan));

  const downloadProgress = usePatchDownloadProgress(downloading && !prechecking);

  const priorRingBlockedReason = computePriorRingBlockedReason(
    workspace,
    schedUpdateId,
    schedRingId
  );
  const selUpd = workspace.updates.find((u) => u.id === schedUpdateId);
  const staged = findMatchingStagedPatch(
    workspace.stagedPatches,
    selUpd ?? { id: schedUpdateId }
  );
  const selRing = workspace.rings.find((r) => r.id === schedRingId);
  const targetCount = workspace.assets.filter((a) => a.ringId === schedRingId).length;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-4 space-y-3.5 shadow-xl">
        <h3 className="text-base font-semibold text-slate-900">Deploy Update</h3>
        <div className="space-y-3 text-xs">
          <div>
            <label className="block font-medium text-slate-700 mb-1">Update</label>
            <select
              value={schedUpdateId}
              onChange={(e) => onUpdateChange(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
            >
              {workspace.updates.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.externalId} — {u.title} ({u.severity})
                </option>
              ))}
            </select>
            {schedUpdateId &&
              (staged ? (
                <div className="mt-2 rounded border border-emerald-200 bg-emerald-50 px-3 py-1.5 text-emerald-900 flex items-center justify-between gap-2">
                  <span className="font-medium truncate">
                    Ready in storage: {staged.filename} ({formatByteSize(staged.sizeBytes)})
                  </span>
                  <span className="font-mono text-[10px] text-emerald-800 shrink-0">SHA-256 verified</span>
                </div>
              ) : (
                <div className="mt-2 rounded border border-amber-200 bg-amber-50 overflow-hidden text-amber-950">
                  <div className="px-3 py-1.5 flex flex-wrap items-center justify-between gap-2">
                    <span>Download to local storage required (online patching is disabled).</span>
                    {onDownloadUpdate && (
                      <button
                        type="button"
                        disabled={downloading || busy}
                        onClick={async () => {
                          setDownloading(true);
                          setPrechecking(true);
                          try {
                            await api.scanPatchRepo();
                            setPrechecking(false);
                            await onDownloadUpdate(schedUpdateId);
                          } finally {
                            setPrechecking(false);
                            setDownloading(false);
                          }
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-700 text-white hover:bg-amber-800 font-medium disabled:opacity-50 whitespace-nowrap"
                      >
                        <HardDriveDownload className="w-3 h-3" />
                        <span>{downloading ? 'Downloading…' : 'Download Now'}</span>
                      </button>
                    )}
                  </div>
                  {downloading && (
                    <PatchDownloadProgressBar
                      precheckingExisting={prechecking}
                      progress={downloadProgress}
                      className="border-t border-amber-200"
                    />
                  )}
                </div>
              ))}
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="block font-medium text-slate-700">Target Ring</label>
              <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                {targetCount} device{targetCount === 1 ? '' : 's'}
              </span>
            </div>
            <select
              value={schedRingId}
              onChange={(e) => onRingChange(e.target.value)}
              className="w-full rounded-lg border border-slate-300 px-2.5 py-2"
            >
              {workspace.rings.map((r) => {
                const count = workspace.assets.filter((a) => a.ringId === r.id).length;
                return (
                  <option key={r.id} value={r.id}>
                    {r.order}. {r.name} ({count} device{count === 1 ? '' : 's'})
                  </option>
                );
              })}
            </select>
          </div>

          {priorRingBlockedReason && (
            <div className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-900">
              {priorRingBlockedReason}
            </div>
          )}

          {schedUpdateId && schedRingId && (
            <div className="rounded-lg border border-blue-200 bg-blue-50/60 px-3 py-2 text-[11px] text-blue-950">
              <strong>{selUpd?.externalId || 'Selected update'}</strong> →{' '}
              <strong>{targetCount} device{targetCount === 1 ? '' : 's'}</strong> in{' '}
              {selRing?.name || 'selected'} ring · Auto-rollback enabled
            </div>
          )}

          <div className="border border-slate-200 rounded-lg overflow-hidden">
            <button
              type="button"
              onClick={() => setShowNote((v) => !v)}
              className="w-full px-3 py-2 bg-slate-50/70 flex items-center justify-between text-[11px] font-medium text-slate-700 hover:bg-slate-50"
            >
              <span>Optional rollback note</span>
              {showNote ? (
                <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
              ) : (
                <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
              )}
            </button>
            {showNote && (
              <div className="p-2.5 border-t border-slate-200">
                <input
                  type="text"
                  value={rollbackPlan}
                  onChange={(e) => onRollbackPlanChange(e.target.value)}
                  placeholder="Leave blank for automatic rollback on failure"
                  className="w-full text-xs rounded border border-slate-300 px-2.5 py-1.5 bg-white"
                />
              </div>
            )}
          </div>
        </div>

        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700"
          >
            Cancel
          </button>
          <button
            disabled={busy || downloading || !schedUpdateId || !staged || Boolean(priorRingBlockedReason)}
            title={
              !staged
                ? 'Download package to local storage first — Deploy does not patch from online.'
                : undefined
            }
            onClick={onSubmit}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 disabled:cursor-not-allowed"
          >
            {busy ? 'Queuing…' : 'Deploy Update'}
          </button>
        </div>
      </div>
    </div>
  );
}
