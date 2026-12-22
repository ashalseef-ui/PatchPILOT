import type { WorkspacePayload } from '../../api.ts';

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
  return `Prior ring failure gate: ${failures
    .slice(0, 4)
    .map((f) => `${f.hostname} in ${f.ringName} (${f.status})`)
    .join(', ')}${failures.length > 4 ? ` (+${failures.length - 4} more)` : ''}. Remediate prior ring first.`;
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
  onClose: () => void;
  onSubmit: () => Promise<void>;
}) {
  const priorRingBlockedReason = computePriorRingBlockedReason(
    workspace,
    schedUpdateId,
    schedRingId
  );
  const staged = workspace.stagedPatches.find((s) => s.updateId === schedUpdateId && s.verified);

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl">
        <h3 className="text-base font-semibold text-slate-900">Schedule Deployment Wave</h3>
        <div className="space-y-3 text-xs">
          <div>
            <label className="block font-medium text-slate-700 mb-1">Update / Firmware</label>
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
                <div className="mt-2 rounded border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900 space-y-0.5">
                  <div className="font-semibold">
                    Staged in Central Local Repository ({staged.filename})
                  </div>
                  <div className="font-mono text-[11px] text-emerald-800">
                    SHA-256 {staged.sha256.slice(0, 16)}… · Devices pull from central cache instead
                    of downloading individually over WAN
                  </div>
                </div>
              ) : (
                <div className="mt-2 rounded border border-slate-200 bg-slate-50 px-3 py-2 text-slate-700 space-y-0.5">
                  <div className="font-medium">
                    Not yet staged in{' '}
                    <span className="font-mono">{workspace.resolvedPatchRepoPath}</span>
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Stage the installer under Patches → Storage &amp; Sources to avoid per-device
                    downloads.
                  </div>
                </div>
              ))}
          </div>
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="block font-medium text-slate-700">Target Ring</label>
              <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                {workspace.assets.filter((a) => a.ringId === schedRingId).length} target asset(s)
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
                    {r.order}. {r.name} Ring ({count} asset{count === 1 ? '' : 's'})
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

          <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-2.5 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-medium text-slate-800">Automated Rollback &amp; Snapshot</span>
              <span className="text-[10px] uppercase font-mono tracking-wider font-semibold text-emerald-700 bg-emerald-50 px-1.5 py-0.5 rounded border border-emerald-200">
                Active
              </span>
            </div>
            <p className="text-[11px] text-slate-500">
              Takes pre-update state snapshots and executes automatic package uninstallation if
              verification fails or exceeds failure threshold.
            </p>
            <div>
              <label className="block text-[11px] font-medium text-slate-600 mt-1 mb-0.5">
                Custom Rollback Instructions (Optional)
              </label>
              <input
                type="text"
                value={rollbackPlan}
                onChange={(e) => onRollbackPlanChange(e.target.value)}
                placeholder="Leave empty for standard automated rollback"
                className="w-full text-xs rounded border border-slate-300 px-2 py-1 bg-white"
              />
            </div>
          </div>

          {schedUpdateId && schedRingId && (() => {
            const selRing = workspace.rings.find((r) => r.id === schedRingId);
            const targetCount = workspace.assets.filter((a) => a.ringId === schedRingId).length;
            const selUpd = workspace.updates.find((u) => u.id === schedUpdateId);
            return (
              <div className="rounded-lg border border-blue-200 bg-blue-50/60 px-3 py-2 text-[11px] text-blue-950 space-y-0.5">
                <div className="font-semibold">Summary before queuing</div>
                <div>
                  1 update ({selUpd?.externalId || 'selected'}) →{' '}
                  <strong>{targetCount} device{targetCount === 1 ? '' : 's'}</strong> in{' '}
                  {selRing?.name || 'selected'} ring
                  {staged ? ' · Ready in local storage' : ' · Installer not staged locally yet'}
                  {' · '}Auto-rollback active
                </div>
              </div>
            );
          })()}
        </div>

        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="px-3.5 py-2 text-xs rounded-lg border border-slate-300 text-slate-700"
          >
            Cancel
          </button>
          <button
            disabled={busy || !schedUpdateId || Boolean(priorRingBlockedReason)}
            onClick={onSubmit}
            className="px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
          >
            Queue Deployment Wave
          </button>
        </div>
      </div>
    </div>
  );
}
