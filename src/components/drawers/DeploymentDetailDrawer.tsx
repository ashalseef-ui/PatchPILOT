import { CheckCircle2, Play, RefreshCw, RotateCcw, X, XCircle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { translateErrorMessage } from '../../../shared/errorHints.ts';
import type { Deployment } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

export function DeploymentDetailDrawer({
  deployment,
  workspace,
  canOperate,
  onClose,
  onExecute,
  onRebootVerify,
  onRollback,
  onCancel,
}: {
  deployment: Deployment | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onExecute: (deploymentId: string) => Promise<void>;
  onRebootVerify: (deploymentId: string) => Promise<void>;
  onRollback: (deploymentId: string, reason?: string) => Promise<void>;
  onCancel: (deploymentId: string) => Promise<void>;
}) {
  const [rollbackReason, setRollbackReason] = useState<string>('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setRollbackReason('');
  }, [deployment?.id]);

  if (!deployment) return null;
  const update = workspace.updates.find((u) => u.id === deployment.updateId);
  const targets = workspace.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const events = workspace.jobEvents.filter((e) => e.deploymentId === deployment.id);

  const rebootPendingTargets = targets.filter((t) => t.status === 'Reboot Required');
  const failedRetryableTargets = targets.filter((t) => t.status === 'Failed' && t.attempts < 3);
  const canRetryFailed =
    canOperate &&
    !workspace.settings.readOnlyMode &&
    failedRetryableTargets.length > 0 &&
    (deployment.status === 'Failed' || deployment.status === 'Partially Completed');
  const canRollback =
    canOperate &&
    !workspace.settings.readOnlyMode &&
    targets.some(
      (t) =>
        t.status === 'Succeeded' ||
        t.status === 'Failed' ||
        t.status === 'Reboot Required' ||
        t.status === 'Paused'
    ) &&
    deployment.status !== 'Cancelled';

  const canRun = canOperate && (deployment.status === 'Queued' || deployment.status === 'Paused');

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div className="w-full sm:max-w-2xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-base font-semibold text-slate-900 truncate">{deployment.name}</h2>
              <StatusBadge label={deployment.status} />
              <span className="font-mono text-[11px] text-slate-500">
                {deployment.adapterMode}
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {update?.externalId} · Requested by {deployment.requestedByName} ·{' '}
              {formatShortDate(deployment.createdAt)}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close deployment details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
          {deployment.pausedReason && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900">
              <div className="font-semibold">Rollout Status Note</div>
              <p className="mt-1">{deployment.pausedReason}</p>
            </div>
          )}

          {canRetryFailed && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs flex flex-wrap items-center justify-between gap-2.5">
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold text-amber-950">
                  {failedRetryableTargets.length} failed device{failedRetryableTargets.length === 1 ? '' : 's'} can be retried
                </div>
                <p className="text-[11px] text-amber-900">
                  Already succeeded devices are skipped automatically — only failed targets will re-run.
                </p>
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onExecute(deployment.id);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{busy ? 'Retrying…' : 'Retry failed only'}</span>
              </button>
            </div>
          )}

          {rebootPendingTargets.length > 0 && canOperate && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs space-y-2.5">
              <div className="font-semibold text-amber-950">
                Controlled Reboot Required ({rebootPendingTargets.length} target(s) staged, NOT yet
                Compliant)
              </div>
              <p className="text-amber-900">
                A reboot prompt alone is not proof of installation. Trigger controlled reboot and
                run the post-reboot verification scan to confirm active version/build.
              </p>
              <button
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onRebootVerify(deployment.id);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Complete Reboot &amp; Run Verification Scan</span>
              </button>
            </div>
          )}

          {canOperate &&
            (deployment.status === 'Queued' || deployment.status === 'Paused') && (
              <div className="border border-slate-200 rounded-lg p-3.5 bg-slate-50 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-800">
                    Execution Controls ({deployment.adapterMode})
                  </div>
                </div>
                <div className="flex flex-wrap gap-2 items-center">
                  <button
                    disabled={!canRun || busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onExecute(deployment.id);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 whitespace-nowrap"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>{busy ? 'Dispatching...' : 'Run Live Execution'}</span>
                  </button>
                  <button
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onCancel(deployment.id);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-red-300 bg-white text-red-700 hover:bg-red-50 disabled:opacity-45 whitespace-nowrap"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Cancel Job</span>
                  </button>
                </div>
              </div>
            )}

          {canRollback && (
            <div className="border border-slate-200 rounded-lg p-3.5 space-y-2 text-xs">
              <div className="font-semibold text-slate-800">Rollback Controls</div>
              <p className="text-slate-600">{deployment.rollbackPlan}</p>
              <p className="text-[11px] text-slate-500">
                Cancels queued jobs, clears compliance verification timestamps, and attaches any
                verified pre-change backup ref; confirm live package/firmware downgrade on the host
                via connector or console.
              </p>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  value={rollbackReason}
                  onChange={(e) => setRollbackReason(e.target.value)}
                  placeholder="Optional rollback reason..."
                  className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5"
                />
                <button
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onRollback(deployment.id, rollbackReason || undefined);
                      setRollbackReason('');
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-red-300 bg-red-50 text-red-800 font-medium hover:bg-red-100 disabled:opacity-50 whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Rollback Deployment</span>
                </button>
              </div>
            </div>
          )}

          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">
              Target Devices ({targets.length})
            </h3>
            <div className="border border-slate-200 rounded-lg divide-y divide-slate-200">
              {targets.map((t) => {
                const asset = workspace.assets.find((a) => a.id === t.assetId);
                return (
                  <div key={t.id} className="p-3 text-xs space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono font-semibold text-slate-900 truncate">
                          {asset?.hostname ?? t.assetId}
                        </span>
                        <span className="text-slate-500">{asset?.site}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-slate-600 tabular-nums">
                          {t.progressPercent}%
                        </span>
                        <StatusBadge label={t.status} compact />
                      </div>
                    </div>
                    {t.lastError && (() => {
                      const hint = translateErrorMessage(t.lastError);
                      return (
                        <div className="rounded border border-red-200 bg-red-50/70 px-2.5 py-1.5 space-y-0.5 text-[11px]">
                          <div className="font-medium text-red-900">{hint.summary}</div>
                          {hint.matched && (
                            <div className="text-red-800/90">{hint.suggestion}</div>
                          )}
                          <div className="font-mono text-[10px] text-red-700/80 break-words">
                            {t.lastError}
                          </div>
                        </div>
                      );
                    })()}
                    {t.verifiedByScanAt && (
                      <p className="text-emerald-700 text-[11px] flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        <span>
                          Verified by post-install scan at {formatShortDate(t.verifiedByScanAt)}
                        </span>
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">
              Timestamped Job Log ({events.length})
            </h3>
            {events.length === 0 ? (
              <p className="text-xs text-slate-500 border border-slate-200 rounded-lg p-3">
                No execution events recorded yet.
              </p>
            ) : (
              <div className="border border-slate-200 rounded-lg bg-slate-950 text-slate-100 p-3 font-mono text-[11px] space-y-1.5 max-h-60 overflow-y-auto">
                {events.map((ev) => (
                  <div key={ev.id} className="leading-relaxed">
                    <span className="text-slate-400 tabular-nums">
                      [{formatShortDate(ev.timestamp)}]
                    </span>{' '}
                    <span
                      className={
                        ev.level === 'ERROR'
                          ? 'text-red-400'
                          : ev.level === 'WARN'
                            ? 'text-amber-300'
                            : 'text-emerald-300'
                      }
                    >
                      {ev.level}
                    </span>{' '}
                    <span>{ev.message}</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
