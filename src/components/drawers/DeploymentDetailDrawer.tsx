import { CheckCircle2, Clock, Play, RefreshCw, RotateCcw, ShieldCheck, X, XCircle } from 'lucide-react';
import { useEffect, useState } from 'react';
import { analyzeRolloutFailures, translateErrorMessage } from '../../../shared/errorHints.ts';
import type { Deployment } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

export function DeploymentDetailDrawer({
  deployment,
  workspace,
  canOperate,
  onClose,
  onExecute,
  onRebootVerify,
  onRebootOrchestrate,
  onRollback,
  onCancel,
  onRefresh,
  onNotify,
}: {
  deployment: Deployment | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onExecute: (deploymentId: string, options?: { targetAssetIds?: string[] }) => Promise<void>;
  onRebootVerify: (deploymentId: string) => Promise<void>;
  onRebootOrchestrate?: (
    deploymentId: string,
    options: {
      strategy: 'Staggered' | 'Immediate' | 'VerifyOnly';
      delaySeconds?: number;
      batchSize?: number;
      overrideSuppress?: boolean;
    }
  ) => Promise<void>;
  onRollback: (
    deploymentId: string,
    reason?: string,
    options?: { targetAssetIds?: string[]; recordOnly?: boolean }
  ) => Promise<void>;
  onCancel: (deploymentId: string) => Promise<void>;
  onRefresh?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [rollbackReason, setRollbackReason] = useState<string>('');
  const [recordOnly, setRecordOnly] = useState<boolean>(false);
  const [showMoreRollback, setShowMoreRollback] = useState<boolean>(false);
  const [showJobLog, setShowJobLog] = useState<boolean>(false);
  const [rebootStrategy, setRebootStrategy] = useState<'Staggered' | 'Immediate' | 'VerifyOnly'>(
    workspace.settings.postPatchRebootMode === 'Auto Staggered' ? 'Staggered' : 'Staggered'
  );
  const [rebootDelaySec, setRebootDelaySec] = useState<number>(15);
  const [rebootBatchSize, setRebootBatchSize] = useState<number>(2);
  const [overrideSuppress, setOverrideSuppress] = useState<boolean>(false);
  const [busy, setBusy] = useState(false);
  const [preflight, setPreflight] = useState<{
    requiresCredentialReentry: boolean;
    targets: Array<{
      assetId: string;
      hostname: string;
      state: 'online' | 'offline' | 'unsupported';
      reason: string | null;
      macAddress: string | null;
      canWol: boolean;
    }>;
  } | null>(null);

  useEffect(() => {
    setRollbackReason('');
    setRecordOnly(false);
    setShowMoreRollback(false);
    setShowJobLog(false);
    setBusy(false);
    setPreflight(null);
    if (!deployment?.id) return;
    let active = true;
    api
      .preflightDeploymentTargets(deployment.id)
      .then((res) => {
        if (active) setPreflight(res);
      })
      .catch(() => {
        if (active) setPreflight(null);
      });
    return () => {
      active = false;
    };
  }, [deployment?.id]);

  useDialogA11y(Boolean(deployment), onClose);

  if (!deployment) return null;
  const update = workspace.updates.find((u) => u.id === deployment.updateId);
  const targets = workspace.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const events = workspace.jobEvents.filter((e) => e.deploymentId === deployment.id);
  const failureAnalysis = analyzeRolloutFailures(targets);
  const execSummary = deployment.executionSummary;
  const rootCauseText = execSummary?.rootCauseSummary ?? failureAnalysis?.summary ?? null;

  const rebootPendingTargets = targets.filter((t) => t.status === 'Reboot Required');
  const isExecFailedTarget = (t: (typeof targets)[number]) =>
    t.status === 'Failed' && (!t.failureType || t.failureType === 'Exec Failed');
  const execFailedRetryableTargets = targets.filter(
    (t) => isExecFailedTarget(t) && t.attempts < 3
  );
  const authOrSafetyFailedCount = targets.filter(
    (t) => t.failureType === 'Auth Failed' || t.failureType === 'Safety Failed'
  ).length;
  const canRetryFailed =
    canOperate &&
    execFailedRetryableTargets.length > 0 &&
    (deployment.status === 'Failed' || deployment.status === 'Partially Completed' || deployment.status === 'Paused');
  const canRollback =
    canOperate &&
    targets.some(
      (t) =>
        t.status === 'Succeeded' ||
        isExecFailedTarget(t) ||
        t.status === 'Reboot Required' ||
        t.status === 'Paused' ||
        t.status === 'Rolled Back'
    ) &&
    deployment.status !== 'Cancelled' &&
    deployment.status !== 'Running';

  const canRun = canOperate && (deployment.status === 'Queued' || deployment.status === 'Paused');

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="deployment-drawer-title"
        className="w-full sm:max-w-2xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl"
      >
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 id="deployment-drawer-title" className="text-base font-semibold text-slate-900 truncate">{deployment.name}</h2>
              <StatusBadge label={deployment.status} />
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {update?.externalId} · Requested by {deployment.requestedByName} ·{' '}
              {formatShortDate(deployment.createdAt)}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close deployment details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
          {deployment.status === 'Unsaved' && (
            <div role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3.5 text-xs text-red-950 flex flex-wrap items-center justify-between gap-2.5">
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold">Result held as Unsaved</div>
                <p className="text-[11px] text-red-900">
                  {deployment.unsavedError || 'Device changes finished, but saving the job record failed.'} Retrying the save will never re-run device changes.
                </p>
              </div>
              {canOperate && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await api.retrySaveDeployment(deployment.id);
                      await onRefresh?.();
                      onNotify?.(`Saved deployment result for "${deployment.name}".`);
                    } catch (err) {
                      onNotify?.(err instanceof Error ? err.message : 'Retry save failed.', true);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="px-3 py-1.5 rounded bg-red-700 text-white font-medium hover:bg-red-800 disabled:opacity-50 whitespace-nowrap"
                >
                  Retry Save
                </button>
              )}
            </div>
          )}

          {(deployment.requiresCredentialReentry || preflight?.requiresCredentialReentry) && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs text-amber-950">
              <div className="font-semibold">One-time login required after restart</div>
              <p className="mt-1 text-[11px]">
                This deployment previously used a one-time login that is not stored across server restarts. Enter credentials again before retrying.
              </p>
            </div>
          )}

          {preflight && preflight.targets.some((pt) => pt.state !== 'online') && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">Pre-check: transport &amp; reachability</span>
                {canOperate && preflight.targets.some((pt) => pt.state === 'offline' && pt.canWol) && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        const wolIds = preflight.targets
                          .filter((pt) => pt.state === 'offline' && pt.canWol)
                          .map((pt) => pt.assetId);
                        const res = await api.wakeDeploymentTargets(deployment.id, wolIds);
                        await onRefresh?.();
                        const okCount = res.results.filter((r) => r.success).length;
                        onNotify?.(`Sent Wake-on-LAN to ${okCount}/${res.results.length} offline device(s) (waiting up to 3 min).`);
                      } catch (err) {
                        onNotify?.(err instanceof Error ? err.message : 'Wake-on-LAN failed.', true);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="px-2.5 py-1 rounded bg-blue-700 text-white text-[11px] font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                  >
                    Wake-on-LAN (3 min wait)
                  </button>
                )}
              </div>
              <div className="space-y-1 text-[11px] text-slate-700">
                {preflight.targets
                  .filter((pt) => pt.state !== 'online')
                  .map((pt) => (
                    <div key={pt.assetId} className="flex items-center justify-between gap-2">
                      <span className="font-mono font-medium">{pt.hostname}</span>
                      <span className={pt.state === 'unsupported' ? 'text-red-700' : 'text-amber-800'}>
                        {pt.state === 'unsupported' ? 'Not supported' : 'Offline'} — {pt.reason}
                      </span>
                    </div>
                  ))}
              </div>
            </div>
          )}

          {deployment.pausedReason && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900">
              <div className="font-semibold">Rollout Status Note</div>
              <p className="mt-1">{deployment.pausedReason}</p>
            </div>
          )}

          {(execSummary?.autoRollbackTriggered || rootCauseText) && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-1.5">
              {execSummary?.autoRollbackTriggered && (
                <div className="font-semibold text-red-800">
                  Automatic rollback triggered for updated targets
                </div>
              )}
              {rootCauseText && (
                <div className="space-y-0.5">
                  <div className="font-semibold text-slate-900">
                    Root-Cause Pattern: {failureAnalysis?.category ? `${failureAnalysis.category}` : 'Summary'}
                  </div>
                  <p className="text-slate-700">{rootCauseText}</p>
                  {failureAnalysis?.suggestedAction && (
                    <p className="text-[11px] text-slate-600">{failureAnalysis.suggestedAction}</p>
                  )}
                </div>
              )}
            </div>
          )}

          {authOrSafetyFailedCount > 0 && (
            <div className="rounded-lg border border-red-200 bg-red-50/80 p-3 text-xs text-red-950">
              <div className="font-semibold">No auto-retry after Auth Failed or Safety Failed</div>
              <p className="mt-0.5 text-[11px] text-red-900">
                {authOrSafetyFailedCount} device{authOrSafetyFailedCount === 1 ? '' : 's'} hit a login lockout limit or safety pre-check blocker. Fix credentials or device blockers before scheduling a new run.
              </p>
            </div>
          )}

          {canRetryFailed && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs flex flex-wrap items-center justify-between gap-2.5">
              <div className="space-y-0.5 min-w-0">
                <div className="font-semibold text-amber-950">
                  {execFailedRetryableTargets.length} Exec Failed device{execFailedRetryableTargets.length === 1 ? '' : 's'} can be retried
                </div>
                <p className="text-[11px] text-amber-900">
                  Already succeeded, Auth Failed, Safety Failed, and excluded devices are skipped automatically.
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
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-semibold text-amber-950">
                  Controlled Reboot Required ({rebootPendingTargets.length} target(s) staged, NOT yet Compliant)
                </div>
                {workspace.settings.postPatchRebootMode === 'Suppress' && (
                  <span className="text-[11px] font-medium text-amber-900">Policy: Reboots Suppressed</span>
                )}
              </div>
              <p className="text-amber-900">
                Choose staggered batches, an immediate restart, or verify endpoints that have already rebooted.
              </p>
              {onRebootOrchestrate && (
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <select
                    aria-label="Reboot orchestration strategy"
                    value={rebootStrategy}
                    onChange={(e) =>
                      setRebootStrategy(e.target.value as 'Staggered' | 'Immediate' | 'VerifyOnly')
                    }
                    className="rounded border border-amber-300 bg-white px-2.5 py-1.5 text-slate-800"
                  >
                    <option value="Staggered">Staggered Waves + Verify</option>
                    <option value="Immediate">Immediate Reboot + Verify</option>
                    <option value="VerifyOnly">Verify Already Rebooted</option>
                  </select>
                  {rebootStrategy !== 'VerifyOnly' && (
                    <select
                      aria-label="Reboot grace delay"
                      value={rebootDelaySec}
                      onChange={(e) => setRebootDelaySec(Number(e.target.value))}
                      className="rounded border border-amber-300 bg-white px-2.5 py-1.5 text-slate-800 font-mono"
                    >
                      <option value={15}>Delay: 15s grace</option>
                      <option value={30}>Delay: 30s grace</option>
                      <option value={60}>Delay: 60s grace</option>
                    </select>
                  )}
                  {rebootStrategy === 'Staggered' && (
                    <select
                      aria-label="Staggered wave batch size"
                      value={rebootBatchSize}
                      onChange={(e) => setRebootBatchSize(Number(e.target.value))}
                      className="rounded border border-amber-300 bg-white px-2.5 py-1.5 text-slate-800 font-mono"
                    >
                      <option value={1}>Wave size: 1 host</option>
                      <option value={2}>Wave size: 2 hosts</option>
                      <option value={4}>Wave size: 4 hosts</option>
                    </select>
                  )}
                </div>
              )}
              {onRebootOrchestrate && workspace.settings.postPatchRebootMode === 'Suppress' && rebootStrategy !== 'VerifyOnly' && (
                <label className="flex items-center gap-2 text-[11px] text-amber-950 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={overrideSuppress}
                    onChange={(e) => setOverrideSuppress(e.target.checked)}
                  />
                  <span>Override global Suppress Reboot policy for this rollout</span>
                </label>
              )}
              <div className="flex flex-wrap items-center gap-2">
                {onRebootOrchestrate ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onRebootOrchestrate(deployment.id, {
                          strategy: rebootStrategy,
                          delaySeconds: rebootDelaySec,
                          batchSize: rebootBatchSize,
                          overrideSuppress,
                        });
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50"
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>
                      {busy
                        ? 'Orchestrating…'
                        : rebootStrategy === 'VerifyOnly'
                          ? 'Verify Reboot & Compliance'
                          : `Run ${rebootStrategy} Reboot & Verify`}
                    </span>
                  </button>
                ) : (
                  <button
                    type="button"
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
                )}
              </div>
            </div>
          )}

          {deployment.rebootOrchestration && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-slate-900">
                  Post-Patch Reboot Orchestration ({deployment.rebootOrchestration.strategy})
                </span>
                <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                  {formatShortDate(deployment.rebootOrchestration.completedAt)}
                </span>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono tabular-nums">
                <span className="text-emerald-700">{deployment.rebootOrchestration.rebootedAndVerifiedCount} verified</span>
                {deployment.rebootOrchestration.triggeredCount > 0 && (
                  <span className="text-blue-700">{deployment.rebootOrchestration.triggeredCount} rebooting</span>
                )}
                {deployment.rebootOrchestration.suppressedCount > 0 && (
                  <span className="text-slate-600">{deployment.rebootOrchestration.suppressedCount} suppressed</span>
                )}
                {deployment.rebootOrchestration.failedCount > 0 && (
                  <span className="text-red-700">{deployment.rebootOrchestration.failedCount} failed</span>
                )}
              </div>
              <div className="border border-slate-200 rounded bg-white divide-y divide-slate-100">
                {deployment.rebootOrchestration.targets.map((rt, idx) => (
                  <div key={`${deployment.rebootOrchestration!.jobId}-${rt.assetId}`} className="p-2 text-[11px] flex items-center justify-between gap-2">
                    <div className="min-w-0">
                      <span className="font-mono font-semibold text-slate-800">{rt.hostname}</span>
                      <span className="text-slate-500 ml-2">
                        Wave {rt.wave ?? Math.floor(idx / Math.max(1, deployment.rebootOrchestration!.batchSize)) + 1} · {rt.detail}
                      </span>
                    </div>
                    <StatusBadge label={rt.status} compact />
                  </div>
                ))}
              </div>
            </div>
          )}

          {canOperate &&
            (deployment.status === 'Queued' || deployment.status === 'Paused') && (
              <div className="border border-slate-200 rounded-lg p-3.5 bg-slate-50 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-800">
                    Actions
                  </div>
                </div>
                <div className="flex flex-wrap gap-2 items-center">
                  <button
                    type="button"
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
                    type="button"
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

          {deployment.executionSummary && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-3.5 h-3.5 text-blue-700" />
                  <span className="font-semibold text-slate-900">
                    Install Verification Report
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[10px] text-slate-500">
                    {Math.max(1, Math.round(deployment.executionSummary.timeoutPerDeviceMs / 60_000))}m timeout cap
                  </span>
                  <StatusBadge label={deployment.executionSummary.overallStatus} compact />
                </div>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono tabular-nums text-slate-700">
                <span className="text-emerald-700">
                  {deployment.executionSummary.succeededCount} verified
                </span>
                {deployment.executionSummary.rebootRequiredCount > 0 && (
                  <span className="text-amber-700">
                    {deployment.executionSummary.rebootRequiredCount} reboot req
                  </span>
                )}
                {deployment.executionSummary.deferredCount > 0 && (
                  <span className="text-amber-700 font-semibold inline-flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    {deployment.executionSummary.deferredCount} deferred (auto-retry in 3m)
                  </span>
                )}
                {deployment.executionSummary.retriedCount > 0 && (
                  <span className="text-blue-700">
                    {deployment.executionSummary.retriedCount} auto-retried
                  </span>
                )}
                {deployment.executionSummary.skippedCount > 0 && (
                  <span className="text-slate-600">
                    {deployment.executionSummary.skippedCount} skipped
                  </span>
                )}
                {(deployment.executionSummary.skippedExcludedCount ?? 0) > 0 && (
                  <span className="text-slate-600">
                    {deployment.executionSummary.skippedExcludedCount} skipped (excluded)
                  </span>
                )}
                {(deployment.executionSummary.unverifiedCount ?? 0) > 0 && (
                  <span className="text-amber-700">
                    {deployment.executionSummary.unverifiedCount} unverified
                  </span>
                )}
                {(deployment.executionSummary.notExecutedCount ?? 0) > 0 && (
                  <span className="text-slate-600">
                    {deployment.executionSummary.notExecutedCount} not executed
                  </span>
                )}
                {(deployment.executionSummary.authFailedCount ?? 0) > 0 && (
                  <span className="text-red-700 font-semibold">
                    {deployment.executionSummary.authFailedCount} Auth Failed
                  </span>
                )}
                {(deployment.executionSummary.safetyFailedCount ?? 0) > 0 && (
                  <span className="text-red-700 font-semibold">
                    {deployment.executionSummary.safetyFailedCount} Safety Failed
                  </span>
                )}
                {(deployment.executionSummary.execFailedCount ?? 0) > 0 && (
                  <span className="text-red-700 font-semibold">
                    {deployment.executionSummary.execFailedCount} Exec Failed
                  </span>
                )}
                {(deployment.executionSummary.wakeTimeoutCount ?? 0) > 0 && (
                  <span className="text-red-700 font-semibold">
                    {deployment.executionSummary.wakeTimeoutCount} Failed: Wake timeout
                  </span>
                )}
                {deployment.executionSummary.failedCount > 0 && (
                  <span className="text-red-700 font-semibold">
                    {deployment.executionSummary.failedCount} failed total
                  </span>
                )}
              </div>
              <div className="border border-slate-200 rounded bg-white divide-y divide-slate-100">
                {deployment.executionSummary.targets.map((et) => (
                  <div key={`${deployment.executionSummary!.jobId}-${et.assetId}`} className="p-2.5 text-[11px] space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-800 truncate">
                        {et.hostname}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="font-mono text-[10px] text-slate-500 tabular-nums">
                          {et.durationMs >= 1000
                            ? `${(et.durationMs / 1000).toFixed(1)}s`
                            : `${et.durationMs}ms`}
                          {et.attemptsMade > 1 ? ` · ${et.attemptsMade} tries` : ''}
                        </span>
                        <StatusBadge
                          label={
                            et.skippedExcluded
                              ? 'Skipped (Excluded)'
                              : et.failureType === 'Wake Timeout'
                                ? 'Failed: Wake timeout'
                                : et.failureType || et.status
                          }
                          compact
                        />
                      </div>
                    </div>
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-[10px] text-slate-600">
                      {et.verifiedInstalled && (
                        <span className="text-emerald-700 font-medium">Post-install verified</span>
                      )}
                      {et.retriedTransientError && (
                        <span className="text-blue-700">Retried once on transient error</span>
                      )}
                      {et.safetyCheck && (
                        <>
                          <span className={et.safetyCheck.safe ? 'text-emerald-700' : 'text-amber-800'}>
                            Pre-check: {et.safetyCheck.safe ? 'Clear' : et.safetyCheck.reason || 'Blocked'}
                          </span>
                          {et.safetyCheck.restorePointStatus && et.safetyCheck.restorePointStatus !== 'Skipped' && (
                            <span className="text-slate-700">
                              Restore Point: {et.safetyCheck.restorePointStatus}
                            </span>
                          )}
                          {et.safetyCheck.bitlockerSuspended && (
                            <span className="text-blue-700 font-medium">
                              BitLocker suspended (1 reboot)
                            </span>
                          )}
                        </>
                      )}
                      {et.deferredRetryScheduledAt && (
                        <span className="text-amber-800 font-medium">
                          Auto-retry at {formatShortDate(et.deferredRetryScheduledAt)}
                        </span>
                      )}
                      {et.deferredRetryAttempted && !et.verifiedInstalled && (
                        <span className="text-slate-600">3m background retry already attempted</span>
                      )}
                    </div>
                    {et.error && (
                      <div className="text-[10px] text-red-700 break-words">{et.error}</div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {deployment.rollbackSummary && (
            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <RotateCcw className="w-3.5 h-3.5 text-slate-700" />
                  <span className="font-semibold text-slate-900">
                    Rollback Verification Report
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge label={deployment.rollbackSummary.overallStatus} compact />
                </div>
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-mono tabular-nums text-slate-700">
                <span className="text-emerald-700">
                  {deployment.rollbackSummary.revertedCount} reverted
                </span>
                {deployment.rollbackSummary.rebootRequiredCount > 0 && (
                  <span className="text-amber-700">
                    {deployment.rollbackSummary.rebootRequiredCount} reboot req
                  </span>
                )}
                {deployment.rollbackSummary.queuedCount > 0 && (
                  <span className="text-blue-700">
                    {deployment.rollbackSummary.queuedCount} queued
                  </span>
                )}
                {deployment.rollbackSummary.cancelledCount > 0 && (
                  <span className="text-slate-600">
                    {deployment.rollbackSummary.cancelledCount} cancelled
                  </span>
                )}
                {deployment.rollbackSummary.failedCount > 0 && (
                  <span className="text-red-700 font-semibold">
                    {deployment.rollbackSummary.failedCount} failed
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-600">
                Initiated by <span className="font-medium text-slate-800">{deployment.rollbackSummary.initiatedByName}</span>{' '}
                at {formatShortDate(deployment.rollbackSummary.initiatedAt)} · {deployment.rollbackSummary.reason}
              </p>
              <div className="border border-slate-200 rounded bg-white divide-y divide-slate-100">
                {deployment.rollbackSummary.targets.map((rt) => (
                  <div key={`${deployment.rollbackSummary!.jobId}-${rt.assetId}`} className="p-2.5 text-[11px] space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-800 truncate">
                        {rt.hostname}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="text-[10px] text-slate-500">
                          {rt.verifiedReverted
                            ? 'Verified'
                            : rt.mode === 'connector-queued'
                              ? 'Awaiting connector'
                              : rt.mode === 'control-plane-only'
                                ? 'Record only'
                                : 'Pending'}
                        </span>
                        <StatusBadge label={rt.status} compact />
                      </div>
                    </div>
                    {rt.error && (
                      <div className="text-[10px] text-red-700 break-words">{rt.error}</div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {canRollback && (
            <div className="border border-slate-200 rounded-lg p-3.5 space-y-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <div className="font-semibold text-slate-800">Rollback</div>
                <button
                  type="button"
                  aria-expanded={showMoreRollback}
                  onClick={() => setShowMoreRollback((v) => !v)}
                  className="text-[11px] font-medium text-slate-500 hover:text-slate-800"
                >
                  {showMoreRollback ? 'Hide options' : 'More options'}
                </button>
              </div>
              {showMoreRollback && (
                <label className="flex items-center gap-2 text-[11px] text-slate-600 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={recordOnly}
                    onChange={(e) => setRecordOnly(e.target.checked)}
                    className="rounded border-slate-300"
                  />
                  <span>Record rollback only (skip uninstall command)</span>
                </label>
              )}
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  aria-label="Optional rollback reason"
                  value={rollbackReason}
                  onChange={(e) => setRollbackReason(e.target.value)}
                  placeholder="Optional reason..."
                  className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5"
                />
                <button
                  type="button"
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onRollback(deployment.id, rollbackReason || undefined, {
                        recordOnly,
                      });
                      setRollbackReason('');
                      setRecordOnly(false);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-red-300 bg-red-50 text-red-800 font-medium hover:bg-red-100 disabled:opacity-50 whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>{busy ? 'Rolling back…' : recordOnly ? 'Record Rollback' : 'Rollback Deployment'}</span>
                </button>
              </div>
            </div>
          )}

          <section>
            <h3 className="text-xs font-semibold text-slate-700 mb-2">
              Target devices ({targets.length})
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
                      <div className="flex items-center gap-2 shrink-0">
                        <span className="font-mono text-[11px] text-slate-600 tabular-nums">
                          {t.progressPercent}%
                        </span>
                        <StatusBadge
                          label={
                            t.skippedExcluded
                              ? 'Skipped (Excluded)'
                              : t.failureType === 'Wake Timeout'
                                ? 'Failed: Wake timeout'
                                : t.failureType || t.status
                          }
                          compact
                        />
                        {canOperate &&
                          targets.length > 1 &&
                          deployment.status !== 'Cancelled' &&
                          deployment.status !== 'Running' &&
                          (t.status === 'Queued' ||
                            t.status === 'Paused' ||
                            isExecFailedTarget(t) ||
                            (t.status === 'Skipped' && !t.skippedExcluded && t.failureType !== 'Safety Failed')) && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                try {
                                  await onExecute(deployment.id, { targetAssetIds: [t.assetId] });
                                } finally {
                                  setBusy(false);
                                }
                              }}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-blue-200 bg-blue-50 text-[10px] font-medium text-blue-800 hover:bg-blue-100 disabled:opacity-50"
                            >
                              {isExecFailedTarget(t) || t.status === 'Skipped' ? (
                                <RefreshCw className="w-2.5 h-2.5" />
                              ) : (
                                <Play className="w-2.5 h-2.5" />
                              )}
                              <span>{isExecFailedTarget(t) || t.status === 'Skipped' ? 'Retry' : 'Install'}</span>
                            </button>
                          )}
                        {canRollback &&
                          targets.length > 1 &&
                          (t.status === 'Succeeded' ||
                            isExecFailedTarget(t) ||
                            t.status === 'Reboot Required' ||
                            t.status === 'Paused') && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={async () => {
                                setBusy(true);
                                try {
                                  await onRollback(
                                    deployment.id,
                                    rollbackReason || `Selective rollback of ${asset?.hostname ?? t.assetId}`,
                                    { targetAssetIds: [t.assetId], recordOnly }
                                  );
                                } finally {
                                  setBusy(false);
                                }
                              }}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-red-200 bg-red-50 text-[10px] font-medium text-red-800 hover:bg-red-100 disabled:opacity-50"
                            >
                              <RotateCcw className="w-2.5 h-2.5" />
                              <span>Revert</span>
                            </button>
                          )}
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
            <button
              type="button"
              aria-expanded={showJobLog}
              onClick={() => setShowJobLog((v) => !v)}
              className="text-xs font-medium text-slate-600 hover:text-slate-900"
            >
              {showJobLog ? 'Hide job log' : `Show job log (${events.length})`}
            </button>
            {showJobLog && (
              <div className="mt-2">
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
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
