import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  Square,
  Terminal,
  X,
  XCircle,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { ActivitySnapshot, ActivityStatus, ActivityTask } from '../../../shared/types/index.ts';
import { api } from '../../api.ts';
import {
  formatActivityElapsed,
  getActivityProgressLabel,
  getActivityProgressPct,
} from '../../utils/activityProgress.ts';
import {
  publishActivitySnapshot,
  registerActivityPollBridge,
} from '../../utils/activityStore.ts';

function StatusIcon({ status, className = 'w-3.5 h-3.5 shrink-0' }: { status: ActivityStatus; className?: string }) {
  if (status === 'running') {
    return <Loader2 className={`${className} animate-spin text-blue-600`} />;
  }
  if (status === 'completed') {
    return <CheckCircle2 className={`${className} text-emerald-600`} />;
  }
  if (status === 'warning') {
    return <AlertTriangle className={`${className} text-amber-600`} />;
  }
  return <XCircle className={`${className} text-red-600`} />;
}

function barTone(status: ActivityStatus): string {
  if (status === 'running') {
    return 'border-blue-200 dark:border-blue-500/35 bg-blue-50/90 dark:bg-blue-950/60 text-slate-900 dark:text-slate-100';
  }
  if (status === 'completed') {
    return 'border-emerald-200 dark:border-emerald-500/35 bg-emerald-50/80 dark:bg-emerald-950/55 text-slate-900 dark:text-slate-100';
  }
  if (status === 'warning') {
    return 'border-amber-200 dark:border-amber-500/35 bg-amber-50/90 dark:bg-amber-950/55 text-slate-900 dark:text-slate-100';
  }
  return 'border-red-200 dark:border-red-500/35 bg-red-50/90 dark:bg-red-950/55 text-slate-900 dark:text-slate-100';
}

export function LiveActivityStrip({
  enabled = true,
  onOpenLogs,
}: {
  enabled?: boolean;
  onOpenLogs?: () => void;
}) {
  const [snapshot, setSnapshot] = useState<ActivitySnapshot | null>(null);
  const [userExpandedIds, setUserExpandedIds] = useState<Set<string>>(() => new Set());
  const [userCollapsedIds, setUserCollapsedIds] = useState<Set<string>>(() => new Set());
  const [showTechLog, setShowTechLog] = useState(false);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(() => new Set());
  const [stoppingIds, setStoppingIds] = useState<Set<string>>(() => new Set());
  const [stoppingAll, setStoppingAll] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const mountedRef = useRef(true);

  const hasActive = (snapshot?.active?.length ?? 0) > 0;

  const handleStopTask = async (taskId: string) => {
    setStoppingIds((prev) => new Set(prev).add(taskId));
    try {
      await api.stopActivity(taskId);
      const data = await api.getActivity();
      if (mountedRef.current) {
        setSnapshot(data);
        publishActivitySnapshot(data);
      }
    } catch {
      // Poll will reconcile state
    } finally {
      if (mountedRef.current) {
        setStoppingIds((prev) => {
          const next = new Set(prev);
          next.delete(taskId);
          return next;
        });
      }
    }
  };

  const handleStopAll = async () => {
    setStoppingAll(true);
    try {
      await api.stopAllActivities();
      const data = await api.getActivity();
      if (mountedRef.current) {
        setSnapshot(data);
        publishActivitySnapshot(data);
      }
    } catch {
      // Poll will reconcile state
    } finally {
      if (mountedRef.current) setStoppingAll(false);
    }
  };

  // Poll backend activity endpoint faster while a task is running, quietly when idle
  useEffect(() => {
    mountedRef.current = true;
    if (!enabled) return;

    let timer: number | undefined;
    let inFlight = false;

    const poll = async (ignoreHidden = false) => {
      if (inFlight || (!ignoreHidden && document.visibilityState === 'hidden')) return;
      inFlight = true;
      try {
        const data = await api.getActivity();
        if (!mountedRef.current) return;
        setSnapshot(data);
        publishActivitySnapshot(data);
        // Auto-select any newly started active task
        if (data.active.length > 0) {
          setSelectedTaskId((prev) =>
            prev && data.active.some((t) => t.id === prev) ? prev : data.active[0].id
          );
        }
      } catch {
        // Ignore transient network errors during polling
      } finally {
        inFlight = false;
      }
    };

    registerActivityPollBridge(() => poll(true));
    void poll();
    timer = window.setInterval(() => void poll(), hasActive ? 1000 : 4000);
    return () => {
      mountedRef.current = false;
      registerActivityPollBridge(null);
      if (timer) window.clearInterval(timer);
    };
  }, [enabled, hasActive]);

  // Smooth 1s elapsed timer while a task is running
  useEffect(() => {
    if (!hasActive) return;
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [hasActive]);

  const allTasks = useMemo<ActivityTask[]>(() => {
    if (!snapshot) return [];
    return [...snapshot.active, ...snapshot.recent];
  }, [snapshot]);

  const primaryTask = useMemo<ActivityTask | null>(() => {
    if (!snapshot) return null;
    if (snapshot.active.length > 0) {
      return snapshot.active.find((t) => t.id === selectedTaskId) ?? snapshot.active[0];
    }
    const latestUndismissed = snapshot.recent.find((t) => !dismissedIds.has(t.id));
    if (!latestUndismissed) return null;
    if (selectedTaskId) {
      const sel = snapshot.recent.find((t) => t.id === selectedTaskId && !dismissedIds.has(t.id));
      if (sel) return sel;
    }
    return latestUndismissed;
  }, [snapshot, selectedTaskId, dismissedIds]);

  if (!enabled || !primaryTask) return null;

  const expanded =
    primaryTask.status === 'running'
      ? !userCollapsedIds.has(primaryTask.id)
      : userExpandedIds.has(primaryTask.id);

  const toggleExpanded = () => {
    const tid = primaryTask.id;
    if (expanded) {
      setUserCollapsedIds((prev) => new Set(prev).add(tid));
      setUserExpandedIds((prev) => {
        if (!prev.has(tid)) return prev;
        const next = new Set(prev);
        next.delete(tid);
        return next;
      });
    } else {
      setUserExpandedIds((prev) => new Set(prev).add(tid));
      setUserCollapsedIds((prev) => {
        if (!prev.has(tid)) return prev;
        const next = new Set(prev);
        next.delete(tid);
        return next;
      });
    }
  };

  const progressText = getActivityProgressLabel(primaryTask);
  const progressPct = getActivityProgressPct(primaryTask);

  const elapsed = formatActivityElapsed(primaryTask.startedAt, primaryTask.finishedAt, nowMs);
  const runningCmd =
    primaryTask.status === 'running'
      ? primaryTask.currentCommand ||
        [...primaryTask.steps].reverse().find((s) => s.status === 'running' && s.command)?.command ||
        null
      : null;

  const visibleRecent = (snapshot?.recent ?? []).filter((t) => !dismissedIds.has(t.id)).slice(0, 6);

  return (
    <div
      className={`sticky top-16 z-20 border-b backdrop-blur-sm no-print ${barTone(primaryTask.status)}`}
      role="status"
      aria-live="polite"
    >
      {/* Live activity summary bar */}
      <div className="px-3 lg:px-4 py-1.5 flex items-center justify-between gap-2.5 w-full text-xs">
        <button
          type="button"
          onClick={toggleExpanded}
          className="flex items-center gap-2.5 min-w-0 flex-1 text-left"
        >
          <StatusIcon status={primaryTask.status} className="w-4 h-4 shrink-0" />
          <span className="font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
            {primaryTask.title}
          </span>
          <span className="font-mono text-[11px] text-slate-700 dark:text-slate-300 truncate max-w-[200px] shrink-0">
            {primaryTask.targetLabel}
          </span>
          <span className="hidden sm:inline text-slate-400 dark:text-slate-500">·</span>
          <span className="hidden sm:inline text-slate-700 dark:text-slate-200 truncate flex-1 min-w-0">
            {primaryTask.currentStep}
          </span>
          {(snapshot?.active.length ?? 0) > 1 && (
            <span className="rounded border border-blue-200 dark:border-blue-700 bg-white/80 dark:bg-slate-900/80 px-1.5 py-0.5 text-[10px] font-medium text-blue-800 dark:text-blue-200 whitespace-nowrap shrink-0">
              +{(snapshot?.active.length ?? 1) - 1} more
            </span>
          )}
        </button>

        <div className="flex items-center gap-2.5 shrink-0">
          {(progressPct !== null || progressText) && (
            <span className="font-mono text-[11px] font-semibold text-slate-800 dark:text-slate-100 tabular-nums whitespace-nowrap">
              {progressPct !== null ? `${progressPct}%` : ''}
              {progressPct !== null && progressText ? ' · ' : ''}
              {progressText ?? ''}
            </span>
          )}
          <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums">{elapsed}</span>
          {primaryTask.status === 'running' && (
            <button
              type="button"
              disabled={stoppingIds.has(primaryTask.id) || stoppingAll}
              onClick={() => void handleStopTask(primaryTask.id)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-300 dark:border-red-700 bg-white dark:bg-slate-900 text-[11px] font-semibold text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/60 disabled:opacity-60 disabled:cursor-not-allowed whitespace-nowrap"
            >
              <Square className="w-2.5 h-2.5 fill-current" />
              <span>
                {stoppingIds.has(primaryTask.id) || stoppingAll
                  ? 'Stopping...'
                  : primaryTask.kind === 'patch-collect'
                    ? 'Stop Download'
                    : primaryTask.kind === 'uninstall'
                      ? 'Stop Uninstall'
                      : primaryTask.kind === 'rollback'
                        ? 'Stop Rollback'
                        : primaryTask.kind === 'deployment'
                          ? 'Stop Install'
                          : 'Stop Scanning'}
              </span>
            </button>
          )}
          <button
            type="button"
            aria-expanded={expanded}
            onClick={toggleExpanded}
            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300/80 dark:border-slate-700 bg-white/90 dark:bg-slate-900/90 text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Terminal className="w-3 h-3" />
            <span>{expanded ? 'Hide' : 'Details'}</span>
            {expanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>
          {primaryTask.status !== 'running' && (
            <button
              type="button"
              aria-label="Dismiss activity bar"
              onClick={() => {
                setUserExpandedIds(new Set());
                setDismissedIds((prev) => {
                  const next = new Set(prev);
                  for (const t of snapshot?.recent ?? []) next.add(t.id);
                  return next;
                });
              }}
              className="p-1 rounded text-slate-500 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-white/70 dark:hover:bg-slate-800"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Slim live progress bar */}
      {primaryTask.status === 'running' && progressPct !== null && (
        <div
          role="progressbar"
          aria-label={`${primaryTask.title} progress`}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(progressPct)}
          className="h-0.5 w-full bg-blue-100 overflow-hidden"
        >
          <div
            className="h-full transition-all duration-300"
            style={{ width: `${Math.max(2, progressPct)}%`, backgroundColor: 'var(--nw-accent)' }}
          />
        </div>
      )}

      {/* Expanded full process & command details */}
      {expanded && (
        <div className="border-t border-[var(--pp-border)] bg-[var(--pp-surface)] px-3 lg:px-4 py-2.5">
          <div className="w-full space-y-2.5 text-xs">
            {/* Task switcher when multiple active/recent tasks exist */}
            {allTasks.filter((t) => t.status === 'running' || !dismissedIds.has(t.id)).length > 1 && (
              <div className="flex flex-wrap items-center gap-1.5">
                {snapshot?.active.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setSelectedTaskId(t.id)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border text-[11px] font-medium ${
                      primaryTask.id === t.id
                        ? 'border-blue-300 bg-blue-50 text-blue-900'
                        : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    <StatusIcon status={t.status} className="w-3 h-3" />
                    <span>{t.title}</span>
                    <span className="font-mono text-[10px] opacity-80">{t.targetLabel}</span>
                  </button>
                ))}
                {(snapshot?.active.length ?? 0) > 1 && (
                  <button
                    type="button"
                    disabled={stoppingAll}
                    onClick={() => void handleStopAll()}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-300 bg-white text-[11px] font-semibold text-red-700 hover:bg-red-50 disabled:opacity-60 whitespace-nowrap"
                  >
                    <Square className="w-2.5 h-2.5 fill-current" />
                    <span>{stoppingAll ? 'Stopping All...' : 'Stop All'}</span>
                  </button>
                )}
                {visibleRecent.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setSelectedTaskId(t.id)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border text-[11px] ${
                      primaryTask.id === t.id
                        ? 'border-slate-400 bg-slate-100 text-slate-900 font-medium'
                        : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
                    }`}
                  >
                    <StatusIcon status={t.status} className="w-3 h-3" />
                    <span>{t.title}</span>
                    <span className="font-mono text-[10px] opacity-75">{t.targetLabel}</span>
                  </button>
                ))}
              </div>
            )}

            {/* Active command banner (technical log only) */}
            {showTechLog && runningCmd && (
              <div className="rounded-lg bg-slate-950 text-slate-100 px-3 py-2 font-mono text-[11px] space-y-1">
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  Running Command
                </div>
                <div className="text-emerald-300 break-words whitespace-pre-wrap">
                  $ {runningCmd}
                </div>
              </div>
            )}

            {/* Step-by-step progress details */}
            <div className="rounded-lg border border-slate-200 overflow-hidden">
              <div className="px-3 py-1.5 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 text-[11px] font-medium text-slate-600">
                <span>Steps ({primaryTask.steps.length}) · Duration {elapsed}</span>
                <div className="flex items-center gap-3">
                  {onOpenLogs && (
                    <button
                      type="button"
                      onClick={onOpenLogs}
                      className="text-slate-700 hover:text-blue-700 hover:underline font-medium"
                    >
                      Full Logs
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setShowTechLog((v) => !v)}
                    className="text-blue-700 hover:underline font-medium"
                  >
                    {showTechLog ? 'Hide technical log' : 'Show technical log'}
                  </button>
                </div>
              </div>
              {primaryTask.steps.length === 0 ? (
                <div className="px-3 py-2.5 text-[11px] text-slate-500">
                  {primaryTask.currentStep}
                </div>
              ) : (
                <div className="max-h-60 overflow-y-auto divide-y divide-slate-100">
                  {primaryTask.steps.map((step) => (
                    <div key={step.id} className="px-3 py-2 flex items-start gap-2.5 text-[11px]">
                      <StatusIcon status={step.status} className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-medium text-slate-900">{step.label}</span>
                          <span className="font-mono text-[10px] text-slate-500 tabular-nums whitespace-nowrap">
                            {formatActivityElapsed(step.startedAt, step.finishedAt, nowMs)}
                          </span>
                        </div>
                        {showTechLog && step.command && (
                          <div className="font-mono text-[10px] text-slate-700 bg-slate-50 border border-slate-200 rounded px-2 py-1 break-words whitespace-pre-wrap">
                            {step.command}
                          </div>
                        )}
                        {step.detail && (
                          <div
                            className={`text-[11px] break-words ${
                              step.status === 'failed'
                                ? 'text-red-700'
                                : step.status === 'warning'
                                  ? 'text-amber-800'
                                  : 'text-slate-600'
                            }`}
                          >
                            {step.detail}
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
