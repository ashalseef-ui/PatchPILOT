import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  RotateCcw,
  Square,
  Terminal,
  X,
  XCircle,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { ActivitySnapshot, ActivityStatus, ActivityTask } from '../../../shared/types/index.ts';
import { api } from '../../api.ts';
import type { NavView } from '../../types/nav.ts';
import {
  formatActivityElapsed,
  getActivityOutcomeLabel,
  getActivityProgressLabel,
  getActivityProgressPct,
  getActivityTargetNav,
} from '../../utils/activityProgress.ts';
import {
  publishActivitySnapshot,
  registerActivityPollBridge,
} from '../../utils/activityStore.ts';

function StatusIcon({
  status,
  kind,
  className = 'w-3.5 h-3.5 shrink-0',
}: {
  status: ActivityStatus;
  kind?: ActivityTask['kind'];
  className?: string;
}) {
  if (status === 'running') {
    return <Loader2 className={`${className} animate-spin text-blue-600 dark:text-blue-400`} />;
  }
  if (kind === 'recovery') {
    return <RotateCcw className={`${className} text-amber-600 dark:text-amber-400`} />;
  }
  if (status === 'completed') {
    return <CheckCircle2 className={`${className} text-emerald-600 dark:text-emerald-400`} />;
  }
  if (status === 'warning') {
    return <AlertTriangle className={`${className} text-amber-600 dark:text-amber-400`} />;
  }
  return <XCircle className={`${className} text-red-600 dark:text-red-400`} />;
}

function barTone(status: ActivityStatus): string {
  if (status === 'running') {
    return 'border-blue-200 dark:border-blue-500/35 bg-blue-50/90 dark:bg-blue-950/60 text-slate-900 dark:text-slate-100';
  }
  if (status === 'completed') {
    return 'border-emerald-200 dark:border-emerald-500/35 bg-emerald-50/85 dark:bg-emerald-950/55 text-slate-900 dark:text-slate-100';
  }
  if (status === 'warning') {
    return 'border-amber-200 dark:border-amber-500/35 bg-amber-50/90 dark:bg-amber-950/55 text-slate-900 dark:text-slate-100';
  }
  return 'border-red-200 dark:border-red-500/35 bg-red-50/90 dark:bg-red-950/55 text-slate-900 dark:text-slate-100';
}

function stopActionLabel(kind: ActivityTask['kind'], stopping: boolean): string {
  if (stopping) return 'Stopping...';
  switch (kind) {
    case 'patch-collect':
      return 'Stop Download';
    case 'uninstall':
      return 'Stop Uninstall';
    case 'rollback':
      return 'Stop Rollback';
    case 'deployment':
      return 'Stop Install';
    case 'reboot':
      return 'Stop Reboot';
    default:
      return 'Stop Scanning';
  }
}

export function LiveActivityStrip({
  enabled = true,
  onOpenLogs,
  onNavigate,
}: {
  enabled?: boolean;
  onOpenLogs?: () => void;
  onNavigate?: (view: NavView, opts?: { tab?: string }) => void;
}) {
  const [snapshot, setSnapshot] = useState<ActivitySnapshot | null>(null);
  const [userExpandedIds, setUserExpandedIds] = useState<Set<string>>(() => new Set());
  const [userCollapsedIds, setUserCollapsedIds] = useState<Set<string>>(() => new Set());
  const [finishHoldIds, setFinishHoldIds] = useState<Set<string>>(() => new Set());
  const [showTechLog, setShowTechLog] = useState(false);
  const [selectedTaskId, setSelectedTaskId] = useState<string | null>(null);
  const [dismissedIds, setDismissedIds] = useState<Set<string>>(() => new Set());
  const [stoppingIds, setStoppingIds] = useState<Set<string>>(() => new Set());
  const [stoppingAll, setStoppingAll] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const mountedRef = useRef(true);
  const seenActiveIdsRef = useRef<Set<string>>(new Set());
  const holdTimersRef = useRef<Map<string, number>>(new Map());

  const hasActive = (snapshot?.active?.length ?? 0) > 0;

  const scheduleFinishHold = (taskId: string) => {
    const existingTimer = holdTimersRef.current.get(taskId);
    if (existingTimer) window.clearTimeout(existingTimer);
    setFinishHoldIds((prev) => {
      const next = new Set(prev);
      next.add(taskId);
      return next;
    });
    const timer = window.setTimeout(() => {
      holdTimersRef.current.delete(taskId);
      if (!mountedRef.current) return;
      setFinishHoldIds((prev) => {
        if (!prev.has(taskId)) return prev;
        const next = new Set(prev);
        next.delete(taskId);
        return next;
      });
    }, 5000);
    holdTimersRef.current.set(taskId, timer);
  };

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

        const nextActiveIds = new Set(data.active.map((t) => t.id));
        const newlyStarted = data.active.filter((t) => !seenActiveIdsRef.current.has(t.id));
        const newlyFinished = data.recent.filter(
          (t) => seenActiveIdsRef.current.has(t.id) && !nextActiveIds.has(t.id)
        );
        seenActiveIdsRef.current = nextActiveIds;

        setSnapshot(data);
        publishActivitySnapshot(data);

        // Keep newly finished tasks briefly expanded so final status/results are unmistakable
        for (const fin of newlyFinished) {
          scheduleFinishHold(fin.id);
        }

        // Immediately surface newly started tasks (even if an older completed bar was dismissed)
        if (newlyStarted.length > 0) {
          setSelectedTaskId(newlyStarted[0].id);
          setDismissedIds((prev) => {
            if (prev.size === 0) return prev;
            const next = new Set(prev);
            for (const s of newlyStarted) next.delete(s.id);
            return next;
          });
        } else if (data.active.length > 0) {
          setSelectedTaskId((prev) =>
            prev && data.active.some((t) => t.id === prev) ? prev : data.active[0].id
          );
        } else if (newlyFinished.length > 0) {
          setSelectedTaskId(newlyFinished[0].id);
        }
      } catch {
        // Ignore transient network errors during polling
      } finally {
        inFlight = false;
      }
    };

    registerActivityPollBridge(() => poll(true));
    void poll();
    timer = window.setInterval(() => void poll(), hasActive ? 900 : 4000);
    return () => {
      mountedRef.current = false;
      registerActivityPollBridge(null);
      if (timer) window.clearInterval(timer);
    };
  }, [enabled, hasActive]);

  // Clear pending hold timers on unmount
  useEffect(() => {
    const timers = holdTimersRef.current;
    return () => {
      for (const timer of timers.values()) window.clearTimeout(timer);
      timers.clear();
    };
  }, []);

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

  const isRunning = primaryTask.status === 'running';
  const expanded = isRunning
    ? !userCollapsedIds.has(primaryTask.id)
    : userExpandedIds.has(primaryTask.id) ||
      (finishHoldIds.has(primaryTask.id) && !userCollapsedIds.has(primaryTask.id));

  const toggleExpanded = () => {
    const tid = primaryTask.id;
    setFinishHoldIds((prev) => {
      if (!prev.has(tid)) return prev;
      const next = new Set(prev);
      next.delete(tid);
      return next;
    });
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
  const outcomeLabel = getActivityOutcomeLabel(primaryTask, elapsed);
  const targetNav = getActivityTargetNav(primaryTask);

  const runningCmd = isRunning
    ? primaryTask.currentCommand ||
      [...primaryTask.steps].reverse().find((s) => s.status === 'running' && s.command)?.command ||
      null
    : null;

  const visibleRecent = (snapshot?.recent ?? []).filter((t) => !dismissedIds.has(t.id)).slice(0, 6);

  const progressBarTone =
    primaryTask.status === 'completed'
      ? 'bg-emerald-500 dark:bg-emerald-400'
      : primaryTask.status === 'warning'
        ? 'bg-amber-500 dark:bg-amber-400'
        : primaryTask.status === 'failed'
          ? 'bg-red-500 dark:bg-red-400'
          : '';

  return (
    <div
      className={`sticky top-16 z-20 border-b backdrop-blur-sm no-print ${barTone(primaryTask.status)}`}
      role="status"
      aria-live="polite"
    >
      {/* Live activity summary bar */}
      <div className="px-3 lg:px-4 py-2 flex items-center justify-between gap-2.5 w-full text-xs">
        <button
          type="button"
          onClick={toggleExpanded}
          className="flex items-center gap-2 min-w-0 flex-1 text-left"
        >
          <StatusIcon status={primaryTask.status} kind={primaryTask.kind} className="w-4 h-4 shrink-0" />
          <span className="font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
            {primaryTask.title}
          </span>
          <span aria-hidden="true" className="text-slate-400 dark:text-slate-500 shrink-0">
            ·
          </span>
          <span
            className={`font-medium whitespace-nowrap shrink-0 ${
              isRunning
                ? 'text-blue-700 dark:text-blue-300'
                : primaryTask.status === 'completed'
                  ? 'text-emerald-800 dark:text-emerald-300'
                  : primaryTask.status === 'warning'
                    ? 'text-amber-800 dark:text-amber-300'
                    : 'text-red-800 dark:text-red-300'
            }`}
          >
            {outcomeLabel}
          </span>
          {primaryTask.targetLabel && (
            <>
              <span aria-hidden="true" className="hidden md:inline text-slate-400 dark:text-slate-500 shrink-0">
                ·
              </span>
              <span className="hidden md:inline font-mono text-[11px] text-slate-700 dark:text-slate-300 truncate max-w-[180px] shrink-0">
                {primaryTask.targetLabel}
              </span>
            </>
          )}
          <span aria-hidden="true" className="hidden sm:inline text-slate-400 dark:text-slate-500 shrink-0">
            ·
          </span>
          <span className="hidden sm:inline text-slate-700 dark:text-slate-200 truncate flex-1 min-w-0">
            {isRunning ? primaryTask.currentStep : primaryTask.summary || primaryTask.currentStep}
          </span>
          {(snapshot?.active.length ?? 0) > 1 && (
            <span className="text-[11px] font-medium text-blue-700 dark:text-blue-300 whitespace-nowrap shrink-0">
              +{(snapshot?.active.length ?? 1) - 1} active
            </span>
          )}
        </button>

        <div className="flex items-center gap-2 shrink-0">
          {(progressPct !== null || progressText) && (
            <span className="font-mono text-[11px] font-semibold text-slate-800 dark:text-slate-100 tabular-nums whitespace-nowrap">
              {progressPct !== null ? `${progressPct}%` : ''}
              {progressPct !== null && progressText ? ' · ' : ''}
              {progressText ?? ''}
            </span>
          )}
          {isRunning && (
            <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums whitespace-nowrap">
              {elapsed}
            </span>
          )}
          {isRunning && (
            <button
              type="button"
              disabled={stoppingIds.has(primaryTask.id) || stoppingAll}
              onClick={() => void handleStopTask(primaryTask.id)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-300 dark:border-red-700 bg-white dark:bg-slate-900 text-[11px] font-semibold text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/60 disabled:opacity-60 disabled:cursor-not-allowed whitespace-nowrap"
            >
              <Square className="w-2.5 h-2.5 fill-current" />
              <span>{stopActionLabel(primaryTask.kind, stoppingIds.has(primaryTask.id) || stoppingAll)}</span>
            </button>
          )}
          {!isRunning && targetNav && onNavigate && (
            <button
              type="button"
              onClick={() => onNavigate(targetNav.view)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[var(--pp-border-strong)] bg-[var(--pp-surface)] text-[11px] font-semibold text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)] whitespace-nowrap"
            >
              <span>{targetNav.label}</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          )}
          <button
            type="button"
            aria-expanded={expanded}
            onClick={toggleExpanded}
            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[var(--pp-border)] bg-[var(--pp-surface)] text-[11px] font-medium text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)] whitespace-nowrap"
          >
            <Terminal className="w-3 h-3" />
            <span>{expanded ? 'Hide' : 'Details'}</span>
            {expanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>
          {!isRunning && (
            <button
              type="button"
              aria-label="Dismiss activity bar"
              onClick={() => {
                setUserExpandedIds(new Set());
                setFinishHoldIds(new Set());
                setDismissedIds((prev) => {
                  const next = new Set(prev);
                  for (const t of snapshot?.recent ?? []) next.add(t.id);
                  return next;
                });
              }}
              className="p-1 rounded text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-white/70 dark:hover:bg-slate-800"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Prominent live / completion progress bar (always visible during start, active progress, and final state) */}
      <div
        role="progressbar"
        aria-label={`${primaryTask.title} progress`}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={isRunning ? (progressPct !== null ? Math.round(progressPct) : undefined) : 100}
        className="h-1.5 w-full bg-slate-200/75 dark:bg-slate-800/80 overflow-hidden"
      >
        {isRunning && progressPct === null ? (
          <div
            className="h-full w-full animate-pulse opacity-85"
            style={{ backgroundColor: 'var(--nw-accent)' }}
          />
        ) : (
          <div
            className={`h-full transition-all duration-300 ${progressBarTone}`}
            style={
              isRunning
                ? { width: `${Math.max(5, progressPct ?? 5)}%`, backgroundColor: 'var(--nw-accent)' }
                : { width: '100%' }
            }
          />
        )}
      </div>

      {/* Expanded full process & command details */}
      {expanded && (
        <div className="border-t border-[var(--pp-border)] bg-[var(--pp-surface)] px-3 lg:px-4 py-2.5 text-[var(--pp-text)]">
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
                        ? 'border-blue-400 bg-blue-50 text-blue-900 dark:border-blue-500/60 dark:bg-blue-950/70 dark:text-blue-100'
                        : 'border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-secondary)] hover:bg-[var(--pp-surface-hover)]'
                    }`}
                  >
                    <StatusIcon status={t.status} kind={t.kind} className="w-3 h-3" />
                    <span>{t.title}</span>
                    <span className="font-mono text-[10px] opacity-80">{t.targetLabel}</span>
                  </button>
                ))}
                {(snapshot?.active.length ?? 0) > 1 && (
                  <button
                    type="button"
                    disabled={stoppingAll}
                    onClick={() => void handleStopAll()}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-300 dark:border-red-700 bg-[var(--pp-surface)] text-[11px] font-semibold text-red-700 dark:text-red-300 hover:bg-red-50 dark:hover:bg-red-950/50 disabled:opacity-60 whitespace-nowrap"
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
                        ? 'border-[var(--pp-border-strong)] bg-[var(--pp-surface-subtle)] text-[var(--pp-text)] font-medium'
                        : 'border-[var(--pp-border)] bg-[var(--pp-surface)] text-[var(--pp-text-muted)] hover:bg-[var(--pp-surface-hover)]'
                    }`}
                  >
                    <StatusIcon status={t.status} kind={t.kind} className="w-3 h-3" />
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
            <div className="rounded-lg border border-[var(--pp-border)] overflow-hidden">
              <div className="px-3 py-1.5 bg-[var(--pp-surface-muted)] border-b border-[var(--pp-border)] flex flex-wrap items-center justify-between gap-2 text-[11px] font-medium text-[var(--pp-text-muted)]">
                <span>
                  {outcomeLabel} · Steps ({primaryTask.steps.length}) · Duration {elapsed}
                </span>
                <div className="flex items-center gap-3">
                  {onOpenLogs && (
                    <button
                      type="button"
                      onClick={onOpenLogs}
                      className="text-[var(--pp-text-secondary)] hover:underline font-medium"
                    >
                      Full Logs
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setShowTechLog((v) => !v)}
                    className="text-[var(--nw-accent-text)] hover:underline font-medium"
                  >
                    {showTechLog ? 'Hide technical log' : 'Show technical log'}
                  </button>
                </div>
              </div>
              {primaryTask.steps.length === 0 ? (
                <div className="px-3 py-2.5 text-[11px] text-[var(--pp-text-muted)]">
                  {primaryTask.summary || primaryTask.currentStep}
                </div>
              ) : (
                <div className="max-h-60 overflow-y-auto divide-y divide-[var(--pp-border-subtle)]">
                  {primaryTask.steps.map((step) => (
                    <div key={step.id} className="px-3 py-2 flex items-start gap-2.5 text-[11px]">
                      <StatusIcon status={step.status} className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                      <div className="min-w-0 flex-1 space-y-0.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-medium text-[var(--pp-text)]">{step.label}</span>
                          <span className="font-mono text-[10px] text-[var(--pp-text-muted)] tabular-nums whitespace-nowrap">
                            {formatActivityElapsed(step.startedAt, step.finishedAt, nowMs)}
                          </span>
                        </div>
                        {showTechLog && step.command && (
                          <div className="font-mono text-[10px] text-[var(--pp-text-secondary)] bg-[var(--pp-surface-muted)] border border-[var(--pp-border)] rounded px-2 py-1 break-words whitespace-pre-wrap">
                            {step.command}
                          </div>
                        )}
                        {step.detail && (
                          <div
                            className={`text-[11px] break-words ${
                              step.status === 'failed'
                                ? 'text-red-700 dark:text-red-300'
                                : step.status === 'warning'
                                  ? 'text-amber-800 dark:text-amber-300'
                                  : 'text-[var(--pp-text-muted)]'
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
