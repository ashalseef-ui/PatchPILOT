import { useEffect, useState } from 'react';
import type { ActivityTask } from '../../shared/types/index.ts';
import { api } from '../api.ts';
import { getActivityProgressPct } from '../utils/activityProgress.ts';

export interface PatchDownloadProgressState {
  task: ActivityTask | null;
  progressPct: number;
  statusText: string;
  completedCount: number;
  totalCount: number;
  stopping: boolean;
  requestStop: () => Promise<void>;
}

export function usePatchDownloadProgress(isDownloading: boolean): PatchDownloadProgressState {
  const [task, setTask] = useState<ActivityTask | null>(null);
  const [stopping, setStopping] = useState(false);

  useEffect(() => {
    if (!isDownloading) {
      setTask(null);
      setStopping(false);
      return;
    }

    let cancelled = false;
    let timer: number | undefined;
    let inFlight = false;

    const poll = async () => {
      if (cancelled || inFlight) return;
      inFlight = true;
      try {
        const snap = await api.getActivity();
        if (cancelled) return;
        const collectTask =
          snap.active.find((t) => t.kind === 'patch-collect') ??
          snap.recent.find((t) => t.kind === 'patch-collect') ??
          null;
        if (collectTask) setTask(collectTask);
      } catch {
        // Ignore transient poll errors while download runs
      } finally {
        inFlight = false;
      }
    };

    void poll();
    timer = window.setInterval(() => void poll(), 350);
    return () => {
      cancelled = true;
      if (timer) window.clearInterval(timer);
    };
  }, [isDownloading]);

  const totalCount = task?.totalCount ?? 0;
  const completedCount = task?.completedCount ?? 0;
  const computedPct = task ? getActivityProgressPct(task) : null;
  const progressPct =
    computedPct !== null
      ? computedPct
      : isDownloading
        ? 8
        : 0;
  const statusText =
    task?.currentStep ||
    (isDownloading ? 'Checking local repository for existing files…' : '');

  const requestStop = async () => {
    if (!task || task.status !== 'running' || stopping) return;
    setStopping(true);
    try {
      await api.stopActivity(task.id);
    } catch {
      // Activity strip/poll will reconcile
    }
  };

  return {
    task,
    progressPct,
    statusText,
    completedCount,
    totalCount,
    stopping,
    requestStop,
  };
}
