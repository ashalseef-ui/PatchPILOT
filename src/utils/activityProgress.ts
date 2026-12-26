import type { ActivityTask } from '../../shared/types/index.ts';

export function formatActivityElapsed(
  startedAt: string,
  finishedAt?: string | null,
  nowMs?: number
): string {
  const start = new Date(startedAt).getTime();
  const end = finishedAt ? new Date(finishedAt).getTime() : (nowMs ?? Date.now());
  if (!Number.isFinite(start) || !Number.isFinite(end)) return '0s';
  const totalSec = Math.max(0, Math.round((end - start) / 1000));
  if (totalSec < 60) return `${totalSec}s`;
  const min = Math.floor(totalSec / 60);
  const sec = totalSec % 60;
  return `${min}m ${sec}s`;
}

export function getActivityProgressPct(task: Pick<ActivityTask, 'status' | 'completedCount' | 'totalCount'>): number | null {
  if (typeof task.totalCount !== 'number' || task.totalCount <= 0) {
    return task.status === 'completed' ? 100 : null;
  }
  if (task.status === 'completed') return 100;
  const done = Math.max(0, task.completedCount ?? 0);
  return Math.min(100, Math.max(0, Math.round((done / task.totalCount) * 100)));
}

export function getActivityProgressLabel(
  task: Pick<ActivityTask, 'status' | 'completedCount' | 'totalCount'>
): string | null {
  if (typeof task.totalCount === 'number' && task.totalCount > 0) {
    const done = task.status === 'completed' ? task.totalCount : Math.max(0, task.completedCount ?? 0);
    return `${done}/${task.totalCount}`;
  }
  return null;
}
