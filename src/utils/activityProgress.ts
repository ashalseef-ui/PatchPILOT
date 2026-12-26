import type { ActivityTask } from '../../shared/types/index.ts';
import type { NavView } from '../types/nav.ts';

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

export function getActivityOutcomeLabel(
  task: Pick<ActivityTask, 'status' | 'kind' | 'stoppedByUser' | 'completedCount' | 'steps'>,
  elapsed?: string
): string {
  if (task.status === 'running') {
    const started = (task.completedCount ?? 0) === 0 && task.steps.length <= 1;
    return started ? 'Starting…' : 'In Progress';
  }
  if (task.kind === 'recovery') return 'Crash Recovery Summary';
  if (task.stoppedByUser) return elapsed ? `Stopped by user · ${elapsed}` : 'Stopped by user';
  if (task.status === 'completed') return elapsed ? `Completed in ${elapsed}` : 'Completed';
  if (task.status === 'warning') return elapsed ? `Finished with warnings · ${elapsed}` : 'Finished with warnings';
  return elapsed ? `Failed · ${elapsed}` : 'Failed';
}

const VALID_NAV_VIEWS: ReadonlySet<NavView> = new Set<NavView>([
  'dashboard',
  'assets',
  'domain-scan',
  'updates',
  'update-sources',
  'compliance',
  'deployments',
  'logs-audit',
  'reports',
  'credentials',
  'settings',
  'tutorial',
]);

export function getActivityTargetNav(
  task: Pick<ActivityTask, 'kind' | 'targetView'>
): { view: NavView; label: string } | null {
  const viewCandidate = (task.targetView && VALID_NAV_VIEWS.has(task.targetView as NavView)
    ? (task.targetView as NavView)
    : null);
  const view: NavView | null =
    viewCandidate ??
    (task.kind === 'deployment' || task.kind === 'rollback' || task.kind === 'reboot'
      ? 'deployments'
      : task.kind === 'patch-collect'
        ? 'updates'
        : task.kind === 'domain-scan'
          ? 'domain-scan'
          : task.kind === 'uninstall' || task.kind === 'manual-scan' || task.kind === 'local-scan' || task.kind === 'restore-point'
            ? 'assets'
            : task.kind === 'backup'
              ? 'settings'
              : task.kind === 'feed-sync'
                ? 'updates'
                : task.kind === 'recovery'
                  ? 'deployments'
                  : null);
  if (!view) return null;
  const labelMap: Record<NavView, string> = {
    dashboard: 'Open Overview',
    assets: 'View Devices',
    'domain-scan': 'View Discovery',
    updates: 'View Patches',
    'update-sources': 'View Sources',
    compliance: 'View Compliance',
    deployments: task.kind === 'recovery' ? 'Review & Resume' : 'View Rollouts',
    reports: 'View Reports',
    'logs-audit': 'View Logs',
    credentials: 'View Credentials',
    settings: 'View Backups',
    tutorial: 'View Guide',
  };
  return { view, label: labelMap[view] };
}
