import crypto from 'node:crypto';
import type {
  ActivityKind,
  ActivitySnapshot,
  ActivityStatus,
  ActivityStep,
  ActivityTask,
  AuditCategory,
} from '../../shared/types/index.ts';
import { sanitizeActivityCommand } from './redact.ts';
import { recordSystemLog } from './systemLog.ts';

export { sanitizeActivityCommand };

const MAX_RECENT_PER_TENANT = 12;
const MAX_STEPS_PER_TASK = 80;

const tasksByTenant = new Map<string, ActivityTask[]>();
const controllersByKey = new Map<string, AbortController>();
const stopRequestedKeys = new Set<string>();
const reservedScanTenants = new Set<string>();

export const SCAN_ACTIVITY_KINDS: ReadonlySet<ActivityKind> = new Set([
  'manual-scan',
  'local-scan',
  'domain-scan',
  'feed-sync',
]);

function mapActivityCategory(kind: ActivityKind): AuditCategory {
  switch (kind) {
    case 'manual-scan':
    case 'local-scan':
    case 'domain-scan':
    case 'feed-sync':
      return 'Scan';
    case 'patch-collect':
      return 'Storage';
    case 'uninstall':
      return 'Uninstall';
    case 'rollback':
      return 'Rollback';
    case 'reboot':
      return 'Reboot';
    case 'deployment':
    case 'restore-point':
      return 'Deployment';
    case 'recovery':
    case 'backup':
    default:
      return 'System';
  }
}

function taskKey(tenantId: string, taskId: string): string {
  return `${tenantId || 'default'}:${taskId}`;
}

function getTenantList(tenantId: string): ActivityTask[] {
  const key = tenantId || 'default';
  let list = tasksByTenant.get(key);
  if (!list) {
    list = [];
    tasksByTenant.set(key, list);
  }
  return list;
}

function findTask(tenantId: string, taskId: string): ActivityTask | undefined {
  return getTenantList(tenantId).find((t) => t.id === taskId);
}

function pruneFinished(list: ActivityTask[]): void {
  let finishedSeen = 0;
  for (let i = list.length - 1; i >= 0; i--) {
    if (list[i].status === 'running') continue;
    finishedSeen++;
    if (finishedSeen > MAX_RECENT_PER_TENANT) {
      list.splice(i, 1);
    }
  }
}

export function startActivity(
  tenantId: string,
  input: {
    kind: ActivityKind;
    title: string;
    targetLabel: string;
    currentStep: string;
    currentCommand?: string | null;
    totalCount?: number;
    targetView?: string | null;
  }
): string {
  const list = getTenantList(tenantId);
  const now = new Date().toISOString();
  const id = `act-${crypto.randomUUID().slice(0, 8)}`;
  const cleanCmd = sanitizeActivityCommand(input.currentCommand);
  const task: ActivityTask = {
    id,
    kind: input.kind,
    title: input.title,
    targetLabel: input.targetLabel,
    status: 'running',
    startedAt: now,
    updatedAt: now,
    finishedAt: null,
    currentStep: input.currentStep,
    currentCommand: cleanCmd,
    completedCount: typeof input.totalCount === 'number' ? 0 : undefined,
    totalCount: input.totalCount,
    summary: null,
    stoppedByUser: false,
    targetView: input.targetView ?? null,
    steps: [],
  };
  list.push(task);
  controllersByKey.set(taskKey(tenantId, id), new AbortController());
  pruneFinished(list);

  recordSystemLog({
    tenantId: tenantId || 'tenant-default',
    source: 'activity',
    category: mapActivityCategory(input.kind),
    severity: 'info',
    outcome: 'success',
    action: `ACTIVITY_STARTED_${input.kind.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
    title: `Started: ${input.title}`,
    summary: input.currentStep,
    targetLabel: input.targetLabel,
    command: cleanCmd,
    correlationId: id,
    timestamp: now,
  });

  return id;
}

export function addActivityStep(
  tenantId: string,
  taskId: string,
  input: {
    label: string;
    command?: string | null;
    status?: ActivityStatus;
    detail?: string | null;
  }
): string | null {
  const task = findTask(tenantId, taskId);
  if (!task) return null;
  const now = new Date().toISOString();
  const status = input.status ?? 'running';
  const step: ActivityStep = {
    id: `stp-${crypto.randomUUID().slice(0, 8)}`,
    label: input.label,
    command: sanitizeActivityCommand(input.command),
    status,
    startedAt: now,
    finishedAt: status === 'running' ? null : now,
    detail: input.detail ? sanitizeActivityCommand(input.detail) : null,
  };
  task.steps.push(step);
  if (task.steps.length > MAX_STEPS_PER_TASK) {
    task.steps.splice(0, task.steps.length - MAX_STEPS_PER_TASK);
  }
  task.updatedAt = now;
  if (status === 'running') {
    task.currentStep = input.label;
    if (step.command) task.currentCommand = step.command;
  }
  return step.id;
}

export function updateActivityStep(
  tenantId: string,
  taskId: string,
  stepId: string | null,
  patch: {
    label?: string;
    command?: string | null;
    status?: ActivityStatus;
    detail?: string | null;
  }
): void {
  if (!stepId) return;
  const task = findTask(tenantId, taskId);
  if (!task) return;
  const step = task.steps.find((s) => s.id === stepId);
  if (!step) return;
  const now = new Date().toISOString();
  if (patch.label !== undefined) step.label = patch.label;
  if (patch.command !== undefined) step.command = sanitizeActivityCommand(patch.command);
  if (patch.detail !== undefined) step.detail = patch.detail ? sanitizeActivityCommand(patch.detail) : null;
  if (patch.status !== undefined) {
    step.status = patch.status;
    if (patch.status !== 'running' && !step.finishedAt) {
      step.finishedAt = now;
    }
  }
  task.updatedAt = now;
}

export function setActivityProgress(
  tenantId: string,
  taskId: string,
  patch: {
    currentStep?: string;
    currentCommand?: string | null;
    completedCount?: number;
    totalCount?: number;
  }
): void {
  const task = findTask(tenantId, taskId);
  if (!task) return;
  if (patch.currentStep !== undefined) task.currentStep = patch.currentStep;
  if (patch.currentCommand !== undefined) {
    task.currentCommand = sanitizeActivityCommand(patch.currentCommand);
  }
  if (patch.completedCount !== undefined) task.completedCount = patch.completedCount;
  if (patch.totalCount !== undefined) task.totalCount = patch.totalCount;
  task.updatedAt = new Date().toISOString();
}

export function finishActivity(
  tenantId: string,
  taskId: string,
  status: Exclude<ActivityStatus, 'running'>,
  summary: string
): void {
  const list = getTenantList(tenantId);
  const task = list.find((t) => t.id === taskId);
  if (!task) return;
  const key = taskKey(tenantId, taskId);
  const wasStopped = stopRequestedKeys.has(key) || Boolean(controllersByKey.get(key)?.signal.aborted);
  const now = new Date().toISOString();
  const cleanSummary = sanitizeActivityCommand(summary) || summary;
  task.status = status;
  task.finishedAt = now;
  task.updatedAt = now;
  task.summary = cleanSummary;
  task.currentStep = summary;
  task.currentCommand = null;
  if (wasStopped) task.stoppedByUser = true;
  if (status === 'completed' && typeof task.totalCount === 'number' && task.totalCount > 0) {
    task.completedCount = task.totalCount;
  }
  for (const s of task.steps) {
    if (s.status === 'running') {
      s.status = status;
      s.finishedAt = now;
    }
  }
  controllersByKey.delete(key);
  stopRequestedKeys.delete(key);
  pruneFinished(list);

  recordSystemLog({
    tenantId: tenantId || 'tenant-default',
    source: 'activity',
    category: mapActivityCategory(task.kind),
    severity: status === 'failed' ? 'error' : status === 'warning' ? 'warning' : 'info',
    outcome: status === 'failed' ? 'failed' : status === 'warning' ? 'warning' : 'success',
    action: `ACTIVITY_${status.toUpperCase()}_${task.kind.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}`,
    title: `${status === 'completed' ? 'Finished' : status === 'warning' ? 'Warning' : 'Failed'}: ${task.title}`,
    summary: cleanSummary,
    targetLabel: task.targetLabel,
    correlationId: task.id,
    durationMs: Math.max(0, Date.parse(now) - Date.parse(task.startedAt)),
    details: `${task.steps.length} step(s)`,
    timestamp: now,
  });
}

export function getActivityAbortSignal(tenantId: string, taskId: string): AbortSignal | null {
  return controllersByKey.get(taskKey(tenantId, taskId))?.signal ?? null;
}

export function isActivityCancelled(tenantId: string, taskId: string): boolean {
  const key = taskKey(tenantId, taskId);
  return stopRequestedKeys.has(key) || Boolean(controllersByKey.get(key)?.signal.aborted);
}

export function requestStopActivity(
  tenantId: string,
  taskId: string
): { found: boolean; alreadyFinished?: boolean; status?: ActivityStatus; message: string } {
  const task = findTask(tenantId, taskId);
  if (!task) {
    return { found: false, message: 'Active process not found.' };
  }
  if (task.status !== 'running') {
    return {
      found: true,
      alreadyFinished: true,
      status: task.status,
      message: `Process already finished (${task.status}).`,
    };
  }
  const key = taskKey(tenantId, taskId);
  const alreadyStopping = stopRequestedKeys.has(key);
  stopRequestedKeys.add(key);
  const ctrl = controllersByKey.get(key);
  if (ctrl && !ctrl.signal.aborted) {
    ctrl.abort();
  }
  if (!alreadyStopping) {
    const now = new Date().toISOString();
    task.currentStep = 'Stopping scan...';
    task.updatedAt = now;
    task.steps.push({
      id: `stp-${crypto.randomUUID().slice(0, 8)}`,
      label: 'Stop requested by user',
      command: null,
      status: 'warning',
      startedAt: now,
      finishedAt: now,
      detail: 'Aborting remaining steps and targets...',
    });
    if (task.steps.length > MAX_STEPS_PER_TASK) {
      task.steps.splice(0, task.steps.length - MAX_STEPS_PER_TASK);
    }

    recordSystemLog({
      tenantId: tenantId || 'tenant-default',
      source: 'activity',
      category: mapActivityCategory(task.kind),
      severity: 'warning',
      outcome: 'warning',
      action: 'ACTIVITY_STOP_REQUESTED',
      title: `Stop requested: ${task.title}`,
      summary: 'User requested early stop of active operation.',
      targetLabel: task.targetLabel,
      correlationId: task.id,
      timestamp: now,
    });
  }
  return { found: true, status: task.status, message: 'Stop signal sent.' };
}

export function requestStopAllActive(tenantId: string): number {
  const active = getTenantList(tenantId).filter((t) => t.status === 'running');
  let stopped = 0;
  for (const t of active) {
    const res = requestStopActivity(tenantId, t.id);
    if (res.found && !res.alreadyFinished) stopped++;
  }
  return stopped;
}

export function getActiveScanTask(tenantId: string): ActivityTask | null {
  const list = getTenantList(tenantId);
  for (let i = list.length - 1; i >= 0; i--) {
    const t = list[i];
    if (t.status === 'running' && SCAN_ACTIVITY_KINDS.has(t.kind)) {
      return t;
    }
  }
  return null;
}

export function reserveScanSlot(
  tenantId: string
):
  | { ok: true; release: () => void }
  | { ok: false; activeTask: ActivityTask | null; message: string } {
  const key = tenantId || 'default';
  const activeTask = getActiveScanTask(key);
  if (activeTask) {
    const targetSuffix = activeTask.targetLabel ? ` (${activeTask.targetLabel})` : '';
    return {
      ok: false,
      activeTask,
      message: `Another scan ("${activeTask.title}"${targetSuffix}) is already running. Stop it first or wait for it to finish.`,
    };
  }
  if (reservedScanTenants.has(key)) {
    return {
      ok: false,
      activeTask: null,
      message: 'Another scan is currently starting. Please wait or stop the active scan first.',
    };
  }
  reservedScanTenants.add(key);
  let released = false;
  return {
    ok: true,
    release: () => {
      if (released) return;
      released = true;
      reservedScanTenants.delete(key);
    },
  };
}

export function getActivitySnapshot(tenantId: string): ActivitySnapshot {
  const list = getTenantList(tenantId);
  const active = list
    .filter((t) => t.status === 'running')
    .slice()
    .reverse();
  const recent = list
    .filter((t) => t.status !== 'running')
    .slice(-MAX_RECENT_PER_TENANT)
    .reverse();
  return {
    active,
    recent,
    serverTime: new Date().toISOString(),
  };
}

export function clearActivityForTests(tenantId?: string): void {
  if (tenantId) {
    const prefix = `${tenantId || 'default'}:`;
    tasksByTenant.delete(tenantId);
    reservedScanTenants.delete(tenantId || 'default');
    for (const k of Array.from(controllersByKey.keys())) {
      if (k.startsWith(prefix)) controllersByKey.delete(k);
    }
    for (const k of Array.from(stopRequestedKeys)) {
      if (k.startsWith(prefix)) stopRequestedKeys.delete(k);
    }
  } else {
    tasksByTenant.clear();
    controllersByKey.clear();
    stopRequestedKeys.clear();
    reservedScanTenants.clear();
  }
}
