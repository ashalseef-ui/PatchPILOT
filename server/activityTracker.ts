import crypto from 'node:crypto';
import type {
  ActivityKind,
  ActivitySnapshot,
  ActivityStatus,
  ActivityStep,
  ActivityTask,
} from '../shared/types.ts';

const MAX_RECENT_PER_TENANT = 12;
const MAX_STEPS_PER_TASK = 80;

const tasksByTenant = new Map<string, ActivityTask[]>();

/**
 * Defense-in-depth sanitizer so accidental passwords, bearer tokens, or secret flags
 * never appear in the live activity strip.
 */
export function sanitizeActivityCommand(raw?: string | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const scrubbed = raw
    .replace(/((?:password|passwd|pwd|secret|token|apikey|api_key)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s;|]+)/gi, '$1[REDACTED]')
    .replace(/(-AsPlainText\s+)(?:"[^"]*"|'[^']*'|[^\s;|]+)/gi, '$1[REDACTED]')
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[REDACTED]')
    .replace(/(Basic\s+)[A-Za-z0-9+/=]{8,}/gi, '$1[REDACTED]')
    .replace(/\s+/g, ' ')
    .trim();
  if (!scrubbed) return null;
  return scrubbed.length > 420 ? `${scrubbed.slice(0, 417)}...` : scrubbed;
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
  }
): string {
  const list = getTenantList(tenantId);
  const now = new Date().toISOString();
  const id = `act-${crypto.randomUUID().slice(0, 8)}`;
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
    currentCommand: sanitizeActivityCommand(input.currentCommand),
    completedCount: typeof input.totalCount === 'number' ? 0 : undefined,
    totalCount: input.totalCount,
    summary: null,
    steps: [],
  };
  list.push(task);
  pruneFinished(list);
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
  const now = new Date().toISOString();
  task.status = status;
  task.finishedAt = now;
  task.updatedAt = now;
  task.summary = sanitizeActivityCommand(summary) || summary;
  task.currentStep = summary;
  task.currentCommand = null;
  for (const s of task.steps) {
    if (s.status === 'running') {
      s.status = status;
      s.finishedAt = now;
    }
  }
  pruneFinished(list);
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
    tasksByTenant.delete(tenantId);
  } else {
    tasksByTenant.clear();
  }
}
