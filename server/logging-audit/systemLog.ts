import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuditCategory,
  AuditOutcome,
  LogSeverity,
  SystemActivityLogEntry,
  SystemActivitySource,
} from '../../shared/types/index.ts';
import { ensurePatchRepoDir, isPathWithinDir, resolvePatchRepoDir } from '../patch-repo/paths.ts';
import { redactAuditField, sanitizeActivityCommand } from './redact.ts';

const MAX_SYSTEM_LOGS_MEMORY = 2500;
const logsByTenant = new Map<string, SystemActivityLogEntry[]>();
const hydratedTenants = new Set<string>();

function getSystemLogsDir(repoDir: string): string {
  const logsRoot = path.resolve(repoDir, 'logs');
  if (!isPathWithinDir(repoDir, logsRoot, false)) {
    throw new Error('Logs directory escaped patch repository confinement.');
  }
  const sysDir = path.resolve(logsRoot, '_system');
  if (!isPathWithinDir(logsRoot, sysDir, false)) {
    throw new Error('System logs directory escaped confinement.');
  }
  return sysDir;
}

function assertNotSymlinkIfExists(targetPath: string): void {
  if (fs.existsSync(targetPath) && fs.lstatSync(targetPath).isSymbolicLink()) {
    throw new Error('Symbolic links are not permitted in system log directories.');
  }
}

function ensureSafeDir(dirPath: string): void {
  assertNotSymlinkIfExists(dirPath);
  if (!fs.existsSync(dirPath)) {
    fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
  assertNotSymlinkIfExists(dirPath);
}

function persistSystemLogEntryToDisk(
  entry: SystemActivityLogEntry,
  configuredRepoPath?: string
): void {
  try {
    const tenantId = entry.tenantId || undefined;
    const repoDir = ensurePatchRepoDir(configuredRepoPath || './patch-repository', tenantId);
    const logsRoot = path.resolve(repoDir, 'logs');
    ensureSafeDir(logsRoot);
    const sysDir = getSystemLogsDir(repoDir);
    ensureSafeDir(sysDir);

    const dayKey = /^\d{4}-\d{2}-\d{2}/.test(entry.timestamp)
      ? entry.timestamp.slice(0, 10)
      : new Date().toISOString().slice(0, 10);
    const filePath = path.resolve(sysDir, `${dayKey}.jsonl`);
    if (!isPathWithinDir(sysDir, filePath, false)) return;
    assertNotSymlinkIfExists(filePath);

    fs.appendFileSync(filePath, `${JSON.stringify(entry)}\n`, { encoding: 'utf8', mode: 0o600 });
  } catch {
    // Logging must never disrupt active application requests or scans.
  }
}

function hydrateTenantLogsFromDisk(tenantId: string, configuredRepoPath?: string): void {
  const key = tenantId || 'tenant-default';
  if (hydratedTenants.has(key)) return;
  hydratedTenants.add(key);

  try {
    const repoDir = resolvePatchRepoDir(configuredRepoPath || './patch-repository', key);
    const sysDir = getSystemLogsDir(repoDir);
    if (!fs.existsSync(sysDir) || fs.lstatSync(sysDir).isSymbolicLink()) return;

    const files = fs
      .readdirSync(sysDir, { withFileTypes: true })
      .filter((e) => e.isFile() && !e.isSymbolicLink() && /^\d{4}-\d{2}-\d{2}\.jsonl$/.test(e.name))
      .map((e) => e.name)
      .sort()
      .reverse()
      .slice(0, 14);

    if (files.length === 0) return;

    const existing = logsByTenant.get(key) ?? [];
    const seenIds = new Set(existing.map((e) => e.id));
    const loaded: SystemActivityLogEntry[] = [...existing];

    for (const file of files) {
      if (loaded.length >= MAX_SYSTEM_LOGS_MEMORY) break;
      const full = path.resolve(sysDir, file);
      if (!isPathWithinDir(sysDir, full, false)) continue;
      if (fs.lstatSync(full).isSymbolicLink()) continue;
      const raw = fs.readFileSync(full, 'utf8');
      const lines = raw.split('\n').filter(Boolean);
      for (let i = lines.length - 1; i >= 0; i--) {
        if (loaded.length >= MAX_SYSTEM_LOGS_MEMORY) break;
        try {
          const parsed = JSON.parse(lines[i]) as SystemActivityLogEntry;
          if (parsed && parsed.id && !seenIds.has(parsed.id)) {
            seenIds.add(parsed.id);
            loaded.push(parsed);
          }
        } catch {
          // Ignore corrupted partial line
        }
      }
    }

    loaded.sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));
    if (loaded.length > MAX_SYSTEM_LOGS_MEMORY) {
      loaded.length = MAX_SYSTEM_LOGS_MEMORY;
    }
    logsByTenant.set(key, loaded);
  } catch {
    // Graceful no-op when disk directory does not exist yet
  }
}

export interface RecordSystemLogInput {
  tenantId?: string;
  configuredRepoPath?: string;
  source: SystemActivitySource;
  category: AuditCategory;
  severity: LogSeverity;
  outcome: AuditOutcome;
  action: string;
  title: string;
  summary: string;
  actorUserId?: string;
  actorName?: string;
  actorRole?: string;
  targetLabel?: string;
  method?: string;
  path?: string;
  statusCode?: number;
  durationMs?: number;
  ip?: string;
  correlationId?: string;
  command?: string | null;
  details?: string | null;
  timestamp?: string;
  skipDisk?: boolean;
}

export function recordSystemLog(input: RecordSystemLogInput): SystemActivityLogEntry {
  const tenantKey = input.tenantId || 'tenant-default';
  const entry: SystemActivityLogEntry = {
    id: `syslog-${crypto.randomUUID().slice(0, 10)}`,
    timestamp: input.timestamp || new Date().toISOString(),
    tenantId: tenantKey,
    source: input.source,
    category: input.category,
    severity: input.severity,
    outcome: input.outcome,
    action: input.action.slice(0, 120),
    title: redactAuditField(input.title, 200),
    summary: redactAuditField(input.summary, 1200),
    ...(input.actorUserId ? { actorUserId: input.actorUserId } : {}),
    ...(input.actorName ? { actorName: redactAuditField(input.actorName, 120) } : {}),
    ...(input.actorRole ? { actorRole: input.actorRole } : {}),
    ...(input.targetLabel ? { targetLabel: redactAuditField(input.targetLabel, 240) } : {}),
    ...(input.method ? { method: input.method } : {}),
    ...(input.path ? { path: redactAuditField(input.path, 300) } : {}),
    ...(typeof input.statusCode === 'number' ? { statusCode: input.statusCode } : {}),
    ...(typeof input.durationMs === 'number' ? { durationMs: input.durationMs } : {}),
    ...(input.ip ? { ip: input.ip.slice(0, 64) } : {}),
    ...(input.correlationId ? { correlationId: input.correlationId } : {}),
    ...(input.command ? { command: sanitizeActivityCommand(input.command) } : {}),
    ...(input.details ? { details: redactAuditField(input.details, 2000) } : {}),
  };

  let list = logsByTenant.get(tenantKey);
  if (!list) {
    list = [];
    logsByTenant.set(tenantKey, list);
  }
  list.unshift(entry);
  if (list.length > MAX_SYSTEM_LOGS_MEMORY) {
    list.length = MAX_SYSTEM_LOGS_MEMORY;
  }

  if (!input.skipDisk) {
    persistSystemLogEntryToDisk(entry, input.configuredRepoPath);
  }
  return entry;
}

export interface SystemLogQuery {
  search?: string;
  source?: string;
  category?: string;
  severity?: string;
  outcome?: string;
  dateFrom?: string;
  dateTo?: string;
}

export function querySystemLogs(
  tenantId: string,
  query: SystemLogQuery = {},
  configuredRepoPath?: string
): SystemActivityLogEntry[] {
  const tenantKey = tenantId || 'tenant-default';
  hydrateTenantLogsFromDisk(tenantKey, configuredRepoPath);
  const all = logsByTenant.get(tenantKey) ?? [];

  const q = String(query.search || '').trim().toLowerCase();
  const source = String(query.source || 'ALL');
  const category = String(query.category || 'ALL');
  const severity = String(query.severity || 'ALL');
  const outcome = String(query.outcome || 'ALL');
  const dateFrom = String(query.dateFrom || '').trim();
  const dateTo = String(query.dateTo || '').trim();
  const fromTs = dateFrom
    ? new Date(/^\d{4}-\d{2}-\d{2}$/.test(dateFrom) ? `${dateFrom}T00:00:00.000Z` : dateFrom).getTime()
    : null;
  const toTs = dateTo
    ? new Date(/^\d{4}-\d{2}-\d{2}$/.test(dateTo) ? `${dateTo}T23:59:59.999Z` : dateTo).getTime()
    : null;

  return all.filter((e) => {
    if (source !== 'ALL' && e.source !== source) return false;
    if (category !== 'ALL' && e.category !== category) return false;
    if (severity !== 'ALL' && e.severity !== severity) return false;
    if (outcome !== 'ALL' && e.outcome !== outcome) return false;
    const ts = new Date(e.timestamp).getTime();
    if (fromTs && Number.isFinite(fromTs) && ts < fromTs) return false;
    if (toTs && Number.isFinite(toTs) && ts > toTs) return false;
    if (q) {
      const hay = [
        e.title,
        e.summary,
        e.action,
        e.actorName || '',
        e.targetLabel || '',
        e.path || '',
        e.correlationId || '',
        e.command || '',
        e.details || '',
      ]
        .join(' ')
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function clearSystemLogsForTests(tenantId?: string): void {
  if (tenantId) {
    logsByTenant.delete(tenantId);
    hydratedTenants.delete(tenantId);
  } else {
    logsByTenant.clear();
    hydratedTenants.clear();
  }
}
