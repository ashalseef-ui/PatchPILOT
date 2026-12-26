import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  inferAuditCategory,
  inferAuditOutcome,
  inferAuditSeverity,
} from '../../shared/logging.ts';
import type {
  AuditChainIntegrityReport,
  AuditEvent,
  PatchPilotDatabase,
  UserAccount,
} from '../../shared/types/index.ts';
import { ensurePatchRepoDir, isPathWithinDir, resolvePatchRepoDir } from '../patch-repo/paths.ts';
import { getCurrentTenantId, isStorageInitialized } from '../storage/index.ts';
import { redactAuditField } from './redact.ts';
import { recordSystemLog } from './systemLog.ts';

const MAX_AUDIT_LOG_EVENTS = 5000;
const GENESIS_HASH = '0'.repeat(64);

interface AuditRequestTracker {
  audited: boolean;
  correlationId?: string;
}

const auditTrackerStorage = new AsyncLocalStorage<AuditRequestTracker>();
const chainTailByFile = new Map<string, string>();
const verifiedChainDirs = new Set<string>();

interface AuditLedgerRecord {
  id: string;
  timestamp: string;
  actorUserId: string;
  actorName: string;
  actorRole: AuditEvent['actorRole'];
  action: string;
  targetType: string;
  targetId: string;
  targetLabel: string;
  previousValue: string;
  newValue: string;
  reason: string;
  correlationId: string;
  prevHash: string;
  integrityHash: string;
}

export function runWithAuditTracker<T>(correlationId: string | undefined, fn: () => T): T {
  return auditTrackerStorage.run({ audited: false, correlationId }, fn);
}

export function markRequestAudited(): void {
  const tracker = auditTrackerStorage.getStore();
  if (tracker) {
    tracker.audited = true;
  }
}

export function wasRequestAudited(): boolean {
  return Boolean(auditTrackerStorage.getStore()?.audited);
}

export function getActiveRequestCorrelationId(): string | undefined {
  return auditTrackerStorage.getStore()?.correlationId;
}

export function computeAuditEventHash(
  evt: Pick<
    AuditEvent,
    | 'id'
    | 'timestamp'
    | 'actorUserId'
    | 'actorName'
    | 'actorRole'
    | 'action'
    | 'targetType'
    | 'targetId'
    | 'targetLabel'
    | 'previousValue'
    | 'newValue'
    | 'reason'
    | 'correlationId'
  >,
  prevHash: string
): string {
  const canonical = JSON.stringify([
    evt.id,
    evt.timestamp,
    evt.actorUserId,
    evt.actorName,
    evt.actorRole,
    evt.action,
    evt.targetType,
    evt.targetId,
    evt.targetLabel,
    evt.previousValue,
    evt.newValue,
    evt.reason,
    evt.correlationId,
    prevHash,
  ]);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function resolveAuditChainPath(db: PatchPilotDatabase, tenantId?: string, ensure = false): string | null {
  try {
    const repoPath = db.settings?.localPatchRepoPath || './patch-repository';
    const hasCustomRepo = Boolean(repoPath && repoPath !== './patch-repository');
    if (!hasCustomRepo && !isStorageInitialized() && !process.env.PATCHPILOT_DATA_DIR?.trim()) {
      return null;
    }
    const repoDir = ensure
      ? ensurePatchRepoDir(repoPath, tenantId)
      : resolvePatchRepoDir(repoPath, tenantId);
    const logsRoot = path.resolve(repoDir, 'logs');
    if (!isPathWithinDir(repoDir, logsRoot, false)) return null;
    const auditDir = path.resolve(logsRoot, '_audit');
    if (!isPathWithinDir(logsRoot, auditDir, false)) return null;

    if (ensure && !verifiedChainDirs.has(auditDir)) {
      if (fs.existsSync(logsRoot) && fs.lstatSync(logsRoot).isSymbolicLink()) return null;
      if (!fs.existsSync(logsRoot)) fs.mkdirSync(logsRoot, { recursive: true, mode: 0o700 });
      if (fs.existsSync(auditDir) && fs.lstatSync(auditDir).isSymbolicLink()) return null;
      if (!fs.existsSync(auditDir)) fs.mkdirSync(auditDir, { recursive: true, mode: 0o700 });
      verifiedChainDirs.add(auditDir);
    }

    const chainFile = path.resolve(auditDir, 'audit-chain.jsonl');
    if (!isPathWithinDir(auditDir, chainFile, false)) return null;
    if (fs.existsSync(chainFile) && fs.lstatSync(chainFile).isSymbolicLink()) return null;
    return chainFile;
  } catch {
    return null;
  }
}

function getLastChainHashForFile(chainFile: string, db: PatchPilotDatabase): string {
  const cached = chainTailByFile.get(chainFile);
  if (cached) return cached;
  try {
    if (fs.existsSync(chainFile)) {
      const raw = fs.readFileSync(chainFile, 'utf8').trim();
      if (raw) {
        const lines = raw.split('\n');
        const last = JSON.parse(lines[lines.length - 1]) as AuditLedgerRecord;
        if (last?.integrityHash) {
          chainTailByFile.set(chainFile, last.integrityHash);
          return last.integrityHash;
        }
      }
    }
  } catch {
    // Fall back to in-memory event tip
  }
  return db.auditLog[0]?.integrityHash || GENESIS_HASH;
}

export function resetAuditChainLedger(db: PatchPilotDatabase, tenantId?: string): void {
  const activeTenantId = tenantId || safeGetTenantId();
  const chainFile = resolveAuditChainPath(db, activeTenantId, false);
  if (!chainFile) return;
  try {
    chainTailByFile.delete(chainFile);
    if (fs.existsSync(chainFile) && !fs.lstatSync(chainFile).isSymbolicLink()) {
      fs.rmSync(chainFile, { force: true });
    }
  } catch {
    // Ignore cleanup errors
  }
}

function safeGetTenantId(): string {
  try {
    return getCurrentTenantId();
  } catch {
    return 'tenant-default';
  }
}

export function enrichAuditEvent(ev: AuditEvent): AuditEvent {
  const category = ev.category || inferAuditCategory(ev.action, ev.targetType);
  const outcome = ev.outcome || inferAuditOutcome(ev.action, `${ev.newValue} ${ev.reason}`);
  const severity = ev.severity || inferAuditSeverity(ev.action, outcome);
  return {
    ...ev,
    category,
    outcome,
    severity,
  };
}

export function appendAudit(
  db: PatchPilotDatabase,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  action: string,
  targetType: string,
  targetId: string,
  targetLabel: string,
  previousValue: string,
  newValue: string,
  reason: string,
  correlationId?: string
): AuditEvent {
  markRequestAudited();

  const cleanTargetLabel = redactAuditField(targetLabel, 300);
  const cleanPrev = redactAuditField(previousValue, 1500);
  const cleanNext = redactAuditField(newValue, 1500);
  const cleanReason = redactAuditField(reason, 1500);
  const corrId = correlationId || getActiveRequestCorrelationId() || `corr-${crypto.randomUUID().slice(0, 8)}`;
  const activeTenantId = safeGetTenantId();
  const chainFile = resolveAuditChainPath(db, activeTenantId, true);

  const prevHash = chainFile
    ? getLastChainHashForFile(chainFile, db)
    : db.auditLog[0]?.integrityHash || GENESIS_HASH;

  const baseRecord = {
    id: `aud-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    actorUserId: actor.id,
    actorName: actor.name,
    actorRole: actor.role,
    action,
    targetType,
    targetId,
    targetLabel: cleanTargetLabel,
    previousValue: cleanPrev,
    newValue: cleanNext,
    reason: cleanReason,
    correlationId: corrId,
  };

  const integrityHash = computeAuditEventHash(baseRecord, prevHash);
  const category = inferAuditCategory(action, targetType);
  const outcome = inferAuditOutcome(action, `${cleanNext} ${cleanReason}`);
  const severity = inferAuditSeverity(action, outcome);

  const evt: AuditEvent = {
    ...baseRecord,
    category,
    outcome,
    severity,
    prevHash,
    integrityHash,
  };

  db.auditLog.unshift(evt);
  if (db.auditLog.length > MAX_AUDIT_LOG_EVENTS) {
    db.auditLog.length = MAX_AUDIT_LOG_EVENTS;
  }

  if (chainFile) {
    try {
      const ledgerRecord: AuditLedgerRecord = {
        ...baseRecord,
        prevHash,
        integrityHash,
      };
      fs.appendFileSync(chainFile, `${JSON.stringify(ledgerRecord)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      chainTailByFile.set(chainFile, integrityHash);
    } catch {
      // Never block operations if audit chain file append fails
    }
  }

  const repoPath = db.settings?.localPatchRepoPath || './patch-repository';
  const persistSysDisk = Boolean(
    (repoPath && repoPath !== './patch-repository') ||
      isStorageInitialized() ||
      process.env.PATCHPILOT_DATA_DIR?.trim()
  );

  recordSystemLog({
    tenantId: activeTenantId,
    configuredRepoPath: repoPath,
    source: category === 'Access Control' || action.includes('DENIED') ? 'security' : 'audit',
    category,
    severity,
    outcome,
    action,
    title: `${action} · ${cleanTargetLabel || targetType}`,
    summary: cleanReason || `${cleanPrev} -> ${cleanNext}`,
    actorUserId: actor.id,
    actorName: actor.name,
    actorRole: actor.role,
    targetLabel: cleanTargetLabel,
    correlationId: corrId,
    details: cleanNext ? `${cleanPrev ? `${cleanPrev} → ` : ''}${cleanNext}` : null,
    timestamp: evt.timestamp,
    skipDisk: !persistSysDisk,
  });

  return evt;
}

export function filterAuditEvents(
  auditLog: AuditEvent[],
  query: {
    search?: string;
    action?: string;
    category?: string;
    severity?: string;
    actor?: string;
    dateFrom?: string;
    dateTo?: string;
  }
): AuditEvent[] {
  const q = String(query.search || '').trim().toLowerCase();
  const action = String(query.action || 'ALL');
  const category = String(query.category || 'ALL');
  const severity = String(query.severity || 'ALL');
  const actor = String(query.actor || 'ALL');
  const dateFrom = String(query.dateFrom || '').trim();
  const dateTo = String(query.dateTo || '').trim();
  const fromTs = dateFrom
    ? new Date(/^\d{4}-\d{2}-\d{2}$/.test(dateFrom) ? `${dateFrom}T00:00:00.000Z` : dateFrom).getTime()
    : null;
  const toTs = dateTo
    ? new Date(/^\d{4}-\d{2}-\d{2}$/.test(dateTo) ? `${dateTo}T23:59:59.999Z` : dateTo).getTime()
    : null;

  return auditLog.filter((raw) => {
    const e = enrichAuditEvent(raw);
    if (action !== 'ALL' && e.action !== action) return false;
    if (category !== 'ALL' && e.category !== category) return false;
    if (severity !== 'ALL' && e.severity !== severity) return false;
    if (actor !== 'ALL' && e.actorName !== actor) return false;
    const ts = new Date(e.timestamp).getTime();
    if (fromTs && Number.isFinite(fromTs) && ts < fromTs) return false;
    if (toTs && Number.isFinite(toTs) && ts > toTs) return false;
    if (
      q &&
      !e.actorName.toLowerCase().includes(q) &&
      !e.targetLabel.toLowerCase().includes(q) &&
      !e.action.toLowerCase().includes(q) &&
      !e.reason.toLowerCase().includes(q) &&
      !e.correlationId.toLowerCase().includes(q) &&
      !(e.category || '').toLowerCase().includes(q)
    ) {
      return false;
    }
    return true;
  });
}

export function verifyAuditLogIntegrity(
  db: PatchPilotDatabase,
  tenantId?: string
): AuditChainIntegrityReport {
  const activeTenantId = tenantId || safeGetTenantId();
  const chainFile = resolveAuditChainPath(db, activeTenantId, false);
  const issues: Array<{ auditId: string; reason: string }> = [];
  const ledgerById = new Map<string, AuditLedgerRecord>();
  let chainEntriesCount = 0;

  if (chainFile && fs.existsSync(chainFile)) {
    const raw = fs.readFileSync(chainFile, 'utf8');
    const lines = raw.split('\n').filter((l) => l.trim().length > 0);
    let expectedPrev = GENESIS_HASH;
    for (let idx = 0; idx < lines.length; idx++) {
      let rec: AuditLedgerRecord;
      try {
        rec = JSON.parse(lines[idx]) as AuditLedgerRecord;
      } catch {
        issues.push({ auditId: `line-${idx + 1}`, reason: 'Corrupted JSON ledger entry.' });
        continue;
      }
      chainEntriesCount++;
      if (rec.prevHash !== expectedPrev) {
        issues.push({
          auditId: rec.id || `line-${idx + 1}`,
          reason: `Chain discontinuity at entry ${idx + 1}: previous hash mismatch.`,
        });
      }
      const recomputed = computeAuditEventHash(rec, rec.prevHash);
      if (rec.integrityHash !== recomputed) {
        issues.push({
          auditId: rec.id || `line-${idx + 1}`,
          reason: `SHA-256 digest mismatch at entry ${idx + 1} (ledger payload altered).`,
        });
      }
      ledgerById.set(rec.id, rec);
      expectedPrev = rec.integrityHash || expectedPrev;
    }
  }

  let verifiedCount = 0;
  let unlinkedLegacyCount = 0;

  for (const ev of db.auditLog) {
    const ledger = ledgerById.get(ev.id);
    if (ledger) {
      const dbHash = computeAuditEventHash(ev, ledger.prevHash);
      if (dbHash !== ledger.integrityHash) {
        issues.push({
          auditId: ev.id,
          reason: 'Database audit record no longer matches immutable SHA-256 ledger digest.',
        });
      } else {
        verifiedCount++;
      }
    } else if (ev.integrityHash && ev.prevHash) {
      const recomputed = computeAuditEventHash(ev, ev.prevHash);
      if (recomputed !== ev.integrityHash) {
        issues.push({
          auditId: ev.id,
          reason: 'In-memory audit event digest does not match recorded prevHash.',
        });
      } else {
        verifiedCount++;
      }
    } else {
      unlinkedLegacyCount++;
    }
  }

  const tamperedCount = issues.length;
  return {
    totalAuditEvents: db.auditLog.length,
    chainEntriesCount,
    verifiedCount,
    unlinkedLegacyCount,
    tamperedCount,
    intact: tamperedCount === 0,
    lastVerifiedAt: new Date().toISOString(),
    issues: issues.slice(0, 50),
  };
}
