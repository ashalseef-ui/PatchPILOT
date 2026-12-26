import crypto from 'node:crypto';
import type { Response } from 'express';
import type { AuditEvent, PatchPilotDatabase, UserAccount } from '../../shared/types/index.ts';
export { isAssetReachableAndFresh } from '../../shared/compliance.ts';
import { hasVaultSecret } from '../security/vault.ts';
import { getCurrentTenantId, getTenantDatabase, persistTenantDatabase } from '../storage/index.ts';

export const CREDENTIALS_REQUIRED_ERROR =
  'No credentials are configured. Add at least one credential profile with a saved secret in Credentials before running scans or other tasks.';

export function hasUsableVaultCredentials(
  db: PatchPilotDatabase,
  tenantId: string
): boolean {
  return (db.credentialRefs ?? []).some((c) => hasVaultSecret(c.vaultKeyId, tenantId));
}

export function requireVaultCredentials(
  db: PatchPilotDatabase,
  tenantId: string,
  res: Response,
  opts?: { allowInline?: boolean }
): boolean {
  if (opts?.allowInline || hasUsableVaultCredentials(db, tenantId)) {
    return true;
  }
  res.status(400).json({
    error: CREDENTIALS_REQUIRED_ERROR,
    code: 'CREDENTIALS_REQUIRED',
  });
  return false;
}

export function getDatabase(): PatchPilotDatabase {
  return getTenantDatabase(getCurrentTenantId());
}

export function persistDatabase(): void {
  persistTenantDatabase(getCurrentTenantId());
}

const MAX_AUDIT_LOG_EVENTS = 5000;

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
  const evt: AuditEvent = {
    id: `aud-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    actorUserId: actor.id,
    actorName: actor.name,
    actorRole: actor.role,
    action,
    targetType,
    targetId,
    targetLabel,
    previousValue,
    newValue,
    reason,
    correlationId: correlationId || `corr-${crypto.randomUUID().slice(0, 8)}`,
  };
  db.auditLog.unshift(evt);
  if (db.auditLog.length > MAX_AUDIT_LOG_EVENTS) {
    db.auditLog.length = MAX_AUDIT_LOG_EVENTS;
  }
  return evt;
}
