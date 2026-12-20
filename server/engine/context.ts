import crypto from 'node:crypto';
import type { Asset, AuditEvent, PatchPilotDatabase, UserAccount } from '../../shared/types.ts';
import { isAssetReachableAndFresh as sharedIsAssetReachableAndFresh } from '../../shared/compliance.ts';
import { getCurrentTenantId, getTenantDatabase, persistTenantDatabase } from '../storage.ts';

export function getDatabase(): PatchPilotDatabase {
  return getTenantDatabase(getCurrentTenantId());
}

export function persistDatabase(): void {
  persistTenantDatabase(getCurrentTenantId());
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
  return evt;
}

export function isAssetReachableAndFresh(asset: Asset, staleHours: number): boolean {
  return sharedIsAssetReachableAndFresh(asset, staleHours);
}
