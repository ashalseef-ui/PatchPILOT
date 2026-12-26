import type { Response } from 'express';
import type { PatchPilotDatabase } from '../../shared/types/index.ts';
export { isAssetReachableAndFresh } from '../../shared/compliance.ts';
export { appendAudit } from '../logging-audit/index.ts';
import { hasVaultSecret } from '../security/vault.ts';
import {
  createAutoPreChangeSnapshot,
  getCurrentTenantId,
  getTenantDatabase,
  isStorageInitialized,
  persistTenantDatabase,
} from '../storage/index.ts';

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

export function checkpointDatabaseBestEffort(options?: {
  skipPersist?: boolean;
  onCheckpoint?: () => void;
}): boolean {
  if (options?.onCheckpoint) {
    try {
      options.onCheckpoint();
    } catch (err) {
      console.warn('[engine] Custom checkpoint callback warning:', err instanceof Error ? err.message : err);
    }
  }
  if (options?.skipPersist || !isStorageInitialized()) {
    return false;
  }
  try {
    persistDatabase();
    return true;
  } catch (err) {
    console.warn('[engine] Checkpoint persistence warning:', err instanceof Error ? err.message : err);
    return false;
  }
}

export function createAutoSnapshotBestEffort(
  reason: string,
  options?: { skipPersist?: boolean; maxSnapshots?: number; minIntervalMs?: number }
): void {
  if (options?.skipPersist || !isStorageInitialized()) return;
  try {
    createAutoPreChangeSnapshot(reason, {
      maxSnapshots: options?.maxSnapshots,
      minIntervalMs: options?.minIntervalMs,
    });
  } catch (err) {
    console.warn('[engine] Pre-change auto-snapshot warning:', err instanceof Error ? err.message : err);
  }
}
