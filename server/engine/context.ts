import type { Response } from 'express';
import type { PatchPilotDatabase } from '../../shared/types/index.ts';
export { isAssetReachableAndFresh } from '../../shared/compliance.ts';
export { appendAudit } from '../logging-audit/index.ts';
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
