import type { Response } from 'express';
import type { PatchPilotDatabase } from '../../shared/types/index.ts';
import { requireVaultCredentials } from '../engine/context.ts';
import {
  buildEphemeralDomainCredentialContext,
  type VaultedCredentialContext,
} from '../remote-scan/index.ts';

/**
 * Validates an optional `targetAssetIds` array from a request body.
 * Returns `{ ok: true, targetAssetIds }` (where `undefined` means "all targets")
 * or writes an HTTP 400 response and returns `{ ok: false }`.
 */
export function parseOptionalTargetAssetIds(
  raw: unknown,
  res: Response,
  emptyMessage = 'Select at least one target device.'
): { ok: true; targetAssetIds: string[] | undefined } | { ok: false } {
  if (raw === undefined) {
    return { ok: true, targetAssetIds: undefined };
  }
  if (
    !Array.isArray(raw) ||
    !raw.every((id) => typeof id === 'string' && id.trim().length > 0 && id.length <= 128)
  ) {
    res.status(400).json({ error: 'targetAssetIds must be an array of valid asset IDs.' });
    return { ok: false };
  }
  const uniqueIds = Array.from(new Set(raw.map((id) => id.trim())));
  if (uniqueIds.length === 0) {
    res.status(400).json({ error: emptyMessage });
    return { ok: false };
  }
  return { ok: true, targetAssetIds: uniqueIds };
}

/**
 * Validates optional vaulted credential override + ephemeral inline domain credentials
 * and enforces `requireVaultCredentials`. On failure writes HTTP 400 and returns `null`.
 */
export function resolveActionCredentials(
  db: PatchPilotDatabase,
  tenantId: string,
  res: Response,
  body: {
    credentialRefId?: unknown;
    domainUsername?: unknown;
    domainPassword?: unknown;
  },
  options?: {
    allowWithoutVault?: boolean;
    skipVaultCheck?: boolean;
    notFoundMessage?: string;
  }
): {
  overrideCredentialRefId: string | null;
  ephemeralDomainCtx: VaultedCredentialContext | null;
} | null {
  const overrideCredentialRefId =
    typeof body.credentialRefId === 'string' && body.credentialRefId.trim()
      ? body.credentialRefId.trim()
      : null;

  if (
    overrideCredentialRefId &&
    !db.credentialRefs.some((c) => c.id === overrideCredentialRefId)
  ) {
    res.status(400).json({
      error: options?.notFoundMessage || 'Selected credential profile was not found.',
    });
    return null;
  }

  const { ctx: ephemeralDomainCtx, error: ephemeralErr } = buildEphemeralDomainCredentialContext(
    body.domainUsername,
    body.domainPassword
  );
  if (ephemeralErr) {
    res.status(400).json({ error: ephemeralErr });
    return null;
  }

  if (
    !options?.skipVaultCheck &&
    !requireVaultCredentials(db, tenantId, res, {
      allowInline: Boolean(ephemeralDomainCtx) || Boolean(options?.allowWithoutVault),
    })
  ) {
    return null;
  }

  return { overrideCredentialRefId, ephemeralDomainCtx };
}
