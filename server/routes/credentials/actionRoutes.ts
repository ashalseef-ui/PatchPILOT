import type { RequestHandler, Router } from 'express';
import {
  buildVaultedSecretPayload,
  doesAssetMatchCredential,
  getProtocolDefinition,
  hasRequiredSecretsForProtocol,
  type VaultedSecretPayload,
} from '../../../shared/credentials.ts';
import type { CredentialRef } from '../../../shared/types/index.ts';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import { asyncHandler, type AuthedRequest } from '../../security/middleware.ts';
import { getVaultSecret, storeVaultSecret } from '../../security/vault.ts';
import {
  computeExpiresAtIso,
  computeNonReversibleFingerprint,
  enrichCredentialForClient,
  executeTransportProbe,
  isDisallowedProbeHost,
  parseTargetHost,
  type TransportProbeResult,
  validatePort,
} from './helpers.ts';

function applyAssetBindings(
  assets: Array<{ id: string; credentialRefId: string | null } & Parameters<typeof doesAssetMatchCredential>[0]>,
  ref: CredentialRef,
  body: {
    assetIds?: string[];
    mode?: 'add' | 'replace' | 'unassign';
    autoMatch?: boolean;
    overwriteExisting?: boolean;
  }
): { boundCount: number; unassignedCount: number } {
  let boundCount = 0;
  let unassignedCount = 0;

  if (body.autoMatch) {
    for (const a of assets) {
      if (!body.overwriteExisting && a.credentialRefId && a.credentialRefId !== ref.id) {
        continue;
      }
      if (doesAssetMatchCredential(a, ref) && a.credentialRefId !== ref.id) {
        a.credentialRefId = ref.id;
        boundCount++;
      }
    }
    return { boundCount, unassignedCount };
  }

  const targetIds = new Set(
    (Array.isArray(body.assetIds) ? body.assetIds : [])
      .map((x) => (typeof x === 'string' ? x.trim() : ''))
      .filter(Boolean)
  );
  const mode = body.mode || 'replace';

  for (const a of assets) {
    const targeted = targetIds.has(a.id);
    if (mode === 'replace') {
      if (targeted) {
        if (a.credentialRefId !== ref.id) boundCount++;
        a.credentialRefId = ref.id;
      } else if (a.credentialRefId === ref.id) {
        a.credentialRefId = null;
        unassignedCount++;
      }
    } else if (mode === 'add' && targeted) {
      if (a.credentialRefId !== ref.id) boundCount++;
      a.credentialRefId = ref.id;
    } else if (mode === 'unassign' && targeted && a.credentialRefId === ref.id) {
      a.credentialRefId = null;
      unassignedCount++;
    }
  }

  return { boundCount, unassignedCount };
}

export function registerCredentialActionRoutes(
  router: Router,
  requireAdmin: RequestHandler,
  requireOperatorOrAdmin: RequestHandler
): void {
  router.post('/credentials/:id/rotate', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const ref = db.credentialRefs.find((c) => c.id === req.params.id);
    if (!ref) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }
    const body = (req.body || {}) as {
      secretMaterial?: string;
      secrets?: Partial<VaultedSecretPayload>;
      reason?: string;
    };

    const secretPayload = buildVaultedSecretPayload({
      secrets: body.secrets,
      secretMaterial: body.secretMaterial,
      protocol: ref.protocol,
    });
    const secretCheck = hasRequiredSecretsForProtocol(ref.protocol, secretPayload, ref.snmpConfig);
    if (!secretCheck.ok) {
      res.status(400).json({
        error: `New secret material is required: ${secretCheck.missingLabels.join(', ')}.`,
      });
      return;
    }

    const { keyVersion } = storeVaultSecret(ref.vaultKeyId, JSON.stringify(secretPayload), tenantId);
    const now = new Date().toISOString();
    ref.rotatedAt = now;
    ref.secretPresent = true;
    ref.keyVersion = keyVersion;
    ref.fingerprint = computeNonReversibleFingerprint(secretPayload);
    ref.expiresAt = computeExpiresAtIso(now, ref.rotationIntervalDays ?? 90);
    ref.lastVerifiedAt = now;
    ref.lastVerifiedStatus = 'Verified';
    ref.lastVerifiedDetail = `Rotated and AES-256-GCM encrypted (v${keyVersion})`;

    appendAudit(
      db,
      actor,
      'CREDENTIAL_REF_ROTATED',
      'CredentialRef',
      ref.id,
      ref.name,
      'Previous secret version',
      `Vault v${keyVersion} (${ref.fingerprint})`,
      body.reason?.trim() || 'Administrator rotated encrypted credential secret'
    );
    persistDatabase();
    res.json({ credentialRef: enrichCredentialForClient(ref, tenantId, db.assets) });
  });

  router.post('/credentials/:id/test', requireOperatorOrAdmin, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const ref = db.credentialRefs.find((c) => c.id === req.params.id);
    if (!ref) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }

    const body = (req.body || {}) as { assetId?: string; targetHost?: string; port?: number };
    const rawSecret = getVaultSecret(ref.vaultKeyId, tenantId);
    if (!rawSecret || rawSecret.length === 0) {
      ref.secretPresent = false;
      ref.lastVerifiedAt = new Date().toISOString();
      ref.lastVerifiedStatus = 'Failed';
      ref.lastVerifiedDetail = 'Vaulted secret missing or unreadable';
      appendAudit(
        db,
        actor,
        'CREDENTIAL_REF_TEST_FAILED',
        'CredentialRef',
        ref.id,
        ref.name,
        ref.vaultKeyId,
        'Vault entry missing or unreadable',
        'Credential vault integrity verification failed'
      );
      persistDatabase();
      res.status(400).json({ error: 'Vaulted secret is missing or cannot be decrypted.' });
      return;
    }

    const def = getProtocolDefinition(ref.protocol);
    const reqCheck = hasRequiredSecretsForProtocol(ref.protocol, rawSecret, ref.snmpConfig);
    if (!reqCheck.ok) {
      res.status(400).json({
        error: `Vault decrypted, but protocol requires: ${reqCheck.missingLabels.join(', ')}.`,
      });
      return;
    }

    const now = new Date().toISOString();
    let probeTarget: string | null = null;
    let probePort = ref.port ?? (ref.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);

    if (body.assetId) {
      const targetAsset = db.assets.find((a) => a.id === body.assetId);
      if (!targetAsset) {
        res.status(404).json({ error: 'Target asset not found.' });
        return;
      }
      const parsed = parseTargetHost(targetAsset.ipAddresses[0] || targetAsset.hostname);
      if (isDisallowedProbeHost(parsed.host)) {
        res.status(400).json({ error: 'Target asset host is invalid or restricted.' });
        return;
      }
      probeTarget = parsed.host;
      if (parsed.explicitPort) probePort = parsed.explicitPort;
    } else if (typeof body.targetHost === 'string' && body.targetHost.trim()) {
      const parsed = parseTargetHost(body.targetHost);
      if (isDisallowedProbeHost(parsed.host)) {
        res.status(400).json({ error: 'Target host is invalid or restricted.' });
        return;
      }
      probeTarget = parsed.host;
      if (parsed.explicitPort) probePort = parsed.explicitPort;
    } else if (!body.assetId && !body.targetHost && ref.endpointUrl && body.port !== undefined) {
      try {
        const u = new URL(ref.endpointUrl);
        if (!isDisallowedProbeHost(u.hostname)) {
          probeTarget = u.hostname;
          probePort = u.port ? Number(u.port) : u.protocol === 'https:' ? 443 : 80;
        }
      } catch {
        // Skip URL probe if malformed
      }
    }

    if (body.port !== undefined) {
      try {
        probePort = validatePort(body.port, probePort);
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid port.' });
        return;
      }
    }

    const transportProbe: TransportProbeResult = probeTarget
      ? await executeTransportProbe({
          protocol: ref.protocol,
          transport: def.transport,
          target: probeTarget,
          port: probePort,
        })
      : { tested: false };

    const overallOk = transportProbe.tested ? Boolean(transportProbe.reachable) : true;
    ref.lastVerifiedAt = now;
    ref.lastVerifiedStatus = overallOk ? 'Verified' : 'Failed';
    ref.lastVerifiedDetail = transportProbe.tested
      ? transportProbe.detail || 'Endpoint probe completed'
      : `AES-256-GCM decrypt verified (${ref.protocol} v${ref.keyVersion ?? 1})`;

    appendAudit(
      db,
      actor,
      overallOk ? 'CREDENTIAL_REF_TEST_OK' : 'CREDENTIAL_REF_TEST_FAILED',
      'CredentialRef',
      ref.id,
      ref.name,
      ref.vaultKeyId,
      ref.lastVerifiedDetail,
      transportProbe.tested
        ? `Verified vault secret and probed ${probeTarget}:${probePort} (${ref.protocol})`
        : 'Verified vaulted credential encryption integrity (secret withheld)'
    );
    persistDatabase();

    res.json({
      ok: overallOk,
      keyVersion: ref.keyVersion ?? 1,
      byteLength: Buffer.byteLength(rawSecret, 'utf8'),
      verifiedAt: now,
      transportProbe,
      credentialRef: enrichCredentialForClient(ref, tenantId, db.assets),
    });
  }));

  router.post('/credentials/:id/assign', requireOperatorOrAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const ref = db.credentialRefs.find((c) => c.id === req.params.id);
    if (!ref) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }

    const body = (req.body || {}) as {
      assetIds?: string[];
      mode?: 'add' | 'replace' | 'unassign';
      autoMatch?: boolean;
      overwriteExisting?: boolean;
    };
    const { boundCount, unassignedCount } = applyAssetBindings(db.assets, ref, body);
    const totalBound = db.assets.filter((a) => a.credentialRefId === ref.id).length;

    appendAudit(
      db,
      actor,
      'CREDENTIAL_ASSETS_BOUND',
      'CredentialRef',
      ref.id,
      ref.name,
      'Asset credential bindings',
      `${totalBound} bound asset(s) (+${boundCount}, -${unassignedCount})`,
      body.autoMatch
        ? `Auto-matched compatible fleet assets for ${ref.protocol}`
        : `Updated asset credential assignments for ${ref.name}`
    );
    persistDatabase();

    res.json({
      boundCount,
      unassignedCount,
      totalBound,
      credentialRef: enrichCredentialForClient(ref, tenantId, db.assets),
    });
  });
}
