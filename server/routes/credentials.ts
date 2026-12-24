import crypto from 'node:crypto';
import { Router } from 'express';
import {
  buildVaultedSecretPayload,
  CREDENTIAL_PROTOCOL_CATALOG,
  doesAssetMatchCredential,
  getProtocolDefinition,
  hasRequiredSecretsForProtocol,
  isValidCredentialProtocol,
  sanitizePrivilegeEscalation,
  sanitizeSnmpV3Config,
  type VaultedSecretPayload,
} from '../../shared/credentials.ts';
import type { AssetType, CredentialProtocol, CredentialRef, SnmpV3Config } from '../../shared/types.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import { type AuthedRequest, requireAuth, requireRole } from '../security/middleware.ts';
import { deleteVaultSecret, storeVaultSecret } from '../security/vault.ts';
import { registerCredentialActionRoutes } from './credentials/actionRoutes.ts';
import {
  computeExpiresAtIso,
  computeNonReversibleFingerprint,
  enrichCredentialForClient,
  validateEndpointUrl,
  validatePort,
  validateRotationDays,
  validateTargetAssetTypes,
  validateTargetSites,
} from './credentials/helpers.ts';

interface CredentialCreateBody {
  name?: string;
  description?: string;
  protocol?: CredentialProtocol;
  username?: string;
  domain?: string;
  port?: number;
  useTls?: boolean;
  privilegeEscalation?: string;
  snmpConfig?: Partial<SnmpV3Config>;
  endpointUrl?: string;
  scope?: string;
  targetAssetTypes?: AssetType[];
  targetSites?: string[];
  rotationIntervalDays?: number;
  expiresAt?: string | null;
  secrets?: Partial<VaultedSecretPayload>;
  secretMaterial?: string;
  bindAssetIds?: string[];
}

export function createCredentialsRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  const requireAdmin = requireRole(['Administrator']);
  const requireOperatorOrAdmin = requireRole(['Administrator', 'Operator']);

  router.get('/credentials/protocols', (_req, res) => {
    res.json({ protocols: CREDENTIAL_PROTOCOL_CATALOG });
  });

  router.get('/credentials', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const tenantId = req.tenantId!;
    const credentials = db.credentialRefs.map((c) => enrichCredentialForClient(c, tenantId, db.assets));
    res.json({ credentials });
  });

  router.post('/credentials', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const body = (req.body || {}) as CredentialCreateBody;

    const name = typeof body.name === 'string' ? body.name.trim().slice(0, 80) : '';
    if (!name || !body.protocol || !isValidCredentialProtocol(body.protocol)) {
      res.status(400).json({ error: 'Valid name and supported credential protocol are required.' });
      return;
    }

    const def = getProtocolDefinition(body.protocol);
    const useTls = typeof body.useTls === 'boolean' ? body.useTls : def.defaultTls;
    let endpointUrl: string | undefined;
    let port: number;
    let rotationIntervalDays: number;
    try {
      endpointUrl = validateEndpointUrl(body.endpointUrl);
      const defaultPort = useTls && def.tlsPort ? def.tlsPort : def.defaultPort;
      port = validatePort(body.port, defaultPort);
      rotationIntervalDays = validateRotationDays(body.rotationIntervalDays, 90);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid credential parameters.' });
      return;
    }

    const snmpConfig = def.supportsSnmpConfig ? sanitizeSnmpV3Config(body.snmpConfig) : undefined;
    const secretPayload = buildVaultedSecretPayload({
      secrets: body.secrets,
      secretMaterial: body.secretMaterial,
      protocol: body.protocol,
    });
    const secretCheck = hasRequiredSecretsForProtocol(body.protocol, secretPayload, snmpConfig);
    if (!secretCheck.ok) {
      res.status(400).json({
        error: `Missing required secret material: ${secretCheck.missingLabels.join(', ')}.`,
      });
      return;
    }

    const now = new Date().toISOString();
    const vaultKeyId = `vault-${crypto.randomUUID().slice(0, 8)}`;
    const serializedSecret =
      Object.keys(secretPayload).length > 0
        ? JSON.stringify(secretPayload)
        : JSON.stringify({ rawSecret: 'kms-gmsa-delegated' });
    const { keyVersion } = storeVaultSecret(vaultKeyId, serializedSecret, tenantId);

    const explicitExpires =
      typeof body.expiresAt === 'string' && Number.isFinite(Date.parse(body.expiresAt))
        ? new Date(body.expiresAt).toISOString()
        : computeExpiresAtIso(now, rotationIntervalDays);
    const targetSites = validateTargetSites(body.targetSites);

    const ref: CredentialRef = {
      id: `cred-${crypto.randomUUID().slice(0, 8)}`,
      name,
      ...(typeof body.description === 'string' && body.description.trim()
        ? { description: body.description.trim().slice(0, 240) }
        : {}),
      protocol: body.protocol,
      category: def.category,
      authType: def.authType,
      ...(def.supportsUsername && typeof body.username === 'string' && body.username.trim()
        ? { username: body.username.trim().slice(0, 120) }
        : {}),
      ...(def.supportsDomain && typeof body.domain === 'string' && body.domain.trim()
        ? { domain: body.domain.trim().slice(0, 120) }
        : {}),
      port,
      useTls,
      ...(def.supportsEscalation
        ? { privilegeEscalation: sanitizePrivilegeEscalation(body.privilegeEscalation) }
        : {}),
      ...(snmpConfig ? { snmpConfig } : {}),
      ...(endpointUrl ? { endpointUrl } : {}),
      scope: typeof body.scope === 'string' && body.scope.trim() ? body.scope.trim().slice(0, 120) : 'Assigned Fleet Assets',
      targetAssetTypes: validateTargetAssetTypes(body.targetAssetTypes) ?? def.compatibleAssetTypes,
      ...(targetSites ? { targetSites } : {}),
      rotationIntervalDays,
      expiresAt: explicitExpires,
      rotatedAt: now,
      createdAt: now,
      vaultKeyId,
      secretPresent: true,
      keyVersion,
      fingerprint: computeNonReversibleFingerprint(secretPayload),
      lastVerifiedAt: null,
      lastVerifiedStatus: 'Untested',
      lastVerifiedDetail: null,
    };

    db.credentialRefs.unshift(ref);

    if (db.wizardProgress?.credentialsPending) {
      db.wizardProgress.credentialsPending = false;
      db.wizardProgress.savedAt = now;
      appendAudit(
        db,
        actor,
        'CREDENTIALS_PENDING_CLEARED',
        'SetupWizard',
        'wizard',
        'Workspace credential status',
        'Credentials Pending',
        'Credentials configured',
        `Cleared Credentials Pending flag after saving "${ref.name}"`
      );
    }

    let boundCount = 0;
    if (Array.isArray(body.bindAssetIds)) {
      const explicitIds = new Set(body.bindAssetIds.map((x) => String(x).trim()).filter(Boolean));
      for (const a of db.assets) {
        if (explicitIds.has(a.id)) {
          a.credentialRefId = ref.id;
          boundCount++;
        }
      }
    } else {
      for (const a of db.assets) {
        if (!a.credentialRefId && doesAssetMatchCredential(a, ref)) {
          a.credentialRefId = ref.id;
          boundCount++;
        }
      }
    }

    appendAudit(
      db,
      actor,
      'CREDENTIAL_REF_CREATED',
      'CredentialRef',
      ref.id,
      ref.name,
      'None',
      `${ref.protocol} · ${ref.authType} (${ref.vaultKeyId} v${keyVersion}${boundCount ? `, ${boundCount} bound` : ''})`,
      'Encrypted credential profile persisted in server-side AES-256-GCM vault'
    );
    persistDatabase();
    res.status(201).json({
      credentialRef: enrichCredentialForClient(ref, tenantId, db.assets),
      credentialsPending: false,
    });
  });

  router.patch('/credentials/:id', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const ref = db.credentialRefs.find((c) => c.id === req.params.id);
    if (!ref) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }

    const body = (req.body || {}) as Omit<CredentialCreateBody, 'secrets' | 'secretMaterial' | 'bindAssetIds'>;
    if (body.protocol !== undefined && !isValidCredentialProtocol(body.protocol)) {
      res.status(400).json({ error: 'Unsupported credential protocol.' });
      return;
    }

    const nextProtocol = body.protocol ?? ref.protocol;
    const def = getProtocolDefinition(nextProtocol);
    let nextEndpointUrl = ref.endpointUrl;
    let nextPort = ref.port ?? def.defaultPort;
    let nextRotationDays = ref.rotationIntervalDays ?? 90;

    try {
      if (body.endpointUrl !== undefined) nextEndpointUrl = validateEndpointUrl(body.endpointUrl);
      if (body.port !== undefined) nextPort = validatePort(body.port, def.defaultPort);
      if (body.rotationIntervalDays !== undefined) {
        nextRotationDays = validateRotationDays(body.rotationIntervalDays, 90);
      }
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid credential parameters.' });
      return;
    }

    const prev = `${ref.name} · ${ref.protocol} · ${ref.scope}`;
    if (body.name?.trim()) ref.name = body.name.trim().slice(0, 80);
    if (body.description !== undefined) {
      ref.description = body.description.trim() ? body.description.trim().slice(0, 240) : undefined;
    }
    ref.protocol = nextProtocol;
    ref.category = def.category;
    ref.authType = def.authType;
    ref.port = nextPort;
    if (typeof body.useTls === 'boolean') ref.useTls = body.useTls;
    if (body.username !== undefined) {
      ref.username = body.username.trim() ? body.username.trim().slice(0, 120) : undefined;
    }
    if (body.domain !== undefined) {
      ref.domain = body.domain.trim() ? body.domain.trim().slice(0, 120) : undefined;
    }
    if (def.supportsEscalation && body.privilegeEscalation !== undefined) {
      ref.privilegeEscalation = sanitizePrivilegeEscalation(body.privilegeEscalation);
    } else if (!def.supportsEscalation) {
      delete ref.privilegeEscalation;
    }
    if (def.supportsSnmpConfig && body.snmpConfig !== undefined) {
      ref.snmpConfig = sanitizeSnmpV3Config(body.snmpConfig);
    } else if (!def.supportsSnmpConfig) {
      delete ref.snmpConfig;
    }
    ref.endpointUrl = def.supportsEndpointUrl ? nextEndpointUrl : undefined;
    if (typeof body.scope === 'string' && body.scope.trim()) ref.scope = body.scope.trim().slice(0, 120);
    if (body.targetAssetTypes !== undefined) ref.targetAssetTypes = validateTargetAssetTypes(body.targetAssetTypes);
    if (body.targetSites !== undefined) ref.targetSites = validateTargetSites(body.targetSites);
    if (body.rotationIntervalDays !== undefined) {
      ref.rotationIntervalDays = nextRotationDays;
      ref.expiresAt = computeExpiresAtIso(ref.rotatedAt, nextRotationDays);
    }
    if (body.expiresAt !== undefined) {
      ref.expiresAt =
        body.expiresAt && Number.isFinite(Date.parse(body.expiresAt))
          ? new Date(body.expiresAt).toISOString()
          : null;
    }

    appendAudit(
      db,
      actor,
      'CREDENTIAL_REF_UPDATED',
      'CredentialRef',
      ref.id,
      ref.name,
      prev,
      `${ref.name} · ${ref.protocol} · ${ref.scope}`,
      'Administrator updated credential profile metadata'
    );
    persistDatabase();
    res.json({ credentialRef: enrichCredentialForClient(ref, tenantId, db.assets) });
  });

  registerCredentialActionRoutes(router, requireAdmin, requireOperatorOrAdmin);

  router.delete('/credentials/:id', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const idx = db.credentialRefs.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }
    const [removed] = db.credentialRefs.splice(idx, 1);
    deleteVaultSecret(removed.vaultKeyId, tenantId);
    let clearedAssets = 0;
    for (const a of db.assets) {
      if (a.credentialRefId === removed.id) {
        a.credentialRefId = null;
        clearedAssets++;
      }
    }
    appendAudit(
      db,
      actor,
      'CREDENTIAL_REF_DELETED',
      'CredentialRef',
      removed.id,
      removed.name,
      removed.vaultKeyId,
      `Deleted from vault (${clearedAssets} asset unlinked)`,
      'Administrator removed vaulted credential profile'
    );
    persistDatabase();
    res.json({ ok: true, clearedAssets });
  });

  return router;
}
