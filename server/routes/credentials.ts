import crypto from 'node:crypto';
import net from 'node:net';
import { Router } from 'express';
import {
  buildVaultedSecretPayload,
  computeCredentialRotationHealth,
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
import { probeSnmpV3Udp } from '../adapters.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import { type AuthedRequest, requireAuth, requireRole, VALID_ASSET_TYPES } from '../middleware.ts';
import {
  deleteVaultSecret,
  getVaultSecret,
  hasVaultSecret,
  storeVaultSecret,
} from '../vault.ts';

function validateEndpointUrl(raw?: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Endpoint URL must be a valid http:// or https:// URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Endpoint URL must use http:// or https:// scheme.');
  }
  return parsed.toString().slice(0, 300);
}

function validatePort(raw: unknown, fallback: number): number {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error('Port must be an integer between 1 and 65535.');
  }
  return n;
}

function validateRotationDays(raw: unknown, fallback = 90): number {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > 3650) {
    throw new Error('Rotation interval must be between 0 and 3650 days.');
  }
  return Math.floor(n);
}

function validateTargetAssetTypes(raw: unknown): AssetType[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const filtered = raw.filter(
    (t): t is AssetType => typeof t === 'string' && VALID_ASSET_TYPES.includes(t as AssetType)
  );
  return Array.from(new Set(filtered));
}

function validateTargetSites(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const clean = raw
    .map((s) => (typeof s === 'string' ? s.trim().slice(0, 80) : ''))
    .filter(Boolean);
  return Array.from(new Set(clean)).slice(0, 30);
}

function computeNonReversibleFingerprint(payload: VaultedSecretPayload | string): string {
  const material = typeof payload === 'string' ? payload : JSON.stringify(payload);
  return `sha256:${crypto.createHash('sha256').update(material, 'utf8').digest('hex').slice(0, 12)}`;
}

function computeExpiresAtIso(rotatedAtIso: string, rotationIntervalDays: number): string | null {
  if (!rotationIntervalDays || rotationIntervalDays <= 0) return null;
  const baseMs = Date.parse(rotatedAtIso);
  if (!Number.isFinite(baseMs)) return null;
  return new Date(baseMs + rotationIntervalDays * 86_400_000).toISOString();
}

function parseTargetHost(rawHost: string): { host: string; explicitPort?: number } {
  const trimmed = rawHost.trim();
  const match = trimmed.match(/^([^:\[\]]+):(\d{1,5})$/);
  if (match) {
    const p = Number(match[2]);
    if (p >= 1 && p <= 65535) {
      return { host: match[1], explicitPort: p };
    }
  }
  return { host: trimmed };
}

function isDisallowedProbeHost(host: string): boolean {
  const clean = host.trim().toLowerCase();
  if (!clean) return true;
  if (/[\0\s/\\;|&$`'"<>]/.test(clean)) return true;
  // Block cloud instance metadata service IP to prevent metadata SSRF during probe tests
  if (clean === '169.254.169.254' || clean === 'metadata.google.internal') return true;
  return false;
}

function probeTcpSocket(
  host: string,
  port: number,
  timeoutMs = 2500
): Promise<{ reachable: boolean; latencyMs: number; error?: string }> {
  const start = Date.now();
  const cleanHost = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: cleanHost, port });
    let settled = false;
    const finish = (reachable: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ reachable, latencyMs: Date.now() - start, error });
    };
    socket.setTimeout(timeoutMs);
    socket.on('connect', () => finish(true));
    socket.on('timeout', () => finish(false, `TCP/${port} timed out after ${timeoutMs}ms`));
    socket.on('error', (err: NodeJS.ErrnoException) =>
      finish(false, `TCP/${port} ${err.code || 'ERROR'}: ${err.message}`)
    );
  });
}

function enrichCredentialForClient(
  cred: CredentialRef,
  tenantId: string,
  assets: Array<{ id: string; credentialRefId: string | null }>
) {
  const def = getProtocolDefinition(cred.protocol);
  const secretPresent = hasVaultSecret(cred.vaultKeyId, tenantId);
  const rotation = computeCredentialRotationHealth({ ...cred, secretPresent });
  const boundAssetIds = assets.filter((a) => a.credentialRefId === cred.id).map((a) => a.id);
  return {
    ...cred,
    category: cred.category || def.category,
    authType: cred.authType || def.authType,
    port: cred.port ?? (cred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort),
    useTls: cred.useTls ?? def.defaultTls,
    rotationIntervalDays: cred.rotationIntervalDays ?? 90,
    secretPresent,
    rotationHealth: rotation.status,
    daysSinceRotated: rotation.daysSinceRotated,
    daysUntilDue: rotation.daysUntilDue,
    effectiveExpiresAt: rotation.effectiveExpiresAt,
    boundAssetIds,
    boundAssetCount: boundAssetIds.length,
  };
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
    const body = (req.body || {}) as {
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
    };

    const name = typeof body.name === 'string' ? body.name.trim().slice(0, 80) : '';
    if (!name || !body.protocol || !isValidCredentialProtocol(body.protocol)) {
      res.status(400).json({ error: 'Valid name and supported credential protocol are required.' });
      return;
    }

    const def = getProtocolDefinition(body.protocol);

    let endpointUrl: string | undefined;
    let port: number;
    let rotationIntervalDays: number;
    try {
      endpointUrl = validateEndpointUrl(body.endpointUrl);
      const useTls = typeof body.useTls === 'boolean' ? body.useTls : def.defaultTls;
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

    const useTls = typeof body.useTls === 'boolean' ? body.useTls : def.defaultTls;
    const now = new Date().toISOString();
    const vaultKeyId = `vault-${crypto.randomUUID().slice(0, 8)}`;
    const serializedSecret =
      Object.keys(secretPayload).length > 0 ? JSON.stringify(secretPayload) : JSON.stringify({ rawSecret: 'kms-gmsa-delegated' });
    const { keyVersion } = storeVaultSecret(vaultKeyId, serializedSecret, tenantId);

    const explicitExpires =
      typeof body.expiresAt === 'string' && Number.isFinite(Date.parse(body.expiresAt))
        ? new Date(body.expiresAt).toISOString()
        : computeExpiresAtIso(now, rotationIntervalDays);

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
      ...(validateTargetSites(body.targetSites) ? { targetSites: validateTargetSites(body.targetSites) } : {}),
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

    let boundCount = 0;
    if (Array.isArray(body.bindAssetIds) && body.bindAssetIds.length > 0) {
      const bindSet = new Set(body.bindAssetIds.map((x) => String(x).trim()).filter(Boolean));
      for (const a of db.assets) {
        if (bindSet.has(a.id)) {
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

    const body = (req.body || {}) as {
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
    };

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
      if (body.endpointUrl !== undefined) {
        nextEndpointUrl = validateEndpointUrl(body.endpointUrl);
      }
      if (body.port !== undefined) {
        nextPort = validatePort(body.port, def.defaultPort);
      }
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
    if (typeof body.scope === 'string' && body.scope.trim()) {
      ref.scope = body.scope.trim().slice(0, 120);
    }
    if (body.targetAssetTypes !== undefined) {
      ref.targetAssetTypes = validateTargetAssetTypes(body.targetAssetTypes);
    }
    if (body.targetSites !== undefined) {
      ref.targetSites = validateTargetSites(body.targetSites);
    }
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
    res.json({
      credentialRef: enrichCredentialForClient(ref, tenantId, db.assets),
    });
  });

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

    const serialized = JSON.stringify(secretPayload);
    const { keyVersion } = storeVaultSecret(ref.vaultKeyId, serialized, tenantId);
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
    res.json({
      credentialRef: enrichCredentialForClient(ref, tenantId, db.assets),
    });
  });

  router.post('/credentials/:id/test', requireOperatorOrAdmin, async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const ref = db.credentialRefs.find((c) => c.id === req.params.id);
    if (!ref) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }

    const body = (req.body || {}) as {
      assetId?: string;
      targetHost?: string;
      port?: number;
    };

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
      const rawCandidate = targetAsset.ipAddresses[0] || targetAsset.hostname;
      const parsed = parseTargetHost(rawCandidate);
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

    let transportProbe: {
      tested: boolean;
      target?: string;
      port?: number;
      transport?: 'TCP' | 'UDP';
      reachable?: boolean;
      latencyMs?: number;
      detail?: string;
    } = { tested: false };

    if (probeTarget) {
      if (def.transport === 'UDP' || probePort === 161) {
        const udp = await probeSnmpV3Udp(probeTarget, probePort, 2500);
        transportProbe = {
          tested: true,
          target: probeTarget,
          port: probePort,
          transport: 'UDP',
          reachable: udp.reachable,
          latencyMs: udp.latencyMs,
          detail: udp.reachable
            ? `UDP/${probePort} ${ref.protocol} handshake responded (${udp.latencyMs}ms)`
            : udp.error || `UDP/${probePort} no response`,
        };
      } else {
        const tcp = await probeTcpSocket(probeTarget, probePort, 2500);
        transportProbe = {
          tested: true,
          target: probeTarget,
          port: probePort,
          transport: 'TCP',
          reachable: tcp.reachable,
          latencyMs: tcp.latencyMs,
          detail: tcp.reachable
            ? `TCP/${probePort} (${ref.protocol}) reachable (${tcp.latencyMs}ms)`
            : tcp.error || `TCP/${probePort} unreachable`,
        };
      }
    }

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
  });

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

    let boundCount = 0;
    let unassignedCount = 0;

    if (body.autoMatch) {
      for (const a of db.assets) {
        if (!body.overwriteExisting && a.credentialRefId && a.credentialRefId !== ref.id) {
          continue;
        }
        if (doesAssetMatchCredential(a, ref)) {
          if (a.credentialRefId !== ref.id) {
            a.credentialRefId = ref.id;
            boundCount++;
          }
        }
      }
    } else {
      const targetIds = new Set(
        (Array.isArray(body.assetIds) ? body.assetIds : [])
          .map((x) => (typeof x === 'string' ? x.trim() : ''))
          .filter(Boolean)
      );
      const mode = body.mode || 'replace';

      if (mode === 'replace') {
        for (const a of db.assets) {
          if (targetIds.has(a.id)) {
            if (a.credentialRefId !== ref.id) boundCount++;
            a.credentialRefId = ref.id;
          } else if (a.credentialRefId === ref.id) {
            a.credentialRefId = null;
            unassignedCount++;
          }
        }
      } else if (mode === 'add') {
        for (const a of db.assets) {
          if (targetIds.has(a.id)) {
            if (a.credentialRefId !== ref.id) boundCount++;
            a.credentialRefId = ref.id;
          }
        }
      } else if (mode === 'unassign') {
        for (const a of db.assets) {
          if (targetIds.has(a.id) && a.credentialRefId === ref.id) {
            a.credentialRefId = null;
            unassignedCount++;
          }
        }
      }
    }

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
