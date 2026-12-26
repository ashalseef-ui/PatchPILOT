import crypto from 'node:crypto';
import {
  computeCredentialRotationHealth,
  getProtocolDefinition,
  type VaultedSecretPayload,
} from '../../../shared/credentials.ts';
import type { AssetType, CredentialRef } from '../../../shared/types/index.ts';
import { probeSnmpV3Udp, probeTcpPort } from '../../adapters/index.ts';
import { VALID_ASSET_TYPES } from '../../security/middleware.ts';
import { hasVaultSecret } from '../../security/vault.ts';

export interface TransportProbeResult {
  tested: boolean;
  target?: string;
  port?: number;
  transport?: 'TCP' | 'UDP';
  reachable?: boolean;
  latencyMs?: number;
  detail?: string;
}

export function validateEndpointUrl(raw?: unknown): string | undefined {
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

export function validatePort(raw: unknown, fallback: number): number {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error('Port must be an integer between 1 and 65535.');
  }
  return n;
}

export function validateRotationDays(raw: unknown, fallback = 90): number {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > 3650) {
    throw new Error('Rotation interval must be between 0 and 3650 days.');
  }
  return Math.floor(n);
}

export function validateTargetAssetTypes(raw: unknown): AssetType[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const filtered = raw.filter(
    (t): t is AssetType => typeof t === 'string' && VALID_ASSET_TYPES.includes(t as AssetType)
  );
  return Array.from(new Set(filtered));
}

export function validateTargetSites(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const clean = raw
    .map((s) => (typeof s === 'string' ? s.trim().slice(0, 80) : ''))
    .filter(Boolean);
  return Array.from(new Set(clean)).slice(0, 30);
}

export function computeNonReversibleFingerprint(payload: VaultedSecretPayload | string): string {
  const material = typeof payload === 'string' ? payload : JSON.stringify(payload);
  return `sha256:${crypto.createHash('sha256').update(material, 'utf8').digest('hex').slice(0, 12)}`;
}

export function computeExpiresAtIso(rotatedAtIso: string, rotationIntervalDays: number): string | null {
  if (!rotationIntervalDays || rotationIntervalDays <= 0) return null;
  const baseMs = Date.parse(rotatedAtIso);
  if (!Number.isFinite(baseMs)) return null;
  return new Date(baseMs + rotationIntervalDays * 86_400_000).toISOString();
}

export function parseTargetHost(rawHost: string): { host: string; explicitPort?: number } {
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

export function isDisallowedProbeHost(host: string): boolean {
  const clean = host.trim().toLowerCase();
  if (!clean) return true;
  if (/[\0\s/\\;|&$`'"<>]/.test(clean)) return true;
  // Block cloud instance metadata service IP to prevent metadata probing
  if (clean === '169.254.169.254' || clean === 'metadata.google.internal') return true;
  return false;
}

export function enrichCredentialForClient(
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

export async function executeTransportProbe(params: {
  protocol: CredentialRef['protocol'];
  transport: string;
  target: string;
  port: number;
}): Promise<TransportProbeResult> {
  const { protocol, transport, target, port } = params;
  if (transport === 'UDP' || port === 161) {
    const udp = await probeSnmpV3Udp(target, port, 2500);
    return {
      tested: true,
      target,
      port,
      transport: 'UDP',
      reachable: udp.reachable,
      latencyMs: udp.latencyMs,
      detail: udp.reachable
        ? `UDP/${port} ${protocol} handshake responded (${udp.latencyMs}ms)`
        : udp.error || `UDP/${port} no response`,
    };
  }
  const tcp = await probeTcpPort(target, port, 2500);
  return {
    tested: true,
    target,
    port,
    transport: 'TCP',
    reachable: tcp.reachable,
    latencyMs: tcp.latencyMs,
    detail: tcp.reachable
      ? `TCP/${port} (${protocol}) reachable (${tcp.latencyMs}ms)`
      : tcp.error || `TCP/${port} unreachable`,
  };
}
