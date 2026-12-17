import crypto from 'node:crypto';
import type { UserRole } from '../shared/types.ts';

// Session signing key sourced from env with secure runtime ephemeral fallback.
const SESSION_SECRET =
  process.env.PATCHPILOT_SESSION_SECRET && process.env.PATCHPILOT_SESSION_SECRET.length >= 16
    ? process.env.PATCHPILOT_SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

const CONNECTOR_SIGNING_SECRET =
  process.env.PATCHPILOT_CONNECTOR_SECRET && process.env.PATCHPILOT_CONNECTOR_SECRET.length >= 16
    ? process.env.PATCHPILOT_CONNECTOR_SECRET
    : crypto.randomBytes(32).toString('hex');

// Server-side encrypted secret vault map (never serialized to client responses).
const serverVault = new Map<string, { encryptedPayload: string; iv: string; tag: string }>();
const vaultMasterKey = crypto.createHash('sha256').update(SESSION_SECRET).digest();

export function storeVaultSecret(vaultKeyId: string, secretMaterial: string): void {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', vaultMasterKey, iv);
  const encrypted = Buffer.concat([cipher.update(secretMaterial, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  serverVault.set(vaultKeyId, {
    encryptedPayload: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
  });
}

export function hasVaultSecret(vaultKeyId: string): boolean {
  return serverVault.has(vaultKeyId);
}

// Initialize sample encrypted credential references on boot (only server-side vault entries).
export function initDefaultVaultEntries(): void {
  const defaults = [
    ['vault-winrm-prod', 'kerberos-svc-patchpilot-prod-ephemeral'],
    ['vault-winrm-corp', 'kerberos-svc-patchpilot-corp-ephemeral'],
    ['vault-snmpv3-net', 'snmpv3-sha256-aes128-ref'],
    ['vault-ssh-net', 'ed25519-netops-ephemeral'],
    ['vault-storage-api', 'storage-readonly-api-ref'],
  ];
  for (const [key, material] of defaults) {
    if (!serverVault.has(key)) {
      storeVaultSecret(key, material);
    }
  }
}

export interface SessionClaims {
  userId: string;
  role: UserRole;
  name: string;
  email: string;
  exp: number;
}

export function signSessionToken(claims: Omit<SessionClaims, 'exp'>, ttlMinutes = 480): string {
  const payload: SessionClaims = {
    ...claims,
    exp: Date.now() + ttlMinutes * 60 * 1000,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string | undefined | null): SessionClaims | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const decoded = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as SessionClaims;
    if (!decoded.exp || decoded.exp < Date.now()) return null;
    return decoded;
  } catch {
    return null;
  }
}

export interface ConnectorTokenClaims {
  connectorId: string;
  site: string;
  exp: number;
}

export function issueConnectorToken(connectorId: string, site: string, ttlMinutes = 60): {
  token: string;
  expiresAt: string;
} {
  const exp = Date.now() + ttlMinutes * 60 * 1000;
  const payload: ConnectorTokenClaims = { connectorId, site, exp };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', CONNECTOR_SIGNING_SECRET)
    .update(encoded)
    .digest('base64url');
  return {
    token: `ppc_${encoded}.${sig}`,
    expiresAt: new Date(exp).toISOString(),
  };
}

export function verifyConnectorToken(token: string | undefined | null): ConnectorTokenClaims | null {
  if (!token || !token.startsWith('ppc_')) return null;
  const raw = token.slice(4);
  const parts = raw.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', CONNECTOR_SIGNING_SECRET)
    .update(encoded)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const claims = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    ) as ConnectorTokenClaims;
    if (!claims.exp || claims.exp < Date.now()) return null;
    return claims;
  } catch {
    return null;
  }
}
