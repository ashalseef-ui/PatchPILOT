import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { UserRole } from '../../shared/types.ts';

const DATA_DIR = path.resolve(process.cwd(), process.env.PATCHPILOT_DATA_DIR?.trim() || 'data');
const KEYS_FILE = process.env.PATCHPILOT_KEYS_FILE?.trim()
  ? path.resolve(process.cwd(), process.env.PATCHPILOT_KEYS_FILE.trim())
  : path.join(DATA_DIR, '.patchpilot-keys.json');
const VAULT_FILE = path.join(DATA_DIR, 'vault-store.json');

interface PersistedKeyBundle {
  sessionSecret: string;
  connectorSecret: string;
  vaultKey: string;
  createdAt: string;
}

interface VaultEntry {
  encryptedPayload: string;
  iv: string;
  tag: string;
  tenantId: string;
  keyVersion: number;
  updatedAt: string;
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

function atomicWriteJsonRestricted(filePath: string, payload: unknown): void {
  ensureDataDir();
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmpFile = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  try {
    fs.writeFileSync(tmpFile, JSON.stringify(payload), { encoding: 'utf8', mode: 0o600 });
    try {
      fs.renameSync(tmpFile, filePath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EEXIST' || code === 'EPERM' || code === 'EBUSY') {
        if (fs.existsSync(filePath)) fs.rmSync(filePath, { force: true });
        fs.renameSync(tmpFile, filePath);
      } else {
        throw err;
      }
    }
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      // Windows filesystems ignore POSIX chmod
    }
  } finally {
    try {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    } catch {
      // Ignore already moved temp file
    }
  }
}

function loadOrCreatePersistedKeys(): {
  sessionSecret: string;
  connectorSecret: string;
  vaultKey: string;
  persistentKeysActive: boolean;
} {
  let persisted: Partial<PersistedKeyBundle> = {};
  if (fs.existsSync(KEYS_FILE)) {
    try {
      persisted = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8')) as Partial<PersistedKeyBundle>;
    } catch {
      persisted = {};
    }
  }

  const envSession = process.env.PATCHPILOT_SESSION_SECRET?.trim();
  const envConnector = process.env.PATCHPILOT_CONNECTOR_SECRET?.trim();
  const envVault = process.env.PATCHPILOT_VAULT_KEY?.trim();

  const sessionFromEnv = Boolean(envSession && envSession.length >= 16);
  const connectorFromEnv = Boolean(envConnector && envConnector.length >= 16);
  const vaultFromEnv = Boolean(envVault && envVault.length >= 16);

  let changed = false;
  const sessionSecret =
    sessionFromEnv && envSession
      ? envSession
      : persisted.sessionSecret && persisted.sessionSecret.length >= 32
        ? persisted.sessionSecret
        : (() => {
            changed = true;
            return crypto.randomBytes(32).toString('hex');
          })();

  const connectorSecret =
    connectorFromEnv && envConnector
      ? envConnector
      : persisted.connectorSecret && persisted.connectorSecret.length >= 32
        ? persisted.connectorSecret
        : (() => {
            changed = true;
            return crypto.randomBytes(32).toString('hex');
          })();

  const vaultKey =
    vaultFromEnv && envVault
      ? envVault
      : persisted.vaultKey && persisted.vaultKey.length >= 32
        ? persisted.vaultKey
        : (() => {
            changed = true;
            return crypto.randomBytes(32).toString('hex');
          })();

  let persistentKeysActive = true;
  if (changed && (!sessionFromEnv || !connectorFromEnv || !vaultFromEnv)) {
    try {
      atomicWriteJsonRestricted(KEYS_FILE, {
        sessionSecret: sessionFromEnv ? persisted.sessionSecret || '' : sessionSecret,
        connectorSecret: connectorFromEnv ? persisted.connectorSecret || '' : connectorSecret,
        vaultKey: vaultFromEnv ? persisted.vaultKey || '' : vaultKey,
        createdAt: persisted.createdAt || new Date().toISOString(),
      });
    } catch (err) {
      persistentKeysActive = false;
      console.error('[vault] Failed to persist server key bundle:', err);
    }
  }

  return { sessionSecret, connectorSecret, vaultKey, persistentKeysActive };
}

const resolvedKeys = loadOrCreatePersistedKeys();
const SESSION_SECRET = resolvedKeys.sessionSecret;
const CONNECTOR_SIGNING_SECRET = resolvedKeys.connectorSecret;
const vaultMasterKey = crypto.createHash('sha256').update(resolvedKeys.vaultKey).digest();

// Persistent encrypted secret vault map (never serialized to client responses).
const serverVault = new Map<string, VaultEntry>();

function loadVaultFromDisk(): void {
  if (!fs.existsSync(VAULT_FILE)) return;
  try {
    const raw = JSON.parse(fs.readFileSync(VAULT_FILE, 'utf8')) as Record<string, VaultEntry>;
    if (raw && typeof raw === 'object') {
      for (const [k, v] of Object.entries(raw)) {
        if (v && typeof v.encryptedPayload === 'string' && v.iv && v.tag) {
          serverVault.set(k, v);
        }
      }
    }
  } catch (err) {
    console.error('[vault] Unable to load persisted vault file:', err);
  }
}

function flushVaultToDisk(): void {
  const serialized: Record<string, VaultEntry> = {};
  for (const [k, v] of serverVault.entries()) {
    serialized[k] = v;
  }
  atomicWriteJsonRestricted(VAULT_FILE, serialized);
}

loadVaultFromDisk();

export function getVaultDiagnostics(): {
  vaultEntries: number;
  persistentKeysActive: boolean;
  envSecretsConfigured: {
    sessionSecret: boolean;
    connectorSecret: boolean;
    vaultKey: boolean;
    adminPasscode: boolean;
  };
} {
  return {
    vaultEntries: serverVault.size,
    persistentKeysActive: resolvedKeys.persistentKeysActive,
    envSecretsConfigured: {
      sessionSecret: Boolean(
        process.env.PATCHPILOT_SESSION_SECRET && process.env.PATCHPILOT_SESSION_SECRET.trim().length >= 16
      ),
      connectorSecret: Boolean(
        process.env.PATCHPILOT_CONNECTOR_SECRET &&
          process.env.PATCHPILOT_CONNECTOR_SECRET.trim().length >= 16
      ),
      vaultKey: Boolean(
        process.env.PATCHPILOT_VAULT_KEY && process.env.PATCHPILOT_VAULT_KEY.trim().length >= 16
      ),
      adminPasscode: Boolean(
        process.env.PATCHPILOT_ADMIN_PASSCODE && process.env.PATCHPILOT_ADMIN_PASSCODE.trim().length > 0
      ),
    },
  };
}

export function storeVaultSecret(
  vaultKeyId: string,
  secretMaterial: string,
  tenantId = 'tenant-default'
): { keyVersion: number } {
  const existing = serverVault.get(vaultKeyId);
  const keyVersion = (existing?.keyVersion || 0) + 1;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', vaultMasterKey, iv);
  cipher.setAAD(Buffer.from(`${tenantId}:${vaultKeyId}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(secretMaterial, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  serverVault.set(vaultKeyId, {
    encryptedPayload: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    tenantId,
    keyVersion,
    updatedAt: new Date().toISOString(),
  });
  flushVaultToDisk();
  return { keyVersion };
}

export function getVaultSecret(vaultKeyId: string, tenantId: string): string | null {
  const entry = serverVault.get(vaultKeyId);
  if (!entry || entry.tenantId !== tenantId) return null;
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    vaultMasterKey,
    Buffer.from(entry.iv, 'base64')
  );
  decipher.setAAD(Buffer.from(`${tenantId}:${vaultKeyId}`, 'utf8'));
  decipher.setAuthTag(Buffer.from(entry.tag, 'base64'));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(entry.encryptedPayload, 'base64')),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

export function hasVaultSecret(vaultKeyId: string, tenantId?: string): boolean {
  const entry = serverVault.get(vaultKeyId);
  if (!entry) return false;
  if (tenantId && entry.tenantId !== tenantId) return false;
  return true;
}

export function deleteVaultSecret(vaultKeyId: string, tenantId: string): boolean {
  const entry = serverVault.get(vaultKeyId);
  if (!entry || entry.tenantId !== tenantId) return false;
  serverVault.delete(vaultKeyId);
  flushVaultToDisk();
  return true;
}

// ============================================================================
// Password Hashing (scrypt + random salt + timing-safe compare)
// ============================================================================
export function hashPassword(plain: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(plain: string, storedHash: string | undefined | null): boolean {
  if (!plain || !storedHash || !storedHash.startsWith('scrypt$')) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;
  const [, salt, hexDigest] = parts;
  if (!salt || !hexDigest) return false;
  try {
    const derived = crypto.scryptSync(plain, salt, 64);
    const expected = Buffer.from(hexDigest, 'hex');
    if (derived.length !== expected.length) return false;
    return crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

export function hashOpaqueToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

// ============================================================================
// Session Tokens (HMAC-SHA256 with jti, tenantId, and tokenVersion)
// ============================================================================
interface SessionClaims {
  jti: string;
  tenantId: string;
  userId: string;
  role: UserRole;
  name: string;
  email: string;
  tokenVersion: number;
  exp: number;
}

export function signSessionToken(
  claims: Omit<SessionClaims, 'exp' | 'jti'>,
  ttlMinutes = 480
): { token: string; jti: string; expiresAt: string } {
  const jti = crypto.randomUUID();
  const exp = Date.now() + ttlMinutes * 60 * 1000;
  const payload: SessionClaims = { ...claims, jti, exp };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
  return {
    token: `${encoded}.${sig}`,
    jti,
    expiresAt: new Date(exp).toISOString(),
  };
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
    if (!decoded.exp || decoded.exp < Date.now() || !decoded.tenantId || !decoded.userId) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

// ============================================================================
// Connector Tokens (Tenant-bound + versioned for instant revocation)
// ============================================================================
interface ConnectorTokenClaims {
  connectorId: string;
  tenantId: string;
  site: string;
  tokenVersion: number;
  exp: number;
}

export function deriveConnectorHmacKey(
  connectorId: string,
  tenantId = 'tenant-default',
  tokenVersion = 1
): string {
  return crypto
    .createHmac('sha256', CONNECTOR_SIGNING_SECRET)
    .update(`connector-payload:${tenantId}:${connectorId}:v${tokenVersion}`)
    .digest('hex');
}

export function issueConnectorToken(
  connectorId: string,
  site: string,
  ttlMinutes = 60,
  tenantId = 'tenant-default',
  tokenVersion = 1
): {
  token: string;
  expiresAt: string;
} {
  const exp = Date.now() + ttlMinutes * 60 * 1000;
  const payload: ConnectorTokenClaims = { connectorId, tenantId, site, tokenVersion, exp };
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
    if (!claims.exp || claims.exp < Date.now() || !claims.connectorId || !claims.tenantId) {
      return null;
    }
    return claims;
  } catch {
    return null;
  }
}
