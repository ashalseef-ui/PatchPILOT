import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { UserRole } from '../../shared/types.ts';
import {
  deleteVaultEntryInSqlite,
  hasVaultEntriesInSqlite,
  loadVaultEntriesFromSqlite,
  upsertVaultEntriesBatchInSqlite,
  upsertVaultEntryInSqlite,
  type VaultEntryRecord,
} from '../storage/sqliteDb.ts';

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

let keyLoadError: string | null = null;
let vaultLoadError: string | null = null;

function backupCorruptFile(filePath: string): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupPath = `${filePath}.corrupt.${stamp}.bak`;
    fs.copyFileSync(filePath, backupPath);
    try {
      fs.chmodSync(backupPath, 0o600);
    } catch {
      // Windows filesystems ignore POSIX chmod
    }
    return backupPath;
  } catch {
    return null;
  }
}

function hasNonEmptyVaultFile(): boolean {
  try {
    if (!fs.existsSync(VAULT_FILE)) return false;
    return fs.statSync(VAULT_FILE).size > 2;
  } catch {
    return false;
  }
}

function hasExistingEncryptedVault(): boolean {
  try {
    if (hasVaultEntriesInSqlite(DATA_DIR)) return true;
  } catch {
    // If SQLite cannot be read right now, fall back to checking legacy file safely
  }
  return hasNonEmptyVaultFile();
}

function atomicWriteJsonRestricted(filePath: string, payload: unknown): void {
  ensureDataDir();
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmpFile = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  const serialized = JSON.stringify(payload);
  try {
    const fd = fs.openSync(tmpFile, 'w', 0o600);
    try {
      fs.writeFileSync(fd, serialized, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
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
    try {
      const dirFd = fs.openSync(dir, 'r');
      try {
        fs.fsyncSync(dirFd);
      } finally {
        fs.closeSync(dirFd);
      }
    } catch {
      // Best-effort directory fsync (unsupported on Windows/some virtual filesystems)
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
  let keysCorrupt = false;
  if (fs.existsSync(KEYS_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8')) as Partial<PersistedKeyBundle>;
      if (parsed && typeof parsed === 'object') {
        persisted = parsed;
      } else {
        keysCorrupt = true;
      }
    } catch (err) {
      keysCorrupt = true;
      const backupPath = backupCorruptFile(KEYS_FILE);
      keyLoadError = backupPath
        ? 'Persisted key file was unreadable and was backed up before recovery.'
        : 'Persisted key file was unreadable.';
      console.error('[vault] Corrupt persisted key bundle:', err instanceof Error ? err.message : err);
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

  // Refuse to silently overwrite a corrupt key file when an existing vault store depends on it.
  const refuseOverwriteForExistingVault = keysCorrupt && !vaultFromEnv && hasExistingEncryptedVault();
  let persistentKeysActive = !refuseOverwriteForExistingVault;
  if (refuseOverwriteForExistingVault) {
    keyLoadError =
      'Persisted key file was unreadable while an existing encrypted vault is present. Restore the key file backup instead of rotating keys.';
    console.error('[vault] Refusing to overwrite corrupt key file because encrypted vault data exists.');
  } else if (changed && (!sessionFromEnv || !connectorFromEnv || !vaultFromEnv)) {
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

let resolvedKeys = loadOrCreatePersistedKeys();
let SESSION_SECRET = resolvedKeys.sessionSecret;
let CONNECTOR_SIGNING_SECRET = resolvedKeys.connectorSecret;
let vaultMasterKey = crypto.createHash('sha256').update(resolvedKeys.vaultKey).digest();

export interface MasterKeyBundle {
  sessionSecret: string;
  connectorSecret: string;
  vaultKey: string;
  createdAt: string;
}

export function getMasterKeyBundle(): MasterKeyBundle {
  let createdAt = new Date().toISOString();
  try {
    if (fs.existsSync(KEYS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8')) as Partial<PersistedKeyBundle>;
      if (typeof parsed.createdAt === 'string' && parsed.createdAt) {
        createdAt = parsed.createdAt;
      }
    }
  } catch {
    // Fall back to current timestamp
  }
  return {
    sessionSecret: SESSION_SECRET,
    connectorSecret: CONNECTOR_SIGNING_SECRET,
    vaultKey: resolvedKeys.vaultKey,
    createdAt,
  };
}

export function restoreMasterKeyBundle(bundle: MasterKeyBundle): {
  sessionSecretChanged: boolean;
  keysBackupPath: string | null;
} {
  if (
    !bundle ||
    typeof bundle.sessionSecret !== 'string' ||
    bundle.sessionSecret.length < 16 ||
    typeof bundle.connectorSecret !== 'string' ||
    bundle.connectorSecret.length < 16 ||
    typeof bundle.vaultKey !== 'string' ||
    bundle.vaultKey.length < 16
  ) {
    throw new Error('Backup key bundle is missing valid master key material.');
  }
  const sessionSecretChanged = bundle.sessionSecret !== SESSION_SECRET;
  let keysBackupPath: string | null = null;
  if (fs.existsSync(KEYS_FILE)) {
    try {
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      keysBackupPath = `${KEYS_FILE}.pre-restore.${stamp}.bak`;
      fs.copyFileSync(KEYS_FILE, keysBackupPath);
      try {
        fs.chmodSync(keysBackupPath, 0o600);
      } catch {
        // Windows filesystems ignore POSIX chmod
      }
    } catch {
      keysBackupPath = null;
    }
  }

  atomicWriteJsonRestricted(KEYS_FILE, {
    sessionSecret: bundle.sessionSecret,
    connectorSecret: bundle.connectorSecret,
    vaultKey: bundle.vaultKey,
    createdAt:
      typeof bundle.createdAt === 'string' && bundle.createdAt
        ? bundle.createdAt
        : new Date().toISOString(),
  });

  resolvedKeys = {
    sessionSecret: bundle.sessionSecret,
    connectorSecret: bundle.connectorSecret,
    vaultKey: bundle.vaultKey,
    persistentKeysActive: true,
  };
  SESSION_SECRET = bundle.sessionSecret;
  CONNECTOR_SIGNING_SECRET = bundle.connectorSecret;
  vaultMasterKey = crypto.createHash('sha256').update(bundle.vaultKey).digest();
  keyLoadError = null;
  return { sessionSecretChanged, keysBackupPath };
}

export function encryptAutoBackupPassphrase(passphrase: string): {
  encrypted: string;
  iv: string;
  tag: string;
} {
  const iv = crypto.randomBytes(12);
  const key = crypto
    .createHmac('sha256', vaultMasterKey)
    .update('patchpilot-auto-backup-passphrase')
    .digest();
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from('patchpilot:backup-passphrase:v1', 'utf8'));
  const encrypted = Buffer.concat([cipher.update(passphrase, 'utf8'), cipher.final()]);
  return {
    encrypted: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
  };
}

export function decryptAutoBackupPassphrase(blob: {
  encrypted: string;
  iv: string;
  tag: string;
}): string | null {
  try {
    const key = crypto
      .createHmac('sha256', vaultMasterKey)
      .update('patchpilot-auto-backup-passphrase')
      .digest();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(blob.iv, 'base64'));
    decipher.setAAD(Buffer.from('patchpilot:backup-passphrase:v1', 'utf8'));
    decipher.setAuthTag(Buffer.from(blob.tag, 'base64'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(blob.encrypted, 'base64')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  } catch {
    return null;
  }
}

// Persistent encrypted secret vault map (never serialized to client responses).
const serverVault = new Map<string, VaultEntry>();

function archiveMigratedLegacyVaultFile(): void {
  try {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const migratedPath = `${VAULT_FILE}.migrated.${stamp}.bak`;
    try {
      fs.renameSync(VAULT_FILE, migratedPath);
    } catch {
      fs.copyFileSync(VAULT_FILE, migratedPath);
      fs.rmSync(VAULT_FILE, { force: true });
    }
    try {
      fs.chmodSync(migratedPath, 0o600);
    } catch {
      // Windows filesystems ignore POSIX chmod
    }
  } catch (err) {
    console.error(
      '[vault] Migrated legacy vault-store.json into SQLite, but could not archive old file:',
      err instanceof Error ? err.message : err
    );
  }
}

export function reloadVaultFromStorage(): void {
  serverVault.clear();
  try {
    const rows = loadVaultEntriesFromSqlite(DATA_DIR);
    for (const row of rows) {
      serverVault.set(row.vaultKeyId, {
        encryptedPayload: row.encryptedPayload,
        iv: row.iv,
        tag: row.tag,
        tenantId: row.tenantId,
        keyVersion: row.keyVersion,
        updatedAt: row.updatedAt,
      });
    }
    vaultLoadError = null;
  } catch (err) {
    vaultLoadError = 'Encrypted vault table in SQLite could not be loaded.';
    console.error(
      '[vault] Unable to load vault entries from SQLite:',
      err instanceof Error ? err.message : err
    );
    return;
  }

  // One-time automatic migration of legacy data/vault-store.json into SQLite vault_entries
  if (!fs.existsSync(VAULT_FILE)) return;
  try {
    const raw = JSON.parse(fs.readFileSync(VAULT_FILE, 'utf8')) as Record<string, VaultEntry>;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error('Vault file root is not an object.');
    }
    const toMigrate: VaultEntryRecord[] = [];
    for (const [k, v] of Object.entries(raw)) {
      if (v && typeof v.encryptedPayload === 'string' && v.iv && v.tag && !serverVault.has(k)) {
        const record: VaultEntryRecord = {
          vaultKeyId: k,
          tenantId: typeof v.tenantId === 'string' && v.tenantId ? v.tenantId : 'tenant-default',
          encryptedPayload: v.encryptedPayload,
          iv: v.iv,
          tag: v.tag,
          keyVersion: Number(v.keyVersion) > 0 ? Math.trunc(Number(v.keyVersion)) : 1,
          updatedAt:
            typeof v.updatedAt === 'string' && v.updatedAt
              ? v.updatedAt
              : new Date().toISOString(),
        };
        toMigrate.push(record);
      }
    }
    if (toMigrate.length > 0) {
      upsertVaultEntriesBatchInSqlite(DATA_DIR, toMigrate);
      for (const rec of toMigrate) {
        serverVault.set(rec.vaultKeyId, {
          encryptedPayload: rec.encryptedPayload,
          iv: rec.iv,
          tag: rec.tag,
          tenantId: rec.tenantId,
          keyVersion: rec.keyVersion,
          updatedAt: rec.updatedAt,
        });
      }
      console.log(`[vault] Migrated ${toMigrate.length} encrypted vault secret(s) into SQLite.`);
    }
    archiveMigratedLegacyVaultFile();
    vaultLoadError = null;
  } catch (err) {
    const backupPath = backupCorruptFile(VAULT_FILE);
    vaultLoadError = backupPath
      ? 'Encrypted vault file was unreadable and was backed up before continuing.'
      : 'Encrypted vault file was unreadable.';
    console.error('[vault] Unable to load persisted vault file:', err instanceof Error ? err.message : err);
  }
}

reloadVaultFromStorage();

export function getVaultDiagnostics(): {
  vaultEntries: number;
  storageBackend: 'sqlite';
  legacyVaultFilePresent: boolean;
  persistentKeysActive: boolean;
  vaultLoadError: string | null;
  keyLoadError: string | null;
  envSecretsConfigured: {
    sessionSecret: boolean;
    connectorSecret: boolean;
    vaultKey: boolean;
    adminPasscode: boolean;
  };
} {
  return {
    vaultEntries: serverVault.size,
    storageBackend: 'sqlite',
    legacyVaultFilePresent: fs.existsSync(VAULT_FILE),
    persistentKeysActive: resolvedKeys.persistentKeysActive,
    vaultLoadError,
    keyLoadError,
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
  if (!vaultKeyId || typeof vaultKeyId !== 'string') {
    throw new Error('Invalid vault key identifier.');
  }
  const existing = serverVault.get(vaultKeyId);
  const keyVersion = (existing?.keyVersion || 0) + 1;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', vaultMasterKey, iv);
  cipher.setAAD(Buffer.from(`${tenantId}:${vaultKeyId}`, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(secretMaterial, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  const nextEntry: VaultEntry = {
    encryptedPayload: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    tenantId,
    keyVersion,
    updatedAt: new Date().toISOString(),
  };

  serverVault.set(vaultKeyId, nextEntry);
  try {
    upsertVaultEntryInSqlite(DATA_DIR, {
      vaultKeyId,
      ...nextEntry,
    });
  } catch (err) {
    if (existing) serverVault.set(vaultKeyId, existing);
    else serverVault.delete(vaultKeyId);
    throw err;
  }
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
  try {
    deleteVaultEntryInSqlite(DATA_DIR, vaultKeyId, tenantId);
  } catch (err) {
    serverVault.set(vaultKeyId, entry);
    throw err;
  }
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
  const safeTtlMinutes =
    typeof ttlMinutes === 'number' && Number.isFinite(ttlMinutes)
      ? Math.max(5, Math.min(10080, Math.round(ttlMinutes)))
      : 60;
  const exp = Date.now() + safeTtlMinutes * 60 * 1000;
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
    if (
      !claims.exp ||
      claims.exp < Date.now() ||
      !claims.connectorId ||
      !claims.tenantId ||
      !Number.isInteger(claims.tokenVersion) ||
      claims.tokenVersion < 1
    ) {
      return null;
    }
    return claims;
  } catch {
    return null;
  }
}
