import { AsyncLocalStorage } from 'node:async_hooks';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  Asset,
  AuditEvent,
  InstalledSoftware,
  PatchPilotDatabase,
  StorageHealthInfo,
  TenantRecord,
  TenantUsageSummary,
  UserAccount,
} from '../../shared/types.ts';
import { createLiveDatabase } from './seed.ts';
import {
  checkpointSqlite,
  closeSqlite,
  createSqliteBackupFile,
  deleteTenantFromSqlite,
  getSqliteDatabasePath,
  getSqliteFileSizeBytes,
  loadPlatformFromSqlite,
  loadTenantFromSqlite,
  savePlatformToSqlite,
  saveTenantToSqlite,
} from './sqliteDb.ts';
import { getVaultDiagnostics, hashOpaqueToken } from '../security/vault.ts';

export const DEFAULT_TENANT_ID = 'tenant-default';

const DATA_DIR = path.resolve(process.cwd(), process.env.PATCHPILOT_DATA_DIR?.trim() || 'data');
const LEGACY_DB_FILE = path.join(DATA_DIR, 'patchpilot-db.json');
const LEGACY_BAK_FILE = path.join(DATA_DIR, 'patchpilot-db.legacy.bak');
const PLATFORM_FILE = path.join(DATA_DIR, 'platform.json');
const TENANTS_DIR = path.join(DATA_DIR, 'tenants');

export interface UserCredentialRecord {
  userId: string;
  tenantId: string;
  email: string;
  passwordHash: string;
  tokenVersion: number;
  updatedAt: string;
  lastLoginAt: string | null;
  resetTokenHash?: string | null;
  resetTokenExpiresAt?: string | null;
}

export interface PlatformState {
  schemaVersion: number;
  bootstrapClaimed: boolean;
  tenants: TenantRecord[];
  userCredentials: Record<string, UserCredentialRecord>; // key = `${tenantId}:${userId}`
  emailIndex: Record<string, { tenantId: string; userId: string }>; // lowercase email -> binding
  revokedSessionJtis: Record<string, number>; // jti -> expiryMs
  connectorRegistry: Record<string, { tenantId: string; tokenVersion: number; site: string }>;
}

const tenantContext = new AsyncLocalStorage<string>();
const tenantDbCache = new Map<string, PatchPilotDatabase>();
let platformState: PlatformState | null = null;
let lastPersistAt: string | null = null;
let lastPersistError: string | null = null;

function writePlatformRecord(state: PlatformState): void {
  savePlatformToSqlite(DATA_DIR, state);
  lastPersistAt = new Date().toISOString();
  lastPersistError = null;
}

function tenantDirPath(tenantId: string): string {
  const safeId = tenantId.replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeId) throw new Error('Invalid tenant identifier.');
  const resolved = path.resolve(TENANTS_DIR, safeId);
  if (!resolved.startsWith(path.resolve(TENANTS_DIR) + path.sep)) {
    throw new Error('Tenant path confinement violation.');
  }
  return resolved;
}

function normalizeDbSettings(parsed: PatchPilotDatabase): PatchPilotDatabase {
  const s = parsed.settings;
  return {
    ...parsed,
    stagedPatches: parsed.stagedPatches ?? [],
    customUpdateSources: parsed.customUpdateSources ?? [],
    acknowledgedAlerts: parsed.acknowledgedAlerts ?? {},
    autoGroupRules: parsed.autoGroupRules ?? [],
    lastAutoGroupUndo: parsed.lastAutoGroupUndo ?? null,
    discoveryProfiles: parsed.discoveryProfiles ?? [],
    domainScanJobs: parsed.domainScanJobs ?? [],
    uninstallJobs: parsed.uninstallJobs ?? [],
    quarantinedPatches: parsed.quarantinedPatches ?? [],
    wizardProgress: parsed.wizardProgress ?? null,
    settings: {
      ...s,
      alertEmailRecipients: s.alertEmailRecipients ?? '',
      alertWebhookEnabled: s.alertWebhookEnabled ?? false,
      alertWebhookUrl: s.alertWebhookUrl ?? '',
      alertLastDispatchAt: s.alertLastDispatchAt ?? null,
      alertLastDispatchStatus: s.alertLastDispatchStatus ?? null,
      alertOnKevMissing: s.alertOnKevMissing ?? true,
      alertOnDeploymentFailure: s.alertOnDeploymentFailure ?? true,
      alertOnStaleConnector: s.alertOnStaleConnector ?? true,
      localPatchRepoPath: s.localPatchRepoPath ?? './patch-repository',
      patchRepoMode: s.patchRepoMode === 'shared' ? 'shared' : 'local',
      sharedPatchFolderPath: s.sharedPatchFolderPath ?? '',
      organizeByUpdateFolders: s.organizeByUpdateFolders ?? false,
      preferLocalPatchRepo: s.preferLocalPatchRepo ?? true,
      requireCentralRepoOnly: s.requireCentralRepoOnly ?? false,
      requireStagedPackageChecksum: s.requireStagedPackageChecksum ?? true,
      requireAuthenticodeSignature: s.requireAuthenticodeSignature ?? false,
      autoRollbackOnFailure: s.autoRollbackOnFailure ?? false,
      manualScanOnly: s.manualScanOnly ?? true,
      auditRetentionDays: s.auditRetentionDays ?? 365,
      riskSlaDays: {
        Critical: s.riskSlaDays?.Critical ?? 7,
        High: s.riskSlaDays?.High ?? 14,
        Medium: s.riskSlaDays?.Medium ?? 30,
        Low: s.riskSlaDays?.Low ?? 90,
      },
      autoSyncFeedsHours: s.autoSyncFeedsHours ?? 0,
      lastFeedSyncAt: s.lastFeedSyncAt ?? null,
      lastGoodFeedSyncAt: s.lastGoodFeedSyncAt ?? s.lastFeedSyncAt ?? null,
      lastFeedSyncStatus: s.lastFeedSyncStatus ?? null,
      lastFeedSyncError: s.lastFeedSyncError ?? null,
      feedStale: s.feedStale ?? false,
    },
  };
}

function createDefaultTenantRecord(id: string, name: string, billingEmail = ''): TenantRecord {
  const now = new Date().toISOString();
  const slug =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '') || id;
  return {
    id,
    name,
    slug,
    subscriptionStatus: 'Active',
    billingEmail,
    createdAt: now,
    updatedAt: now,
    ssoConfig: {
      enabled: false,
      provider: 'OIDC',
      issuerUrl: '',
      clientId: '',
      domainHint: '',
      enforceSso: false,
      defaultRole: 'Read-only user',
      hasClientSecret: false,
      lastTestedAt: null,
      lastTestStatus: null,
    },
  };
}

function writeTenantShards(tenantId: string, db: PatchPilotDatabase): void {
  saveTenantToSqlite(DATA_DIR, tenantId, db);
  lastPersistAt = new Date().toISOString();
  lastPersistError = null;
}

function readTenantShards(tenantId: string): PatchPilotDatabase | null {
  const fromSqlite = loadTenantFromSqlite(DATA_DIR, tenantId);
  if (fromSqlite) return normalizeDbSettings(fromSqlite);
  return readLegacyTenantJsonShards(tenantId);
}

function readLegacyTenantJsonShards(tenantId: string): PatchPilotDatabase | null {
  const dir = tenantDirPath(tenantId);
  const coreFile = path.join(dir, 'core.json');
  if (!fs.existsSync(coreFile)) return null;
  const core = JSON.parse(fs.readFileSync(coreFile, 'utf8')) as Omit<
    PatchPilotDatabase,
    'installedSoftware' | 'auditLog'
  >;
  const invFile = path.join(dir, 'inventory.json');
  const auditFile = path.join(dir, 'audit.json');
  const installedSoftware = fs.existsSync(invFile)
    ? (JSON.parse(fs.readFileSync(invFile, 'utf8')) as InstalledSoftware[])
    : [];
  const auditLog = fs.existsSync(auditFile)
    ? (JSON.parse(fs.readFileSync(auditFile, 'utf8')) as AuditEvent[])
    : [];
  return normalizeDbSettings({ ...core, installedSoftware, auditLog });
}

function bootstrapPlatformAndMigrate(): PlatformState {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }

  // 1. Primary portable SQLite database
  const existingSqlitePlatform = loadPlatformFromSqlite(DATA_DIR);
  if (existingSqlitePlatform) {
    platformState = existingSqlitePlatform;
    return platformState;
  }

  // 2. One-time automatic migration from sharded JSON files (leaves originals untouched as backups)
  if (fs.existsSync(PLATFORM_FILE)) {
    const raw = JSON.parse(fs.readFileSync(PLATFORM_FILE, 'utf8')) as PlatformState;
    raw.userCredentials = raw.userCredentials || {};
    raw.emailIndex = raw.emailIndex || {};
    raw.revokedSessionJtis = raw.revokedSessionJtis || {};
    raw.connectorRegistry = raw.connectorRegistry || {};
    raw.schemaVersion = 3;

    for (const tenant of raw.tenants) {
      const legacyTenantDb = readLegacyTenantJsonShards(tenant.id);
      if (legacyTenantDb) {
        writeTenantShards(tenant.id, legacyTenantDb);
        tenantDbCache.set(tenant.id, legacyTenantDb);
      }
    }
    writePlatformRecord(raw);
    platformState = raw;
    console.info(`[storage] Migrated existing JSON workspace into portable SQLite: ${getSqliteDatabasePath(DATA_DIR)}`);
    return platformState;
  }

  // 3. Legacy single-file patchpilot-db.json migration
  let migratedDb: PatchPilotDatabase | null = null;
  if (fs.existsSync(LEGACY_DB_FILE)) {
    try {
      const legacyRaw = JSON.parse(fs.readFileSync(LEGACY_DB_FILE, 'utf8')) as PatchPilotDatabase & {
        assets?: Array<{ isSimulated?: boolean }>;
      };
      const isLegacyDemoDb =
        legacyRaw.settings?.orgName === 'Northstar Global Infrastructure' ||
        Boolean(legacyRaw.assets?.some((a) => 'isSimulated' in a));
      if (!isLegacyDemoDb) {
        migratedDb = normalizeDbSettings(legacyRaw);
      }
      if (!fs.existsSync(LEGACY_BAK_FILE)) {
        fs.copyFileSync(LEGACY_DB_FILE, LEGACY_BAK_FILE);
      }
    } catch (err) {
      console.error('[storage] Failed reading legacy database during migration:', err);
    }
  }

  const db = migratedDb || createLiveDatabase();
  const orgName = db.settings?.orgName || 'Enterprise Infrastructure';
  const adminUser = db.users.find((u) => u.role === 'Administrator') || db.users[0];
  const defaultTenant = createDefaultTenantRecord(
    DEFAULT_TENANT_ID,
    orgName,
    adminUser?.email || ''
  );

  // Stamp tenantId on migrated users and register them in global emailIndex
  const emailIndex: PlatformState['emailIndex'] = {};
  for (const u of db.users) {
    u.tenantId = DEFAULT_TENANT_ID;
    u.email = u.email.trim().toLowerCase();
    emailIndex[u.email] = { tenantId: DEFAULT_TENANT_ID, userId: u.id };
  }

  const connectorRegistry: PlatformState['connectorRegistry'] = {};
  for (const c of db.connectors) {
    connectorRegistry[c.id] = {
      tenantId: DEFAULT_TENANT_ID,
      tokenVersion: 1,
      site: c.site,
    };
  }

  writeTenantShards(DEFAULT_TENANT_ID, db);
  tenantDbCache.set(DEFAULT_TENANT_ID, db);

  const state: PlatformState = {
    schemaVersion: 3,
    bootstrapClaimed: false, // Requires one-time admin password claim on first run!
    tenants: [defaultTenant],
    userCredentials: {},
    emailIndex,
    revokedSessionJtis: {},
    connectorRegistry,
  };
  writePlatformRecord(state);
  platformState = state;
  return state;
}

export function getPlatformState(): PlatformState {
  if (platformState) return platformState;
  return bootstrapPlatformAndMigrate();
}

export function persistPlatformState(): void {
  if (!platformState) return;
  // Prune expired revoked JTIs before writing; restore if SQLite write fails
  const now = Date.now();
  const prunedJtis: Array<[string, number]> = [];
  for (const [jti, exp] of Object.entries(platformState.revokedSessionJtis)) {
    if (exp < now) {
      prunedJtis.push([jti, exp]);
      delete platformState.revokedSessionJtis[jti];
    }
  }
  try {
    writePlatformRecord(platformState);
  } catch (err) {
    for (const [jti, exp] of prunedJtis) {
      platformState.revokedSessionJtis[jti] = exp;
    }
    lastPersistError = err instanceof Error ? err.message : 'Failed writing platform state';
    console.error('[storage] CRITICAL: Failed writing SQLite platform tables:', err);
    throw new Error(`Storage persistence error: ${lastPersistError}`);
  }
}

export function checkpointStorage(): void {
  checkpointSqlite(DATA_DIR);
}

export function createSqliteBackup(): {
  filename: string;
  sizeBytes: number;
  createdAt: string;
} {
  return createSqliteBackupFile(DATA_DIR);
}

export function closeStorage(): void {
  closeSqlite();
}

export function getDataDirPath(): string {
  return DATA_DIR;
}

export function resetAllStoreCachesAfterRestore(): void {
  tenantDbCache.clear();
  platformState = null;
  lastPersistAt = new Date().toISOString();
  lastPersistError = null;
  closeSqlite();
}

export function runInTenantContext<T>(tenantId: string, fn: () => T): T {
  return tenantContext.run(tenantId, fn);
}

export function getCurrentTenantId(): string {
  return tenantContext.getStore() || DEFAULT_TENANT_ID;
}

export function getTenantById(tenantId: string): TenantRecord | null {
  const p = getPlatformState();
  return p.tenants.find((t) => t.id === tenantId) || null;
}

export function getCurrentTenant(): TenantRecord {
  const tid = getCurrentTenantId();
  const tenant = getTenantById(tid);
  if (tenant) return tenant;
  const p = getPlatformState();
  return p.tenants[0];
}

export function getTenantDatabase(tenantId = getCurrentTenantId()): PatchPilotDatabase {
  const cached = tenantDbCache.get(tenantId);
  if (cached) return cached;

  const loaded = readTenantShards(tenantId);
  if (loaded) {
    tenantDbCache.set(tenantId, loaded);
    return loaded;
  }

  const fresh = createLiveDatabase();
  const tenant = getTenantById(tenantId);
  if (tenant) {
    fresh.settings.orgName = tenant.name;
  }
  writeTenantShards(tenantId, fresh);
  tenantDbCache.set(tenantId, fresh);
  return fresh;
}

export function persistTenantDatabase(tenantId = getCurrentTenantId()): void {
  const db = tenantDbCache.get(tenantId);
  if (!db) return;
  try {
    writeTenantShards(tenantId, db);
  } catch (err) {
    lastPersistError = err instanceof Error ? err.message : 'Failed writing tenant database';
    console.error(`[storage] CRITICAL: Failed writing tenant ${tenantId}:`, err);
    throw new Error(`Storage persistence error: ${lastPersistError}`);
  }
}

export function replaceTenantDatabase(tenantId: string, nextDb: PatchPilotDatabase): void {
  const hadPrev = tenantDbCache.has(tenantId);
  const prevDb = tenantDbCache.get(tenantId);
  tenantDbCache.set(tenantId, nextDb);
  try {
    persistTenantDatabase(tenantId);
  } catch (err) {
    if (hadPrev && prevDb) {
      tenantDbCache.set(tenantId, prevDb);
    } else {
      tenantDbCache.delete(tenantId);
    }
    throw err;
  }
}

export function registerNewTenant(params: {
  name: string;
  adminName: string;
  adminEmail: string;
  adminPasswordHash: string;
  department?: string;
}): { tenant: TenantRecord; adminUser: UserAccount } {
  const p = getPlatformState();
  const normalizedEmail = params.adminEmail.trim().toLowerCase();
  if (p.emailIndex[normalizedEmail]) {
    throw new Error('An account with this email address already exists.');
  }

  const tenantId = `t-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();

  const tenant = createDefaultTenantRecord(tenantId, params.name.trim(), normalizedEmail);

  const adminUser: UserAccount = {
    id: `usr-${crypto.randomUUID().slice(0, 8)}`,
    tenantId,
    name: params.adminName.trim(),
    email: normalizedEmail,
    role: 'Administrator',
    department: params.department?.trim() || 'IT Operations',
    active: true,
    passwordSet: true,
    lastLoginAt: now,
  };

  const db = createLiveDatabase();
  db.settings.orgName = tenant.name;
  db.users = [adminUser];

  writeTenantShards(tenantId, db);

  const prevBootstrapClaimed = p.bootstrapClaimed;
  const credKey = `${tenantId}:${adminUser.id}`;
  tenantDbCache.set(tenantId, db);
  p.tenants.push(tenant);
  p.emailIndex[normalizedEmail] = { tenantId, userId: adminUser.id };
  p.userCredentials[credKey] = {
    userId: adminUser.id,
    tenantId,
    email: normalizedEmail,
    passwordHash: params.adminPasswordHash,
    tokenVersion: 1,
    updatedAt: now,
    lastLoginAt: now,
  };
  p.bootstrapClaimed = true;
  try {
    persistPlatformState();
  } catch (err) {
    // Roll back in-memory mutations and remove orphan tenant rows
    tenantDbCache.delete(tenantId);
    const idx = p.tenants.findIndex((t) => t.id === tenantId);
    if (idx !== -1) p.tenants.splice(idx, 1);
    delete p.emailIndex[normalizedEmail];
    delete p.userCredentials[credKey];
    p.bootstrapClaimed = prevBootstrapClaimed;
    try {
      deleteTenantFromSqlite(DATA_DIR, tenantId);
    } catch {
      // Best-effort cleanup of orphan tenant rows
    }
    throw err;
  }

  return { tenant, adminUser };
}

export function getUserCredential(tenantId: string, userId: string): UserCredentialRecord | null {
  const p = getPlatformState();
  return p.userCredentials[`${tenantId}:${userId}`] || null;
}

export function setUserCredential(
  tenantId: string,
  user: UserAccount,
  passwordHash: string,
  bumpTokenVersion = false
): UserCredentialRecord {
  const p = getPlatformState();
  const key = `${tenantId}:${user.id}`;
  const existing = p.userCredentials[key];
  const now = new Date().toISOString();
  const normalizedEmail = user.email.trim().toLowerCase();
  const record: UserCredentialRecord = {
    userId: user.id,
    tenantId,
    email: normalizedEmail,
    passwordHash,
    tokenVersion: bumpTokenVersion ? (existing?.tokenVersion || 1) + 1 : existing?.tokenVersion || 1,
    updatedAt: now,
    lastLoginAt: existing?.lastLoginAt || null,
    resetTokenHash: null,
    resetTokenExpiresAt: null,
  };
  const prevCred = p.userCredentials[key];
  const prevEmailEntry = p.emailIndex[normalizedEmail];
  p.userCredentials[key] = record;
  p.emailIndex[normalizedEmail] = { tenantId, userId: user.id };
  try {
    persistPlatformState();
  } catch (err) {
    if (prevCred) p.userCredentials[key] = prevCred;
    else delete p.userCredentials[key];
    if (prevEmailEntry) p.emailIndex[normalizedEmail] = prevEmailEntry;
    else delete p.emailIndex[normalizedEmail];
    throw err;
  }
  return record;
}

export function bumpUserTokenVersion(tenantId: string, userId: string): number {
  const p = getPlatformState();
  const key = `${tenantId}:${userId}`;
  const existing = p.userCredentials[key];
  if (!existing) return 1;
  const prevVersion = existing.tokenVersion;
  existing.tokenVersion = (existing.tokenVersion || 1) + 1;
  try {
    persistPlatformState();
  } catch (err) {
    existing.tokenVersion = prevVersion;
    throw err;
  }
  return existing.tokenVersion;
}

export function issuePasswordResetToken(tenantId: string, userId: string): {
  token: string;
  expiresAt: string;
} {
  const p = getPlatformState();
  const cred = p.userCredentials[`${tenantId}:${userId}`];
  if (!cred) {
    throw new Error('User account has no password record yet.');
  }
  const rawToken = crypto.randomBytes(24).toString('base64url');
  const expiresAt = new Date(Date.now() + 30 * 60_000).toISOString();
  const prevHash = cred.resetTokenHash;
  const prevExp = cred.resetTokenExpiresAt;
  cred.resetTokenHash = hashOpaqueToken(rawToken);
  cred.resetTokenExpiresAt = expiresAt;
  try {
    persistPlatformState();
  } catch (err) {
    cred.resetTokenHash = prevHash;
    cred.resetTokenExpiresAt = prevExp;
    throw err;
  }
  return { token: rawToken, expiresAt };
}

export function revokeSessionJti(jti: string, expMs: number): void {
  const p = getPlatformState();
  const hadPrev = Object.prototype.hasOwnProperty.call(p.revokedSessionJtis, jti);
  const prevExp = p.revokedSessionJtis[jti];
  p.revokedSessionJtis[jti] = expMs;
  try {
    persistPlatformState();
  } catch (err) {
    if (hadPrev) p.revokedSessionJtis[jti] = prevExp;
    else delete p.revokedSessionJtis[jti];
    throw err;
  }
}

export function isSessionJtiRevoked(jti: string): boolean {
  const p = getPlatformState();
  return Boolean(p.revokedSessionJtis[jti]);
}

export function registerConnectorInPlatform(
  connectorId: string,
  tenantId: string,
  site: string
): number {
  const p = getPlatformState();
  const hadPrev = Object.prototype.hasOwnProperty.call(p.connectorRegistry, connectorId);
  const prevEntry = p.connectorRegistry[connectorId];
  const prevAbsVersion = prevEntry ? Math.abs(prevEntry.tokenVersion) : 0;
  const nextVersion = prevAbsVersion + 1;
  p.connectorRegistry[connectorId] = { tenantId, tokenVersion: nextVersion, site };
  try {
    persistPlatformState();
  } catch (err) {
    if (hadPrev && prevEntry) p.connectorRegistry[connectorId] = prevEntry;
    else delete p.connectorRegistry[connectorId];
    throw err;
  }
  return nextVersion;
}

export function revokeConnectorInPlatform(connectorId: string, tenantId: string): void {
  const p = getPlatformState();
  const entry = p.connectorRegistry[connectorId];
  if (entry && entry.tenantId === tenantId) {
    const prevVersion = entry.tokenVersion;
    entry.tokenVersion = -Math.max(1, Math.abs(entry.tokenVersion));
    try {
      persistPlatformState();
    } catch (err) {
      entry.tokenVersion = prevVersion;
      throw err;
    }
  }
}

export function removeConnectorFromPlatform(connectorId: string, tenantId: string): void {
  const p = getPlatformState();
  const entry = p.connectorRegistry[connectorId];
  if (entry && entry.tenantId === tenantId) {
    delete p.connectorRegistry[connectorId];
    try {
      persistPlatformState();
    } catch (err) {
      p.connectorRegistry[connectorId] = entry;
      throw err;
    }
  }
}

export function verifyConnectorRegistration(
  connectorId: string,
  tenantId: string,
  tokenVersion: number
): boolean {
  if (!Number.isInteger(tokenVersion) || tokenVersion < 1) return false;
  const p = getPlatformState();
  const entry = p.connectorRegistry[connectorId];
  if (!entry) return false;
  return entry.tenantId === tenantId && entry.tokenVersion === tokenVersion;
}

export function cleanupTenantPlatformEntries(
  tenantId: string,
  retainedUserIds: Set<string>,
  retainedConnectorIds: Set<string>
): void {
  const p = getPlatformState();
  const removedCreds: Array<[string, UserCredentialRecord]> = [];
  const removedEmails: Array<[string, { tenantId: string; userId: string }]> = [];
  const removedConns: Array<[string, { tenantId: string; tokenVersion: number; site: string }]> = [];
  let changed = false;

  for (const [key, cred] of Object.entries(p.userCredentials)) {
    if (cred.tenantId === tenantId && !retainedUserIds.has(cred.userId)) {
      removedCreds.push([key, cred]);
      delete p.userCredentials[key];
      const normalizedEmail = cred.email.trim().toLowerCase();
      const idx = p.emailIndex[normalizedEmail];
      if (idx && idx.tenantId === tenantId && idx.userId === cred.userId) {
        removedEmails.push([normalizedEmail, idx]);
        delete p.emailIndex[normalizedEmail];
      }
      changed = true;
    }
  }

  for (const [email, idx] of Object.entries(p.emailIndex)) {
    if (idx.tenantId === tenantId && !retainedUserIds.has(idx.userId)) {
      removedEmails.push([email, idx]);
      delete p.emailIndex[email];
      changed = true;
    }
  }

  for (const [connId, entry] of Object.entries(p.connectorRegistry)) {
    if (entry.tenantId === tenantId && !retainedConnectorIds.has(connId)) {
      removedConns.push([connId, entry]);
      delete p.connectorRegistry[connId];
      changed = true;
    }
  }

  if (changed) {
    try {
      persistPlatformState();
    } catch (err) {
      for (const [key, cred] of removedCreds) p.userCredentials[key] = cred;
      for (const [email, idx] of removedEmails) p.emailIndex[email] = idx;
      for (const [connId, entry] of removedConns) p.connectorRegistry[connId] = entry;
      throw err;
    }
  }
}

function getTenantStorageBytes(_tenantId: string): number {
  return getSqliteFileSizeBytes(DATA_DIR);
}

export function getStorageHealth(tenantId = getCurrentTenantId()): StorageHealthInfo {
  const vaultDiag = getVaultDiagnostics();
  return {
    mode: 'sqlite',
    lastPersistAt,
    lastPersistError,
    tenantBytes: getTenantStorageBytes(tenantId),
    vaultEntries: vaultDiag.vaultEntries,
    persistentKeysActive: vaultDiag.persistentKeysActive,
    vaultLoadError: vaultDiag.vaultLoadError,
    keyLoadError: vaultDiag.keyLoadError,
    envSecretsConfigured: vaultDiag.envSecretsConfigured,
  };
}

export function computeTenantUsage(tenantId = getCurrentTenantId()): TenantUsageSummary {
  const tenant = getTenantById(tenantId) || getCurrentTenant();
  const db = getTenantDatabase(tenantId);
  return {
    subscriptionStatus: tenant.subscriptionStatus,
    usedAssets: db.assets.length,
    usedSeats: db.users.filter((u) => u.active).length,
    usedConnectors: db.connectors.length,
    storageBytes: getTenantStorageBytes(tenantId),
  };
}

export function buildSoftwareCountsByAsset(software: InstalledSoftware[]): Record<string, number> {
  const map: Record<string, number> = {};
  for (const s of software) {
    map[s.assetId] = (map[s.assetId] || 0) + 1;
  }
  return map;
}

export function sanitizeUserForClient(user: UserAccount, tenantId: string): UserAccount {
  const cred = getUserCredential(tenantId, user.id);
  return {
    id: user.id,
    tenantId,
    name: user.name,
    email: user.email,
    role: user.role,
    department: user.department,
    active: user.active,
    passwordSet: Boolean(cred?.passwordHash),
    lastLoginAt: cred?.lastLoginAt || user.lastLoginAt || null,
  };
}

export function buildPaginatedAssetsResult(
  assets: Asset[],
  softwareCounts: Record<string, number>,
  query: {
    page?: number;
    pageSize?: number;
    search?: string;
    groupTag?: string;
    subGroupTag?: string;
    site?: string;
    department?: string;
    assetType?: string;
    environment?: string;
    criticality?: string;
    health?: string;
    sortBy?: string;
    sortDir?: string;
  }
) {
  const q = (query.search || '').trim().toLowerCase();
  const filtered = assets.filter((a) => {
    if (q) {
      const hit =
        a.hostname.toLowerCase().includes(q) ||
        a.ipAddresses.some((ip) => ip.toLowerCase().includes(q)) ||
        a.macAddress.toLowerCase().includes(q) ||
        a.osOrFirmwareVersion.toLowerCase().includes(q) ||
        a.site.toLowerCase().includes(q) ||
        a.department.toLowerCase().includes(q) ||
        (a.groupTag || '').toLowerCase().includes(q) ||
        (a.subGroupTag || '').toLowerCase().includes(q) ||
        (a.adMetadata?.ouPath || '').toLowerCase().includes(q) ||
        (a.adMetadata?.managedBy || '').toLowerCase().includes(q) ||
        (a.adMetadata?.securityGroups || []).some((g) => g.toLowerCase().includes(q)) ||
        (a.tags || []).some((t) => t.toLowerCase().includes(q));
      if (!hit) return false;
    }
    if (query.groupTag === '__UNGROUPED__' && a.groupTag?.trim()) return false;
    if (query.groupTag && query.groupTag !== 'ALL' && query.groupTag !== '__UNGROUPED__' && (a.groupTag || '') !== query.groupTag) {
      return false;
    }
    if (query.subGroupTag && query.subGroupTag !== 'ALL' && (a.subGroupTag || '') !== query.subGroupTag) {
      return false;
    }
    if (query.site && query.site !== 'ALL' && a.site !== query.site) return false;
    if (query.department && query.department !== 'ALL' && a.department !== query.department) return false;
    if (query.assetType && query.assetType !== 'ALL' && a.assetType !== query.assetType) return false;
    if (query.environment && query.environment !== 'ALL' && a.environment !== query.environment) return false;
    if (query.criticality && query.criticality !== 'ALL' && a.criticality !== query.criticality) return false;
    if (query.health && query.health !== 'ALL' && a.connectorHealth !== query.health) return false;
    return true;
  });

  const dir = query.sortDir === 'desc' ? -1 : 1;
  const sortBy = query.sortBy || 'hostname';
  if (sortBy === 'lastScanAt') {
    const scanTimes = new Map<string, number>();
    for (const a of filtered) {
      scanTimes.set(a.id, a.lastScanAt ? Date.parse(a.lastScanAt) || 0 : 0);
    }
    filtered.sort((a, b) => ((scanTimes.get(a.id) ?? 0) - (scanTimes.get(b.id) ?? 0)) * dir);
  } else {
    filtered.sort((a, b) => {
      if (sortBy === 'softwareCount') {
        return ((softwareCounts[a.id] || 0) - (softwareCounts[b.id] || 0)) * dir;
      }
      if (sortBy === 'ip') return (a.ipAddresses[0] || '').localeCompare(b.ipAddresses[0] || '') * dir;
      if (sortBy === 'health') return a.connectorHealth.localeCompare(b.connectorHealth) * dir;
      return a.hostname.localeCompare(b.hostname) * dir;
    });
  }

  const pageSize = Math.min(200, Math.max(1, Number(query.pageSize) || 25));
  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const page = Math.min(totalPages, Math.max(1, Number(query.page) || 1));
  const start = (page - 1) * pageSize;

  return {
    items: filtered.slice(start, start + pageSize),
    pagination: { page, pageSize, total, totalPages },
  };
}
