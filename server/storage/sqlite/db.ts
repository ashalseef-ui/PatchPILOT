import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { PatchPilotDatabase, UserAccount } from '../../../shared/types/index.ts';
import {
  applyCollectionDiff,
  deleteAllTenantCollections,
  loadAllTenantCollections,
} from './collectionsCodec.ts';
import { ensureNormalizedSqliteSchema } from './legacyMigrate.ts';
import {
  applySqlitePragmas,
  tableExists,
  TENANT_COLLECTION_KEYS,
  type TenantCollectionKey,
  withSqliteTransaction,
} from './schema.ts';
import {
  loadAcknowledgedAlerts,
  loadAssetsRelational,
  loadAssetUpdatesRelational,
  loadAuditLogRelational,
  loadAutoGroupUndo,
  loadInstalledSoftwareRelational,
  loadTenantSettings,
  loadTenantsWithSso,
  loadUpdatesRelational,
  loadWizardProgress,
  saveAcknowledgedAlerts,
  saveAutoGroupUndo,
  saveTenantSettings,
  saveWizardProgress,
  upsertAssetsRelational,
  upsertAssetUpdatesRelational,
  upsertAuditLogRelational,
  upsertInstalledSoftwareRelational,
  upsertTenantWithSso,
  upsertUpdatesRelational,
} from './tenantCodec.ts';
import type { PlatformState, UserCredentialRecord } from '../types.ts';

let sqliteInstance: DatabaseSync | null = null;
let activeSqlitePath: string | null = null;
let exitHookRegistered = false;
const sqliteCollectionHashes = new Map<string, string>();
const sqliteRowHashes = new Map<string, Map<string, string>>();

function hashStrings(parts: string[]): string {
  const hash = crypto.createHash('sha256');
  for (let i = 0; i < parts.length; i++) {
    hash.update(String(parts[i].length));
    hash.update(':');
    hash.update(parts[i]);
    hash.update('|');
  }
  return hash.digest('base64');
}

function digestItemsOnce(items: ReadonlyArray<unknown>): { serialized: string[]; digest: string } {
  const serialized = new Array<string>(items.length);
  const hash = crypto.createHash('sha256');
  for (let i = 0; i < items.length; i++) {
    const sig = JSON.stringify(items[i]);
    serialized[i] = sig;
    hash.update(String(sig.length));
    hash.update(':');
    hash.update(sig);
    hash.update('|');
  }
  return { serialized, digest: hash.digest('base64') };
}

function hashRow(sortOrder: number, sig: string): string {
  return crypto.createHash('sha256').update(`${sortOrder}:${sig}`).digest('base64');
}

function clearTenantCollectionHashes(tenantId: string): void {
  const marker = `::${tenantId}::`;
  for (const key of sqliteCollectionHashes.keys()) {
    if (key.includes(marker)) sqliteCollectionHashes.delete(key);
  }
  for (const key of sqliteRowHashes.keys()) {
    if (key.includes(marker)) sqliteRowHashes.delete(key);
  }
}

interface DiffSyncResult<T> {
  hasPrev: boolean;
  upserts: Array<{ id: string; sortOrder: number; item: T }>;
  deletes: string[];
  nextMap: Map<string, string>;
}

function computeRowDiff<T>(
  cacheKey: string,
  items: ReadonlyArray<T>,
  signatures: ReadonlyArray<string>,
  getId: (item: T, index: number) => string,
  getSortOrder: (index: number, total: number) => number
): DiffSyncResult<T> {
  const prevMap = sqliteRowHashes.get(cacheKey);
  const nextMap = new Map<string, string>();
  const deduped = new Map<string, { id: string; sortOrder: number; item: T; digest: string }>();
  const total = items.length;

  for (let i = 0; i < total; i++) {
    const id = getId(items[i], i);
    const sortOrder = getSortOrder(i, total);
    const digest = hashRow(sortOrder, signatures[i]);
    deduped.set(id, { id, sortOrder, item: items[i], digest });
    nextMap.set(id, digest);
  }

  if (!prevMap) {
    return {
      hasPrev: false,
      upserts: Array.from(deduped.values()),
      deletes: [],
      nextMap,
    };
  }

  const upserts: Array<{ id: string; sortOrder: number; item: T }> = [];
  for (const [id, rec] of deduped.entries()) {
    if (prevMap.get(id) !== rec.digest) upserts.push(rec);
  }
  const deletes: string[] = [];
  for (const prevId of prevMap.keys()) {
    if (!deduped.has(prevId)) deletes.push(prevId);
  }
  return { hasPrev: true, upserts, deletes, nextMap };
}

export function getSqliteDatabasePath(dataDir: string): string {
  const configured = process.env.PATCHPILOT_SQLITE_FILE?.trim();
  if (configured) {
    return path.isAbsolute(configured) ? configured : path.resolve(process.cwd(), configured);
  }
  return path.join(dataDir, 'patchpilot.sqlite');
}

export function closeSqlite(): void {
  const instance = sqliteInstance;
  sqliteInstance = null;
  activeSqlitePath = null;
  sqliteCollectionHashes.clear();
  sqliteRowHashes.clear();
  if (!instance) return;
  try {
    instance.exec('PRAGMA optimize');
  } catch {
    // Best-effort query planner maintenance
  }
  try {
    instance.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } catch {
    // Best-effort checkpoint before closing handle
  }
  try {
    instance.close();
  } catch {
    // Safe best-effort close
  }
}

function registerExitCheckpoint(): void {
  if (exitHookRegistered) return;
  exitHookRegistered = true;
  process.once('exit', () => {
    closeSqlite();
  });
}

function openSqliteDatabase(dataDir: string): DatabaseSync {
  const targetPath = getSqliteDatabasePath(dataDir);
  if (sqliteInstance && activeSqlitePath === targetPath) {
    return sqliteInstance;
  }
  if (sqliteInstance) closeSqlite();
  sqliteCollectionHashes.clear();
  sqliteRowHashes.clear();
  const dir = path.dirname(targetPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(targetPath);
  applySqlitePragmas(db);
  ensureNormalizedSqliteSchema(db);
  try {
    fs.chmodSync(targetPath, 0o600);
  } catch {
    // Windows filesystems ignore POSIX chmod
  }
  sqliteInstance = db;
  activeSqlitePath = targetPath;
  registerExitCheckpoint();
  return db;
}

export function loadPlatformFromSqlite(dataDir: string): PlatformState | null {
  const db = openSqliteDatabase(dataDir);
  const schemaRow = db
    .prepare('SELECT value FROM platform_meta WHERE key = ?')
    .get('schemaVersion') as { value: string } | undefined;
  if (!schemaRow) return null;

  const bootstrapRow = db
    .prepare('SELECT value FROM platform_meta WHERE key = ?')
    .get('bootstrapClaimed') as { value: string } | undefined;

  const tenants = loadTenantsWithSso(db);

  const credRows = db
    .prepare(
      'SELECT tenant_id, user_id, email, password_hash, token_version, updated_at, last_login_at, reset_token_hash, reset_token_expires_at FROM user_credentials'
    )
    .all() as Array<{
    tenant_id: string;
    user_id: string;
    email: string;
    password_hash: string;
    token_version: number;
    updated_at: string;
    last_login_at: string | null;
    reset_token_hash: string | null;
    reset_token_expires_at: string | null;
  }>;

  const userCredentials: Record<string, UserCredentialRecord> = {};
  const emailIndex: PlatformState['emailIndex'] = {};
  for (const r of credRows) {
    userCredentials[`${r.tenant_id}:${r.user_id}`] = {
      userId: r.user_id,
      tenantId: r.tenant_id,
      email: r.email,
      passwordHash: r.password_hash,
      tokenVersion: r.token_version,
      updatedAt: r.updated_at,
      lastLoginAt: r.last_login_at,
      resetTokenHash: r.reset_token_hash,
      resetTokenExpiresAt: r.reset_token_expires_at,
    };
    emailIndex[r.email.trim().toLowerCase()] = { tenantId: r.tenant_id, userId: r.user_id };
  }

  const userEmails = db.prepare('SELECT tenant_id, id, email FROM users').all() as Array<{
    tenant_id: string;
    id: string;
    email: string;
  }>;
  for (const u of userEmails) {
    const norm = u.email.trim().toLowerCase();
    if (!emailIndex[norm]) emailIndex[norm] = { tenantId: u.tenant_id, userId: u.id };
  }

  const revokedRows = db
    .prepare('SELECT jti, expires_at_ms FROM revoked_sessions')
    .all() as Array<{ jti: string; expires_at_ms: number }>;
  const revokedSessionJtis: Record<string, number> = {};
  for (const r of revokedRows) revokedSessionJtis[r.jti] = r.expires_at_ms;

  const connRows = db
    .prepare('SELECT connector_id, tenant_id, token_version, site FROM connector_registry')
    .all() as Array<{
    connector_id: string;
    tenant_id: string;
    token_version: number;
    site: string;
  }>;
  const connectorRegistry: PlatformState['connectorRegistry'] = {};
  for (const r of connRows) {
    connectorRegistry[r.connector_id] = {
      tenantId: r.tenant_id,
      tokenVersion: r.token_version,
      site: r.site,
    };
  }

  return {
    schemaVersion: Number(schemaRow.value) || 3,
    bootstrapClaimed: bootstrapRow?.value === '1',
    tenants,
    userCredentials,
    emailIndex,
    revokedSessionJtis,
    connectorRegistry,
  };
}

export function savePlatformToSqlite(dataDir: string, state: PlatformState): void {
  const db = openSqliteDatabase(dataDir);
  const prefix = `${activeSqlitePath || dataDir}::__platform__::`;
  const pendingCollectionHashes: Array<[string, string]> = [];
  const pendingRowMaps: Array<[string, Map<string, string>]> = [];

  const shouldWrite = (bucket: string, digest: string): boolean => {
    const key = `${prefix}${bucket}`;
    if (sqliteCollectionHashes.get(key) === digest) return false;
    pendingCollectionHashes.push([key, digest]);
    return true;
  };

  const schemaVal = String(state.schemaVersion || 3);
  const bootVal = state.bootstrapClaimed ? '1' : '0';
  const writeMeta = shouldWrite('meta', hashStrings([schemaVal, bootVal]));

  const tenantsPack = digestItemsOnce(state.tenants);
  const tenantsDiff = shouldWrite('tenants', tenantsPack.digest)
    ? computeRowDiff(`${prefix}tenants`, state.tenants, tenantsPack.serialized, (t) => t.id, (i) => i)
    : null;

  const credItems = Object.values(state.userCredentials);
  const credsPack = digestItemsOnce(credItems);
  const credsDiff = shouldWrite('userCredentials', credsPack.digest)
    ? computeRowDiff(
        `${prefix}userCredentials`,
        credItems,
        credsPack.serialized,
        (c) => `${c.tenantId}:${c.userId}`,
        (i) => i
      )
    : null;

  const revokedEntries = Object.entries(state.revokedSessionJtis);
  const revokedPack = digestItemsOnce(revokedEntries);
  const revokedDiff = shouldWrite('revokedSessions', revokedPack.digest)
    ? computeRowDiff(`${prefix}revokedSessions`, revokedEntries, revokedPack.serialized, ([jti]) => jti, (i) => i)
    : null;

  const connEntries = Object.entries(state.connectorRegistry);
  const connPack = digestItemsOnce(connEntries);
  const connDiff = shouldWrite('connectorRegistry', connPack.digest)
    ? computeRowDiff(`${prefix}connectorRegistry`, connEntries, connPack.serialized, ([cid]) => cid, (i) => i)
    : null;

  if (!writeMeta && !tenantsDiff && !credsDiff && !revokedDiff && !connDiff) return;

  withSqliteTransaction(db, () => {
    if (writeMeta) {
      const upsertMeta = db.prepare(
        'INSERT INTO platform_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
      );
      upsertMeta.run('schemaVersion', schemaVal);
      upsertMeta.run('bootstrapClaimed', bootVal);
    }

    if (tenantsDiff) {
      if (!tenantsDiff.hasPrev) {
        db.prepare('DELETE FROM tenants').run();
      } else if (tenantsDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM tenants WHERE id = ?');
        for (const id of tenantsDiff.deletes) delStmt.run(id);
      }
      for (const u of tenantsDiff.upserts) upsertTenantWithSso(db, u.item);
      pendingRowMaps.push([`${prefix}tenants`, tenantsDiff.nextMap]);
    }

    if (credsDiff) {
      if (!credsDiff.hasPrev) {
        db.prepare('DELETE FROM user_credentials').run();
      } else if (credsDiff.deletes.length > 0) {
        const delCred = db.prepare('DELETE FROM user_credentials WHERE tenant_id = ? AND user_id = ?');
        for (const compKey of credsDiff.deletes) {
          const sep = compKey.indexOf(':');
          if (sep > 0) delCred.run(compKey.slice(0, sep), compKey.slice(sep + 1));
        }
      }
      if (credsDiff.upserts.length > 0) {
        const insertCred = db.prepare(
          'INSERT OR REPLACE INTO user_credentials (tenant_id, user_id, email, password_hash, token_version, updated_at, last_login_at, reset_token_hash, reset_token_expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const u of credsDiff.upserts) {
          const c = u.item;
          insertCred.run(
            c.tenantId,
            c.userId,
            c.email.trim().toLowerCase(),
            c.passwordHash,
            c.tokenVersion || 1,
            c.updatedAt,
            c.lastLoginAt ?? null,
            c.resetTokenHash ?? null,
            c.resetTokenExpiresAt ?? null
          );
        }
      }
      pendingRowMaps.push([`${prefix}userCredentials`, credsDiff.nextMap]);
    }

    if (revokedDiff) {
      if (!revokedDiff.hasPrev) {
        db.prepare('DELETE FROM revoked_sessions').run();
      } else if (revokedDiff.deletes.length > 0) {
        const delRev = db.prepare('DELETE FROM revoked_sessions WHERE jti = ?');
        for (const jti of revokedDiff.deletes) delRev.run(jti);
      }
      if (revokedDiff.upserts.length > 0) {
        const insertRevoked = db.prepare('INSERT OR REPLACE INTO revoked_sessions (jti, expires_at_ms) VALUES (?, ?)');
        for (const u of revokedDiff.upserts) insertRevoked.run(u.item[0], u.item[1]);
      }
      pendingRowMaps.push([`${prefix}revokedSessions`, revokedDiff.nextMap]);
    }

    if (connDiff) {
      if (!connDiff.hasPrev) {
        db.prepare('DELETE FROM connector_registry').run();
      } else if (connDiff.deletes.length > 0) {
        const delConn = db.prepare('DELETE FROM connector_registry WHERE connector_id = ?');
        for (const cid of connDiff.deletes) delConn.run(cid);
      }
      if (connDiff.upserts.length > 0) {
        const insertConn = db.prepare(
          'INSERT OR REPLACE INTO connector_registry (connector_id, tenant_id, token_version, site) VALUES (?, ?, ?, ?)'
        );
        for (const u of connDiff.upserts) {
          const [connectorId, entry] = u.item;
          insertConn.run(connectorId, entry.tenantId, entry.tokenVersion, entry.site);
        }
      }
      pendingRowMaps.push([`${prefix}connectorRegistry`, connDiff.nextMap]);
    }
  });

  for (const [k, d] of pendingCollectionHashes) sqliteCollectionHashes.set(k, d);
  for (const [k, m] of pendingRowMaps) sqliteRowHashes.set(k, m);
}

export function loadTenantFromSqlite(dataDir: string, tenantId: string): PatchPilotDatabase | null {
  const db = openSqliteDatabase(dataDir);
  const settings = loadTenantSettings(db, tenantId);
  if (!settings) return null;

  const userRows = db
    .prepare(
      'SELECT id, email, name, role, department, active, password_set, last_login_at FROM users WHERE tenant_id = ? ORDER BY sort_order ASC'
    )
    .all(tenantId) as Array<{
    id: string;
    email: string;
    name: string;
    role: UserAccount['role'];
    department: string;
    active: number;
    password_set: number;
    last_login_at: string | null;
  }>;
  const users: UserAccount[] = userRows.map((r) => ({
    id: r.id,
    tenantId,
    email: r.email,
    name: r.name,
    role: r.role,
    department: r.department,
    active: Boolean(r.active),
    passwordSet: Boolean(r.password_set),
    lastLoginAt: r.last_login_at,
  }));

  const collections = loadAllTenantCollections(db, tenantId);

  return {
    users,
    assets: loadAssetsRelational(db, tenantId),
    installedSoftware: loadInstalledSoftwareRelational(db, tenantId),
    updates: loadUpdatesRelational(db, tenantId),
    assetUpdates: loadAssetUpdatesRelational(db, tenantId),
    auditLog: loadAuditLogRelational(db, tenantId),
    ...collections,
    settings,
    acknowledgedAlerts: loadAcknowledgedAlerts(db, tenantId),
    lastAutoGroupUndo: loadAutoGroupUndo(db, tenantId),
    wizardProgress: loadWizardProgress(db, tenantId),
  };
}

export function saveTenantToSqlite(
  dataDir: string,
  tenantId: string,
  tenantDb: PatchPilotDatabase
): void {
  if (!tenantId || typeof tenantId !== 'string') {
    throw new Error('Cannot save tenant database without a valid tenantId.');
  }
  const db = openSqliteDatabase(dataDir);
  const hashPrefix = `${activeSqlitePath || dataDir}::${tenantId}::`;
  const pendingHashUpdates: Array<[string, string]> = [];
  const pendingRowMaps: Array<[string, Map<string, string>]> = [];
  const shouldWriteDigest = (bucket: string, nextDigest: string): boolean => {
    const cacheKey = `${hashPrefix}${bucket}`;
    if (sqliteCollectionHashes.get(cacheKey) === nextDigest) return false;
    pendingHashUpdates.push([cacheKey, nextDigest]);
    return true;
  };

  // Compute digests and diffs outside BEGIN IMMEDIATE so the write lock stays brief.
  const writeSettings = shouldWriteDigest('settings', hashStrings([JSON.stringify(tenantDb.settings)]));
  const writeAck = shouldWriteDigest('ackAlerts', hashStrings([JSON.stringify(tenantDb.acknowledgedAlerts ?? {})]));
  const writeUndo = shouldWriteDigest('autoGroupUndo', hashStrings([JSON.stringify(tenantDb.lastAutoGroupUndo ?? null)]));
  const writeWizard = shouldWriteDigest('wizardProgress', hashStrings([JSON.stringify(tenantDb.wizardProgress ?? null)]));

  const tailSortOrder = (i: number, total: number) => -(total - 1 - i);

  const usersPack = digestItemsOnce(tenantDb.users);
  const usersDiff = shouldWriteDigest('users', usersPack.digest)
    ? computeRowDiff(`${hashPrefix}users`, tenantDb.users, usersPack.serialized, (u) => u.id, (i) => i)
    : null;

  const assetsPack = digestItemsOnce(tenantDb.assets);
  const assetsDiff = shouldWriteDigest('assets', assetsPack.digest)
    ? computeRowDiff(`${hashPrefix}assets`, tenantDb.assets, assetsPack.serialized, (a) => a.id, tailSortOrder)
    : null;

  const swPack = digestItemsOnce(tenantDb.installedSoftware);
  const swDiff = shouldWriteDigest('installedSoftware', swPack.digest)
    ? computeRowDiff(`${hashPrefix}installedSoftware`, tenantDb.installedSoftware, swPack.serialized, (s) => s.id, (i) => i)
    : null;

  const updatesPack = digestItemsOnce(tenantDb.updates);
  const updatesDiff = shouldWriteDigest('updates', updatesPack.digest)
    ? computeRowDiff(`${hashPrefix}updates`, tenantDb.updates, updatesPack.serialized, (u) => u.id, tailSortOrder)
    : null;

  const auPack = digestItemsOnce(tenantDb.assetUpdates);
  const auDiff = shouldWriteDigest('assetUpdates', auPack.digest)
    ? computeRowDiff(`${hashPrefix}assetUpdates`, tenantDb.assetUpdates, auPack.serialized, (au) => au.id, (i) => i)
    : null;

  const auditPack = digestItemsOnce(tenantDb.auditLog);
  const auditDiff = shouldWriteDigest('auditLog', auditPack.digest)
    ? computeRowDiff(`${hashPrefix}auditLog`, tenantDb.auditLog, auditPack.serialized, (ev) => ev.id, tailSortOrder)
    : null;

  const collDiffs: Array<{
    key: TenantCollectionKey;
    rowKey: string;
    diff: DiffSyncResult<unknown>;
  }> = [];
  for (const key of TENANT_COLLECTION_KEYS) {
    const items = tenantDb[key];
    const safeItems: ReadonlyArray<unknown> = Array.isArray(items) ? items : [];
    const pack = digestItemsOnce(safeItems);
    if (!shouldWriteDigest(`coll:${key}`, pack.digest)) continue;
    const rowKey = `${hashPrefix}coll:${key}`;
    const diff = computeRowDiff(
      rowKey,
      safeItems,
      pack.serialized,
      (item, i) => {
        const rec = item as { id?: string; date?: string };
        return rec.id || (key === 'trendHistory' && rec.date ? `${rec.date}-${i}` : `${key}-${i}`);
      },
      key === 'trendHistory' ? (i) => i : tailSortOrder
    );
    collDiffs.push({ key, rowKey, diff });
  }

  if (
    !writeSettings &&
    !writeAck &&
    !writeUndo &&
    !writeWizard &&
    !usersDiff &&
    !assetsDiff &&
    !swDiff &&
    !updatesDiff &&
    !auDiff &&
    !auditDiff &&
    collDiffs.length === 0
  ) {
    return;
  }

  withSqliteTransaction(db, () => {
    const now = new Date().toISOString();
    if (writeSettings) saveTenantSettings(db, tenantId, tenantDb.settings, now);
    if (writeAck) saveAcknowledgedAlerts(db, tenantId, tenantDb.acknowledgedAlerts ?? {});
    if (writeUndo) saveAutoGroupUndo(db, tenantId, tenantDb.lastAutoGroupUndo ?? null);
    if (writeWizard) saveWizardProgress(db, tenantId, tenantDb.wizardProgress ?? null);

    if (usersDiff) {
      if (!usersDiff.hasPrev) db.prepare('DELETE FROM users WHERE tenant_id = ?').run(tenantId);
      else if (usersDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM users WHERE tenant_id = ? AND id = ?');
        for (const id of usersDiff.deletes) delStmt.run(tenantId, id);
      }
      if (usersDiff.upserts.length > 0) {
        const insertUser = db.prepare(
          'INSERT OR REPLACE INTO users (tenant_id, id, email, name, role, department, active, password_set, last_login_at, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const rec of usersDiff.upserts) {
          const u = rec.item;
          insertUser.run(
            tenantId,
            u.id,
            u.email.trim().toLowerCase(),
            u.name,
            u.role,
            u.department,
            u.active ? 1 : 0,
            u.passwordSet ? 1 : 0,
            u.lastLoginAt ?? null,
            rec.sortOrder
          );
        }
      }
      pendingRowMaps.push([`${hashPrefix}users`, usersDiff.nextMap]);
    }

    if (assetsDiff) {
      if (!assetsDiff.hasPrev) db.prepare('DELETE FROM assets WHERE tenant_id = ?').run(tenantId);
      else if (assetsDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM assets WHERE tenant_id = ? AND id = ?');
        for (const id of assetsDiff.deletes) delStmt.run(tenantId, id);
      }
      upsertAssetsRelational(db, tenantId, assetsDiff.upserts);
      pendingRowMaps.push([`${hashPrefix}assets`, assetsDiff.nextMap]);
    }

    if (swDiff) {
      if (!swDiff.hasPrev) db.prepare('DELETE FROM installed_software WHERE tenant_id = ?').run(tenantId);
      else if (swDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM installed_software WHERE tenant_id = ? AND id = ?');
        for (const id of swDiff.deletes) delStmt.run(tenantId, id);
      }
      upsertInstalledSoftwareRelational(db, tenantId, swDiff.upserts);
      pendingRowMaps.push([`${hashPrefix}installedSoftware`, swDiff.nextMap]);
    }

    if (updatesDiff) {
      if (!updatesDiff.hasPrev) db.prepare('DELETE FROM updates WHERE tenant_id = ?').run(tenantId);
      else if (updatesDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM updates WHERE tenant_id = ? AND id = ?');
        for (const id of updatesDiff.deletes) delStmt.run(tenantId, id);
      }
      upsertUpdatesRelational(db, tenantId, updatesDiff.upserts);
      pendingRowMaps.push([`${hashPrefix}updates`, updatesDiff.nextMap]);
    }

    if (auDiff) {
      if (!auDiff.hasPrev) db.prepare('DELETE FROM asset_updates WHERE tenant_id = ?').run(tenantId);
      else if (auDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM asset_updates WHERE tenant_id = ? AND id = ?');
        for (const id of auDiff.deletes) delStmt.run(tenantId, id);
      }
      upsertAssetUpdatesRelational(db, tenantId, auDiff.upserts);
      pendingRowMaps.push([`${hashPrefix}assetUpdates`, auDiff.nextMap]);
    }

    if (auditDiff) {
      if (!auditDiff.hasPrev) db.prepare('DELETE FROM audit_log WHERE tenant_id = ?').run(tenantId);
      else if (auditDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM audit_log WHERE tenant_id = ? AND id = ?');
        for (const id of auditDiff.deletes) delStmt.run(tenantId, id);
      }
      upsertAuditLogRelational(db, tenantId, auditDiff.upserts);
      pendingRowMaps.push([`${hashPrefix}auditLog`, auditDiff.nextMap]);
    }

    for (const { key, rowKey, diff } of collDiffs) {
      applyCollectionDiff(db, tenantId, key, diff.hasPrev, diff.deletes, diff.upserts);
      pendingRowMaps.push([rowKey, diff.nextMap]);
    }
  });

  for (const [cacheKey, digest] of pendingHashUpdates) sqliteCollectionHashes.set(cacheKey, digest);
  for (const [rowKey, nextMap] of pendingRowMaps) sqliteRowHashes.set(rowKey, nextMap);
}

export function deleteTenantFromSqlite(dataDir: string, tenantId: string): void {
  if (!tenantId) return;
  const db = openSqliteDatabase(dataDir);
  withSqliteTransaction(db, () => {
    db.prepare('DELETE FROM tenant_settings WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM tenant_acknowledged_alerts WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM tenant_wizard_progress WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM tenant_auto_group_undo WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM users WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM assets WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM installed_software WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM updates WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM asset_updates WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM audit_log WHERE tenant_id = ?').run(tenantId);
    deleteAllTenantCollections(db, tenantId);
    db.prepare('DELETE FROM vault_entries WHERE tenant_id = ?').run(tenantId);
  });
  clearTenantCollectionHashes(tenantId);
}

export interface VaultEntryRecord {
  vaultKeyId: string;
  tenantId: string;
  encryptedPayload: string;
  iv: string;
  tag: string;
  keyVersion: number;
  updatedAt: string;
}

export function loadVaultEntriesFromSqlite(dataDir: string): VaultEntryRecord[] {
  const dbPath = getSqliteDatabasePath(dataDir);
  if (!fs.existsSync(dbPath)) return [];
  const db = openSqliteDatabase(dataDir);
  const rows = db
    .prepare(
      'SELECT vault_key_id, tenant_id, encrypted_payload, iv, tag, key_version, updated_at FROM vault_entries'
    )
    .all() as Array<{
    vault_key_id: string;
    tenant_id: string;
    encrypted_payload: string;
    iv: string;
    tag: string;
    key_version: number;
    updated_at: string;
  }>;
  return rows.map((r) => ({
    vaultKeyId: r.vault_key_id,
    tenantId: r.tenant_id,
    encryptedPayload: r.encrypted_payload,
    iv: r.iv,
    tag: r.tag,
    keyVersion: Number(r.key_version) || 1,
    updatedAt: r.updated_at,
  }));
}

export function hasVaultEntriesInSqlite(dataDir: string): boolean {
  const dbPath = getSqliteDatabasePath(dataDir);
  if (!fs.existsSync(dbPath)) return false;
  const db = openSqliteDatabase(dataDir);
  const row = db.prepare('SELECT 1 AS present FROM vault_entries LIMIT 1').get() as
    | { present: number }
    | undefined;
  return Boolean(row?.present);
}

export function upsertVaultEntryInSqlite(dataDir: string, entry: VaultEntryRecord): void {
  const db = openSqliteDatabase(dataDir);
  db.prepare(
    `INSERT OR REPLACE INTO vault_entries (
      vault_key_id, tenant_id, encrypted_payload, iv, tag, key_version, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    entry.vaultKeyId,
    entry.tenantId,
    entry.encryptedPayload,
    entry.iv,
    entry.tag,
    entry.keyVersion,
    entry.updatedAt
  );
}

export function upsertVaultEntriesBatchInSqlite(
  dataDir: string,
  entries: ReadonlyArray<VaultEntryRecord>
): void {
  if (entries.length === 0) return;
  const db = openSqliteDatabase(dataDir);
  withSqliteTransaction(db, () => {
    const stmt = db.prepare(
      `INSERT OR IGNORE INTO vault_entries (
        vault_key_id, tenant_id, encrypted_payload, iv, tag, key_version, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    for (const entry of entries) {
      stmt.run(
        entry.vaultKeyId,
        entry.tenantId,
        entry.encryptedPayload,
        entry.iv,
        entry.tag,
        entry.keyVersion,
        entry.updatedAt
      );
    }
  });
}

export function deleteVaultEntryInSqlite(
  dataDir: string,
  vaultKeyId: string,
  tenantId: string
): boolean {
  const dbPath = getSqliteDatabasePath(dataDir);
  if (!fs.existsSync(dbPath)) return false;
  const db = openSqliteDatabase(dataDir);
  const result = db
    .prepare('DELETE FROM vault_entries WHERE vault_key_id = ? AND tenant_id = ?')
    .run(vaultKeyId, tenantId);
  return Number(result.changes) > 0;
}

export function verifySqliteIntegrity(dataDir: string): { ok: boolean; details: string[] } {
  try {
    const db = openSqliteDatabase(dataDir);
    const rows = db.prepare('PRAGMA quick_check').all() as Array<{ quick_check: string }>;
    const details = rows.map((r) => String(r.quick_check));
    const ok = details.length === 1 && details[0].toLowerCase() === 'ok';
    return { ok, details };
  } catch (err) {
    return {
      ok: false,
      details: [err instanceof Error ? err.message : 'Integrity check failed'],
    };
  }
}

export function getSqliteFileSizeBytes(dataDir: string): number {
  try {
    const dbPath = getSqliteDatabasePath(dataDir);
    let total = 0;
    for (const candidate of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
      if (fs.existsSync(candidate)) total += fs.statSync(candidate).size;
    }
    return total;
  } catch {
    return 0;
  }
}

export function checkpointSqlite(dataDir: string): void {
  try {
    const db = openSqliteDatabase(dataDir);
    db.exec('PRAGMA optimize');
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } catch {
    // Best-effort checkpoint; WAL remains intact on failure
  }
}

export function clearAllSqliteHashes(): void {
  sqliteCollectionHashes.clear();
  sqliteRowHashes.clear();
}

export function createSqliteSnapshotFile(dataDir: string, destinationPath: string): void {
  const db = openSqliteDatabase(dataDir);
  const resolvedDest = path.resolve(destinationPath);
  const destDir = path.dirname(resolvedDest);
  if (!fs.existsSync(destDir)) {
    fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
  }
  if (fs.existsSync(resolvedDest)) {
    fs.rmSync(resolvedDest, { force: true });
  }
  const escapedPath = resolvedDest.replace(/'/g, "''");
  db.exec(`VACUUM INTO '${escapedPath}'`);
  try {
    fs.chmodSync(resolvedDest, 0o600);
  } catch {
    // Windows filesystems ignore POSIX chmod
  }
}

export function createSqliteBackupFile(dataDir: string): {
  filename: string;
  sizeBytes: number;
  createdAt: string;
} {
  const now = new Date();
  const stamp = now.toISOString().replace(/[:.]/g, '-');
  const filename = `seefpatchpulse-backup-${stamp}.sqlite`;
  const destPath = path.resolve(dataDir, 'backups', filename);
  createSqliteSnapshotFile(dataDir, destPath);
  const stat = fs.statSync(destPath);
  return {
    filename,
    sizeBytes: stat.size,
    createdAt: now.toISOString(),
  };
}

const AUTO_SNAPSHOT_FILE_RE = /^seefpatchpulse-auto-.*\.sqlite$/;
const lastAutoSnapshotAtMs = new Map<string, number>();

export function createAutoSqliteSnapshot(
  dataDir: string,
  options?: {
    reason?: string;
    maxSnapshots?: number;
    minIntervalMs?: number;
  }
): { created: boolean; filename?: string; path?: string; skippedReason?: string } {
  const resolvedDir = path.resolve(dataDir);
  const minIntervalMs = options?.minIntervalMs ?? 5 * 60_000;
  const maxSnapshots = Math.max(1, Math.min(20, options?.maxSnapshots ?? 5));
  const nowMs = Date.now();
  const prevMs = lastAutoSnapshotAtMs.get(resolvedDir) ?? 0;
  if (minIntervalMs > 0 && nowMs - prevMs < minIntervalMs) {
    return { created: false, skippedReason: 'cooldown' };
  }

  const autoDir = path.resolve(resolvedDir, 'backups', 'auto');
  const now = new Date(nowMs);
  const stamp = now.toISOString().replace(/[:.]/g, '-');
  const reasonSlug =
    (options?.reason || 'pre-change')
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 32) || 'pre-change';
  const filename = `seefpatchpulse-auto-${stamp}-${reasonSlug}.sqlite`;
  const destPath = path.resolve(autoDir, filename);
  createSqliteSnapshotFile(resolvedDir, destPath);
  lastAutoSnapshotAtMs.set(resolvedDir, nowMs);

  try {
    const entries = fs
      .readdirSync(autoDir)
      .filter((name) => AUTO_SNAPSHOT_FILE_RE.test(name))
      .sort()
      .reverse();
    for (let i = maxSnapshots; i < entries.length; i++) {
      const candidate = path.resolve(autoDir, entries[i]);
      try {
        const stat = fs.lstatSync(candidate);
        if (!stat.isSymbolicLink() && stat.isFile()) {
          fs.unlinkSync(candidate);
        }
      } catch {
        /* ignore rotation unlink failure */
      }
    }
  } catch {
    /* ignore auto snapshot rotation error */
  }

  return { created: true, filename, path: destPath };
}

export function inspectSqliteBackupFile(sqliteFilePath: string): {
  integrityOk: boolean;
  integrityDetails: string[];
  counts: {
    tenants: number;
    assets: number;
    software: number;
    updates: number;
    deployments: number;
    credentials: number;
    users: number;
    auditEvents: number;
    vaultEntries: number;
  };
} {
  const resolved = path.resolve(sqliteFilePath);
  const probe = new DatabaseSync(resolved, { readOnly: true });
  try {
    const checkRows = probe.prepare('PRAGMA quick_check').all() as Array<{ quick_check: string }>;
    const integrityDetails = checkRows.map((r) => String(r.quick_check));
    const integrityOk =
      integrityDetails.length === 1 && integrityDetails[0].toLowerCase() === 'ok';

    const countTable = (table: string): number => {
      try {
        if (!tableExists(probe, table)) return 0;
        const row = probe.prepare(`SELECT COUNT(*) AS cnt FROM ${table}`).get() as
          | { cnt: number }
          | undefined;
        return Number(row?.cnt || 0);
      } catch {
        return 0;
      }
    };

    const countNormalizedOrLegacy = (table: string, legacyDocType: string): number => {
      if (tableExists(probe, table)) return countTable(table);
      try {
        if (!tableExists(probe, 'tenant_documents')) return 0;
        const row = probe
          .prepare('SELECT COUNT(*) AS cnt FROM tenant_documents WHERE doc_type = ?')
          .get(legacyDocType) as { cnt: number } | undefined;
        return Number(row?.cnt || 0);
      } catch {
        return 0;
      }
    };

    return {
      integrityOk,
      integrityDetails,
      counts: {
        tenants: countTable('tenants'),
        assets: countTable('assets'),
        software: countTable('installed_software'),
        updates: countTable('updates'),
        deployments: countNormalizedOrLegacy('deployments', 'deployments'),
        credentials: countNormalizedOrLegacy('credential_refs', 'credentialRefs'),
        users: countTable('users'),
        auditEvents: countTable('audit_log'),
        vaultEntries: countTable('vault_entries'),
      },
    };
  } finally {
    probe.close();
  }
}
