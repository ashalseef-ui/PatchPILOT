import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  Asset,
  AssetUpdate,
  AuditEvent,
  AutoGroupUndoSnapshot,
  GovernanceSettings,
  InstalledSoftware,
  PatchPilotDatabase,
  SetupWizardProgress,
  TenantRecord,
  UpdateItem,
  UserAccount,
} from '../../shared/types.ts';
import {
  initSqliteSchema,
  TENANT_DOC_KEYS,
  type TenantDocCollectionKey,
  withSqliteTransaction,
} from './sqliteSchema.ts';
import type { PlatformState, UserCredentialRecord } from './store.ts';

let sqliteInstance: DatabaseSync | null = null;
let activeSqlitePath: string | null = null;
let exitHookRegistered = false;
const sqliteCollectionHashes = new Map<string, string>();
const sqliteRowHashes = new Map<string, Map<string, string>>();

function safeJsonParse<T>(raw: string, context: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'invalid JSON';
    throw new Error(`Corrupt JSON in SQLite ${context}: ${reason}`);
  }
}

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

function serializeItemsOnce(items: ReadonlyArray<unknown>): { serialized: string[]; digest: string } {
  const serialized = new Array<string>(items.length);
  const hash = crypto.createHash('sha256');
  for (let i = 0; i < items.length; i++) {
    const json = JSON.stringify(items[i]);
    serialized[i] = json;
    hash.update(String(json.length));
    hash.update(':');
    hash.update(json);
    hash.update('|');
  }
  return { serialized, digest: hash.digest('base64') };
}

function hashRow(sortOrder: number, json: string): string {
  return crypto.createHash('sha256').update(`${sortOrder}:${json}`).digest('base64');
}

function clearTenantCollectionHashes(tenantId: string): void {
  const marker = `::${tenantId}::`;
  for (const key of sqliteCollectionHashes.keys()) {
    if (key.includes(marker)) {
      sqliteCollectionHashes.delete(key);
    }
  }
  for (const key of sqliteRowHashes.keys()) {
    if (key.includes(marker)) {
      sqliteRowHashes.delete(key);
    }
  }
}

interface DiffSyncResult<T> {
  hasPrev: boolean;
  upserts: Array<{ id: string; sortOrder: number; json: string; item: T }>;
  deletes: string[];
  nextMap: Map<string, string>;
}

/**
 * Computes exact per-row inserts/updates and deletes against the last committed snapshot map.
 * Preserves last-write-wins semantics for duplicate IDs identically to INSERT OR REPLACE.
 * On the first write in a process (hasPrev === false), caller performs a clean replace to
 * seed row digests accurately even if pre-existing DB rows were deleted before restart.
 */
function computeRowDiff<T>(
  cacheKey: string,
  items: ReadonlyArray<T>,
  serialized: ReadonlyArray<string>,
  getId: (item: T, index: number) => string,
  getSortOrder: (index: number, total: number) => number
): DiffSyncResult<T> {
  const prevMap = sqliteRowHashes.get(cacheKey);
  const nextMap = new Map<string, string>();
  const deduped = new Map<string, { id: string; sortOrder: number; json: string; item: T; digest: string }>();
  const total = items.length;

  for (let i = 0; i < total; i++) {
    const id = getId(items[i], i);
    const sortOrder = getSortOrder(i, total);
    const json = serialized[i];
    const digest = hashRow(sortOrder, json);
    deduped.set(id, { id, sortOrder, json, item: items[i], digest });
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

  const upserts: Array<{ id: string; sortOrder: number; json: string; item: T }> = [];
  for (const [id, rec] of deduped.entries()) {
    if (prevMap.get(id) !== rec.digest) {
      upserts.push(rec);
    }
  }
  const deletes: string[] = [];
  for (const prevId of prevMap.keys()) {
    if (!deduped.has(prevId)) {
      deletes.push(prevId);
    }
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
  if (sqliteInstance) {
    closeSqlite();
  }
  sqliteCollectionHashes.clear();
  sqliteRowHashes.clear();
  const dir = path.dirname(targetPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(targetPath);
  initSqliteSchema(db);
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

  const tenantRows = db
    .prepare(
      'SELECT id, name, slug, subscription_status, billing_email, created_at, updated_at, sso_config_json FROM tenants ORDER BY created_at ASC'
    )
    .all() as Array<{
    id: string;
    name: string;
    slug: string;
    subscription_status: TenantRecord['subscriptionStatus'];
    billing_email: string;
    created_at: string;
    updated_at: string;
    sso_config_json: string;
  }>;

  const tenants: TenantRecord[] = tenantRows.map((r) => ({
    id: r.id,
    name: r.name,
    slug: r.slug,
    subscriptionStatus: r.subscription_status,
    billingEmail: r.billing_email,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    ssoConfig: safeJsonParse<TenantRecord['ssoConfig']>(
      r.sso_config_json,
      `tenants[${r.id}].sso_config_json`
    ),
  }));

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
    const key = `${r.tenant_id}:${r.user_id}`;
    userCredentials[key] = {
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

  // Also include users without password credentials in emailIndex so login/signup collisions are preserved.
  const userEmails = db.prepare('SELECT tenant_id, id, email FROM users').all() as Array<{
    tenant_id: string;
    id: string;
    email: string;
  }>;
  for (const u of userEmails) {
    const norm = u.email.trim().toLowerCase();
    if (!emailIndex[norm]) {
      emailIndex[norm] = { tenantId: u.tenant_id, userId: u.id };
    }
  }

  const revokedRows = db
    .prepare('SELECT jti, expires_at_ms FROM revoked_sessions')
    .all() as Array<{ jti: string; expires_at_ms: number }>;
  const revokedSessionJtis: Record<string, number> = {};
  for (const r of revokedRows) {
    revokedSessionJtis[r.jti] = r.expires_at_ms;
  }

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

  withSqliteTransaction(db, () => {
    const schemaVal = String(state.schemaVersion || 3);
    const bootVal = state.bootstrapClaimed ? '1' : '0';
    if (shouldWrite('meta', hashStrings([schemaVal, bootVal]))) {
      const upsertMeta = db.prepare(
        'INSERT INTO platform_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
      );
      upsertMeta.run('schemaVersion', schemaVal);
      upsertMeta.run('bootstrapClaimed', bootVal);
    }

    const tenantsPack = serializeItemsOnce(state.tenants);
    if (shouldWrite('tenants', tenantsPack.digest)) {
      const key = `${prefix}tenants`;
      const diff = computeRowDiff(
        key,
        state.tenants,
        tenantsPack.serialized,
        (t) => t.id,
        (i) => i
      );
      if (!diff.hasPrev) {
        db.prepare('DELETE FROM tenants').run();
      } else if (diff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM tenants WHERE id = ?');
        for (const id of diff.deletes) delStmt.run(id);
      }
      if (diff.upserts.length > 0) {
        const insertTenant = db.prepare(
          'INSERT OR REPLACE INTO tenants (id, name, slug, subscription_status, billing_email, created_at, updated_at, sso_config_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const u of diff.upserts) {
          const t = u.item;
          insertTenant.run(
            t.id,
            t.name,
            t.slug,
            t.subscriptionStatus,
            t.billingEmail || '',
            t.createdAt,
            t.updatedAt,
            JSON.stringify(t.ssoConfig)
          );
        }
      }
      pendingRowMaps.push([key, diff.nextMap]);
    }

    const credItems = Object.values(state.userCredentials);
    const credsPack = serializeItemsOnce(credItems);
    if (shouldWrite('userCredentials', credsPack.digest)) {
      const key = `${prefix}userCredentials`;
      const diff = computeRowDiff(
        key,
        credItems,
        credsPack.serialized,
        (c) => `${c.tenantId}:${c.userId}`,
        (i) => i
      );
      if (!diff.hasPrev) {
        db.prepare('DELETE FROM user_credentials').run();
      } else if (diff.deletes.length > 0) {
        const delCred = db.prepare('DELETE FROM user_credentials WHERE tenant_id = ? AND user_id = ?');
        for (const compKey of diff.deletes) {
          const sep = compKey.indexOf(':');
          if (sep > 0) delCred.run(compKey.slice(0, sep), compKey.slice(sep + 1));
        }
      }
      if (diff.upserts.length > 0) {
        const insertCred = db.prepare(
          'INSERT OR REPLACE INTO user_credentials (tenant_id, user_id, email, password_hash, token_version, updated_at, last_login_at, reset_token_hash, reset_token_expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const u of diff.upserts) {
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
      pendingRowMaps.push([key, diff.nextMap]);
    }

    const revokedEntries = Object.entries(state.revokedSessionJtis);
    const revokedPack = serializeItemsOnce(revokedEntries);
    if (shouldWrite('revokedSessions', revokedPack.digest)) {
      const key = `${prefix}revokedSessions`;
      const diff = computeRowDiff(
        key,
        revokedEntries,
        revokedPack.serialized,
        ([jti]) => jti,
        (i) => i
      );
      if (!diff.hasPrev) {
        db.prepare('DELETE FROM revoked_sessions').run();
      } else if (diff.deletes.length > 0) {
        const delRev = db.prepare('DELETE FROM revoked_sessions WHERE jti = ?');
        for (const jti of diff.deletes) delRev.run(jti);
      }
      if (diff.upserts.length > 0) {
        const insertRevoked = db.prepare(
          'INSERT OR REPLACE INTO revoked_sessions (jti, expires_at_ms) VALUES (?, ?)'
        );
        for (const u of diff.upserts) {
          insertRevoked.run(u.item[0], u.item[1]);
        }
      }
      pendingRowMaps.push([key, diff.nextMap]);
    }

    const connEntries = Object.entries(state.connectorRegistry);
    const connPack = serializeItemsOnce(connEntries);
    if (shouldWrite('connectorRegistry', connPack.digest)) {
      const key = `${prefix}connectorRegistry`;
      const diff = computeRowDiff(
        key,
        connEntries,
        connPack.serialized,
        ([connectorId]) => connectorId,
        (i) => i
      );
      if (!diff.hasPrev) {
        db.prepare('DELETE FROM connector_registry').run();
      } else if (diff.deletes.length > 0) {
        const delConn = db.prepare('DELETE FROM connector_registry WHERE connector_id = ?');
        for (const cid of diff.deletes) delConn.run(cid);
      }
      if (diff.upserts.length > 0) {
        const insertConn = db.prepare(
          'INSERT OR REPLACE INTO connector_registry (connector_id, tenant_id, token_version, site) VALUES (?, ?, ?, ?)'
        );
        for (const u of diff.upserts) {
          const [connectorId, entry] = u.item;
          insertConn.run(connectorId, entry.tenantId, entry.tokenVersion, entry.site);
        }
      }
      pendingRowMaps.push([key, diff.nextMap]);
    }
  });

  for (const [k, d] of pendingCollectionHashes) sqliteCollectionHashes.set(k, d);
  for (const [k, m] of pendingRowMaps) sqliteRowHashes.set(k, m);
}

export function loadTenantFromSqlite(dataDir: string, tenantId: string): PatchPilotDatabase | null {
  const db = openSqliteDatabase(dataDir);
  const stateRow = db
    .prepare(
      'SELECT settings_json, acknowledged_alerts_json, last_auto_group_undo_json, wizard_progress_json FROM tenant_state WHERE tenant_id = ?'
    )
    .get(tenantId) as
    | {
        settings_json: string;
        acknowledged_alerts_json: string;
        last_auto_group_undo_json: string | null;
        wizard_progress_json: string | null;
      }
    | undefined;
  if (!stateRow) return null;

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

  const parseJsonRows = <T>(table: string, sql: string): T[] => {
    const rows = db.prepare(sql).all(tenantId) as Array<{ id: string; data_json: string }>;
    return rows.map((r) => safeJsonParse<T>(r.data_json, `${table}[${tenantId}:${r.id}].data_json`));
  };

  const assets = parseJsonRows<Asset>(
    'assets',
    'SELECT id, data_json FROM assets WHERE tenant_id = ? ORDER BY sort_order ASC'
  );
  const installedSoftware = parseJsonRows<InstalledSoftware>(
    'installed_software',
    'SELECT id, data_json FROM installed_software WHERE tenant_id = ? ORDER BY sort_order ASC'
  );
  const updates = parseJsonRows<UpdateItem>(
    'updates',
    'SELECT id, data_json FROM updates WHERE tenant_id = ? ORDER BY sort_order ASC'
  );
  const assetUpdates = parseJsonRows<AssetUpdate>(
    'asset_updates',
    'SELECT id, data_json FROM asset_updates WHERE tenant_id = ? ORDER BY sort_order ASC'
  );
  const auditLog = parseJsonRows<AuditEvent>(
    'audit_log',
    'SELECT id, data_json FROM audit_log WHERE tenant_id = ? ORDER BY sort_order ASC'
  );

  const docRows = db
    .prepare(
      'SELECT doc_type, item_id, data_json FROM tenant_documents WHERE tenant_id = ? ORDER BY doc_type ASC, sort_order ASC'
    )
    .all(tenantId) as Array<{ doc_type: TenantDocCollectionKey; item_id: string; data_json: string }>;

  const docsByType = new Map<TenantDocCollectionKey, unknown[]>();
  for (const key of TENANT_DOC_KEYS) docsByType.set(key, []);
  for (const row of docRows) {
    const arr = docsByType.get(row.doc_type);
    if (arr) {
      arr.push(
        safeJsonParse<unknown>(
          row.data_json,
          `tenant_documents[${tenantId}:${row.doc_type}:${row.item_id}].data_json`
        )
      );
    }
  }

  return {
    users,
    assets,
    installedSoftware,
    updates,
    assetUpdates,
    auditLog,
    stagedPatches: docsByType.get('stagedPatches') as PatchPilotDatabase['stagedPatches'],
    customUpdateSources: docsByType.get('customUpdateSources') as PatchPilotDatabase['customUpdateSources'],
    maintenanceWindows: docsByType.get('maintenanceWindows') as PatchPilotDatabase['maintenanceWindows'],
    deployments: docsByType.get('deployments') as PatchPilotDatabase['deployments'],
    deploymentTargets: docsByType.get('deploymentTargets') as PatchPilotDatabase['deploymentTargets'],
    approvals: docsByType.get('approvals') as PatchPilotDatabase['approvals'],
    exclusions: docsByType.get('exclusions') as PatchPilotDatabase['exclusions'],
    connectors: docsByType.get('connectors') as PatchPilotDatabase['connectors'],
    jobs: docsByType.get('jobs') as PatchPilotDatabase['jobs'],
    jobEvents: docsByType.get('jobEvents') as PatchPilotDatabase['jobEvents'],
    configurationBackups: docsByType.get('configurationBackups') as PatchPilotDatabase['configurationBackups'],
    credentialRefs: docsByType.get('credentialRefs') as PatchPilotDatabase['credentialRefs'],
    savedFilters: docsByType.get('savedFilters') as PatchPilotDatabase['savedFilters'],
    trendHistory: docsByType.get('trendHistory') as PatchPilotDatabase['trendHistory'],
    autoGroupRules: docsByType.get('autoGroupRules') as PatchPilotDatabase['autoGroupRules'],
    discoveryProfiles: docsByType.get('discoveryProfiles') as PatchPilotDatabase['discoveryProfiles'],
    domainScanJobs: docsByType.get('domainScanJobs') as PatchPilotDatabase['domainScanJobs'],
    uninstallJobs: docsByType.get('uninstallJobs') as PatchPilotDatabase['uninstallJobs'],
    quarantinedPatches: docsByType.get('quarantinedPatches') as PatchPilotDatabase['quarantinedPatches'],
    settings: safeJsonParse<GovernanceSettings>(
      stateRow.settings_json,
      `tenant_state[${tenantId}].settings_json`
    ),
    acknowledgedAlerts: safeJsonParse<Record<string, { by: string; at: string }>>(
      stateRow.acknowledged_alerts_json,
      `tenant_state[${tenantId}].acknowledged_alerts_json`
    ),
    lastAutoGroupUndo: stateRow.last_auto_group_undo_json
      ? safeJsonParse<AutoGroupUndoSnapshot>(
          stateRow.last_auto_group_undo_json,
          `tenant_state[${tenantId}].last_auto_group_undo_json`
        )
      : null,
    wizardProgress: stateRow.wizard_progress_json
      ? safeJsonParse<SetupWizardProgress>(
          stateRow.wizard_progress_json,
          `tenant_state[${tenantId}].wizard_progress_json`
        )
      : null,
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
    if (sqliteCollectionHashes.get(cacheKey) === nextDigest) {
      return false;
    }
    pendingHashUpdates.push([cacheKey, nextDigest]);
    return true;
  };

  // Serialize and compute SHA-256 row diffs BEFORE BEGIN IMMEDIATE so SQLite's
  // exclusive write lock is only held for actual DB reads/writes.
  const stateSettingsJson = JSON.stringify(tenantDb.settings);
  const stateAckJson = JSON.stringify(tenantDb.acknowledgedAlerts ?? {});
  const stateUndoJson = tenantDb.lastAutoGroupUndo ? JSON.stringify(tenantDb.lastAutoGroupUndo) : null;
  const stateWizardJson = tenantDb.wizardProgress ? JSON.stringify(tenantDb.wizardProgress) : null;
  const writeState = shouldWriteDigest(
    'state',
    hashStrings([stateSettingsJson, stateAckJson, stateUndoJson ?? 'null', stateWizardJson ?? 'null'])
  );

  // Tail-anchored sort_order (-(total - 1 - i)) keeps existing items' sort_order
  // and row hash intact when new items are prepended with Array.prototype.unshift().
  const tailSortOrder = (i: number, total: number) => -(total - 1 - i);

  const usersPack = serializeItemsOnce(tenantDb.users);
  const usersDiff = shouldWriteDigest('users', usersPack.digest)
    ? computeRowDiff(`${hashPrefix}users`, tenantDb.users, usersPack.serialized, (u) => u.id, (i) => i)
    : null;

  const assetsPack = serializeItemsOnce(tenantDb.assets);
  const assetsDiff = shouldWriteDigest('assets', assetsPack.digest)
    ? computeRowDiff(`${hashPrefix}assets`, tenantDb.assets, assetsPack.serialized, (a) => a.id, tailSortOrder)
    : null;

  const swPack = serializeItemsOnce(tenantDb.installedSoftware);
  const swDiff = shouldWriteDigest('installedSoftware', swPack.digest)
    ? computeRowDiff(`${hashPrefix}installedSoftware`, tenantDb.installedSoftware, swPack.serialized, (s) => s.id, (i) => i)
    : null;

  const updatesPack = serializeItemsOnce(tenantDb.updates);
  const updatesDiff = shouldWriteDigest('updates', updatesPack.digest)
    ? computeRowDiff(`${hashPrefix}updates`, tenantDb.updates, updatesPack.serialized, (u) => u.id, tailSortOrder)
    : null;

  const auPack = serializeItemsOnce(tenantDb.assetUpdates);
  const auDiff = shouldWriteDigest('assetUpdates', auPack.digest)
    ? computeRowDiff(`${hashPrefix}assetUpdates`, tenantDb.assetUpdates, auPack.serialized, (au) => au.id, (i) => i)
    : null;

  const auditPack = serializeItemsOnce(tenantDb.auditLog);
  const auditDiff = shouldWriteDigest('auditLog', auditPack.digest)
    ? computeRowDiff(`${hashPrefix}auditLog`, tenantDb.auditLog, auditPack.serialized, (ev) => ev.id, tailSortOrder)
    : null;

  const docDiffs: Array<{
    key: TenantDocCollectionKey;
    rowKey: string;
    diff: DiffSyncResult<unknown>;
  }> = [];
  for (const key of TENANT_DOC_KEYS) {
    const items = tenantDb[key];
    const safeItems: ReadonlyArray<unknown> = Array.isArray(items) ? items : [];
    const docPack = serializeItemsOnce(safeItems);
    if (!shouldWriteDigest(`doc:${key}`, docPack.digest)) continue;
    const rowKey = `${hashPrefix}doc:${key}`;
    const diff = computeRowDiff(
      rowKey,
      safeItems,
      docPack.serialized,
      (item, i) => {
        const rec = item as { id?: string; date?: string };
        return rec.id || (key === 'trendHistory' && rec.date ? `${rec.date}-${i}` : `${key}-${i}`);
      },
      key === 'trendHistory' ? (i) => i : tailSortOrder
    );
    docDiffs.push({ key, rowKey, diff });
  }

  // Nothing changed — skip opening a write transaction completely.
  if (
    !writeState &&
    !usersDiff &&
    !assetsDiff &&
    !swDiff &&
    !updatesDiff &&
    !auDiff &&
    !auditDiff &&
    docDiffs.length === 0
  ) {
    return;
  }

  withSqliteTransaction(db, () => {
    if (writeState) {
      const now = new Date().toISOString();
      db.prepare(
        `INSERT INTO tenant_state (tenant_id, settings_json, acknowledged_alerts_json, last_auto_group_undo_json, wizard_progress_json, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           settings_json = excluded.settings_json,
           acknowledged_alerts_json = excluded.acknowledged_alerts_json,
           last_auto_group_undo_json = excluded.last_auto_group_undo_json,
           wizard_progress_json = excluded.wizard_progress_json,
           updated_at = excluded.updated_at`
      ).run(tenantId, stateSettingsJson, stateAckJson, stateUndoJson, stateWizardJson, now);
    }

    if (usersDiff) {
      const rowKey = `${hashPrefix}users`;
      if (!usersDiff.hasPrev) {
        db.prepare('DELETE FROM users WHERE tenant_id = ?').run(tenantId);
      } else if (usersDiff.deletes.length > 0) {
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
      pendingRowMaps.push([rowKey, usersDiff.nextMap]);
    }

    if (assetsDiff) {
      const rowKey = `${hashPrefix}assets`;
      if (!assetsDiff.hasPrev) {
        db.prepare('DELETE FROM assets WHERE tenant_id = ?').run(tenantId);
      } else if (assetsDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM assets WHERE tenant_id = ? AND id = ?');
        for (const id of assetsDiff.deletes) delStmt.run(tenantId, id);
      }
      if (assetsDiff.upserts.length > 0) {
        const insertAsset = db.prepare(
          `INSERT OR REPLACE INTO assets (
            tenant_id, id, hostname, ip_primary, mac_address, asset_type, site, department,
            environment, criticality, group_tag, sub_group_tag, connector_health,
            support_status, last_scan_at, credential_ref_id, sort_order, data_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        );
        for (const rec of assetsDiff.upserts) {
          const a = rec.item;
          insertAsset.run(
            tenantId,
            a.id,
            a.hostname,
            a.ipAddresses?.[0] ?? null,
            a.macAddress ?? null,
            a.assetType,
            a.site,
            a.department,
            a.environment,
            a.criticality,
            a.groupTag ?? null,
            a.subGroupTag ?? null,
            a.connectorHealth,
            a.supportStatus,
            a.lastScanAt ?? null,
            a.credentialRefId ?? null,
            rec.sortOrder,
            rec.json
          );
        }
      }
      pendingRowMaps.push([rowKey, assetsDiff.nextMap]);
    }

    if (swDiff) {
      const rowKey = `${hashPrefix}installedSoftware`;
      if (!swDiff.hasPrev) {
        db.prepare('DELETE FROM installed_software WHERE tenant_id = ?').run(tenantId);
      } else if (swDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM installed_software WHERE tenant_id = ? AND id = ?');
        for (const id of swDiff.deletes) delStmt.run(tenantId, id);
      }
      if (swDiff.upserts.length > 0) {
        const insertSw = db.prepare(
          'INSERT OR REPLACE INTO installed_software (tenant_id, id, asset_id, name, vendor, version, source_category, sort_order, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const rec of swDiff.upserts) {
          const s = rec.item;
          insertSw.run(
            tenantId,
            s.id,
            s.assetId,
            s.name,
            s.vendor,
            s.version,
            s.sourceCategory ?? null,
            rec.sortOrder,
            rec.json
          );
        }
      }
      pendingRowMaps.push([rowKey, swDiff.nextMap]);
    }

    if (updatesDiff) {
      const rowKey = `${hashPrefix}updates`;
      if (!updatesDiff.hasPrev) {
        db.prepare('DELETE FROM updates WHERE tenant_id = ?').run(tenantId);
      } else if (updatesDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM updates WHERE tenant_id = ? AND id = ?');
        for (const id of updatesDiff.deletes) delStmt.run(tenantId, id);
      }
      if (updatesDiff.upserts.length > 0) {
        const insertUpd = db.prepare(
          'INSERT OR REPLACE INTO updates (tenant_id, id, external_id, severity, update_type, known_exploited, release_date, sort_order, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const rec of updatesDiff.upserts) {
          const u = rec.item;
          insertUpd.run(
            tenantId,
            u.id,
            u.externalId,
            u.severity,
            u.updateType,
            u.knownExploited ? 1 : 0,
            u.releaseDate,
            rec.sortOrder,
            rec.json
          );
        }
      }
      pendingRowMaps.push([rowKey, updatesDiff.nextMap]);
    }

    if (auDiff) {
      const rowKey = `${hashPrefix}assetUpdates`;
      if (!auDiff.hasPrev) {
        db.prepare('DELETE FROM asset_updates WHERE tenant_id = ?').run(tenantId);
      } else if (auDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM asset_updates WHERE tenant_id = ? AND id = ?');
        for (const id of auDiff.deletes) delStmt.run(tenantId, id);
      }
      if (auDiff.upserts.length > 0) {
        const insertAu = db.prepare(
          'INSERT OR REPLACE INTO asset_updates (tenant_id, id, asset_id, update_id, status, updated_at, sort_order, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const rec of auDiff.upserts) {
          const au = rec.item;
          insertAu.run(
            tenantId,
            au.id,
            au.assetId,
            au.updateId,
            au.status,
            au.updatedAt,
            rec.sortOrder,
            rec.json
          );
        }
      }
      pendingRowMaps.push([rowKey, auDiff.nextMap]);
    }

    if (auditDiff) {
      const rowKey = `${hashPrefix}auditLog`;
      if (!auditDiff.hasPrev) {
        db.prepare('DELETE FROM audit_log WHERE tenant_id = ?').run(tenantId);
      } else if (auditDiff.deletes.length > 0) {
        const delStmt = db.prepare('DELETE FROM audit_log WHERE tenant_id = ? AND id = ?');
        for (const id of auditDiff.deletes) delStmt.run(tenantId, id);
      }
      if (auditDiff.upserts.length > 0) {
        const insertAudit = db.prepare(
          'INSERT OR REPLACE INTO audit_log (tenant_id, id, timestamp, actor_user_id, action, target_type, target_id, sort_order, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        for (const rec of auditDiff.upserts) {
          const ev = rec.item;
          insertAudit.run(
            tenantId,
            ev.id,
            ev.timestamp,
            ev.actorUserId,
            ev.action,
            ev.targetType,
            ev.targetId,
            rec.sortOrder,
            rec.json
          );
        }
      }
      pendingRowMaps.push([rowKey, auditDiff.nextMap]);
    }

    if (docDiffs.length > 0) {
      const deleteDocAllStmt = db.prepare(
        'DELETE FROM tenant_documents WHERE tenant_id = ? AND doc_type = ?'
      );
      const deleteDocOneStmt = db.prepare(
        'DELETE FROM tenant_documents WHERE tenant_id = ? AND doc_type = ? AND item_id = ?'
      );
      const insertDoc = db.prepare(
        'INSERT OR REPLACE INTO tenant_documents (tenant_id, doc_type, item_id, sort_order, data_json) VALUES (?, ?, ?, ?, ?)'
      );
      for (const { key, rowKey, diff } of docDiffs) {
        if (!diff.hasPrev) {
          deleteDocAllStmt.run(tenantId, key);
        } else if (diff.deletes.length > 0) {
          for (const itemId of diff.deletes) deleteDocOneStmt.run(tenantId, key, itemId);
        }
        for (const rec of diff.upserts) {
          insertDoc.run(tenantId, key, rec.id, rec.sortOrder, rec.json);
        }
        pendingRowMaps.push([rowKey, diff.nextMap]);
      }
    }
  });

  for (const [cacheKey, digest] of pendingHashUpdates) {
    sqliteCollectionHashes.set(cacheKey, digest);
  }
  for (const [rowKey, nextMap] of pendingRowMaps) {
    sqliteRowHashes.set(rowKey, nextMap);
  }
}

export function deleteTenantFromSqlite(dataDir: string, tenantId: string): void {
  if (!tenantId) return;
  const db = openSqliteDatabase(dataDir);
  withSqliteTransaction(db, () => {
    db.prepare('DELETE FROM tenant_state WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM users WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM assets WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM installed_software WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM updates WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM asset_updates WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM audit_log WHERE tenant_id = ?').run(tenantId);
    db.prepare('DELETE FROM tenant_documents WHERE tenant_id = ?').run(tenantId);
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
      if (fs.existsSync(candidate)) {
        total += fs.statSync(candidate).size;
      }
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
  // Ensure any WAL writes are flushed into the clean snapshot produced by VACUUM INTO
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
  const filename = `patchpilot-backup-${stamp}.sqlite`;
  const destPath = path.resolve(dataDir, 'backups', filename);
  createSqliteSnapshotFile(dataDir, destPath);
  const stat = fs.statSync(destPath);
  return {
    filename,
    sizeBytes: stat.size,
    createdAt: now.toISOString(),
  };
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
        const exists = probe
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?")
          .get(table) as { name: string } | undefined;
        if (!exists) return 0;
        const row = probe.prepare(`SELECT COUNT(*) AS cnt FROM ${table}`).get() as
          | { cnt: number }
          | undefined;
        return Number(row?.cnt || 0);
      } catch {
        return 0;
      }
    };

    const countDocType = (docType: string): number => {
      try {
        const exists = probe
          .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'tenant_documents'")
          .get() as { name: string } | undefined;
        if (!exists) return 0;
        const row = probe
          .prepare('SELECT COUNT(*) AS cnt FROM tenant_documents WHERE doc_type = ?')
          .get(docType) as { cnt: number } | undefined;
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
        deployments: countDocType('deployments'),
        credentials: countDocType('credentialRefs'),
        users: countTable('users'),
        auditEvents: countTable('audit_log'),
        vaultEntries: countTable('vault_entries'),
      },
    };
  } finally {
    probe.close();
  }
}

