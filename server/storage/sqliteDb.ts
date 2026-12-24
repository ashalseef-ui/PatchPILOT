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

function clearTenantCollectionHashes(tenantId: string): void {
  const marker = `::${tenantId}::`;
  for (const key of sqliteCollectionHashes.keys()) {
    if (key.includes(marker)) {
      sqliteCollectionHashes.delete(key);
    }
  }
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
  if (!instance) return;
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
  withSqliteTransaction(db, () => {
    const upsertMeta = db.prepare(
      'INSERT INTO platform_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
    );
    upsertMeta.run('schemaVersion', String(state.schemaVersion || 3));
    upsertMeta.run('bootstrapClaimed', state.bootstrapClaimed ? '1' : '0');

    db.prepare('DELETE FROM tenants').run();
    const insertTenant = db.prepare(
      'INSERT OR REPLACE INTO tenants (id, name, slug, subscription_status, billing_email, created_at, updated_at, sso_config_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    );
    for (const t of state.tenants) {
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

    db.prepare('DELETE FROM user_credentials').run();
    const insertCred = db.prepare(
      'INSERT OR REPLACE INTO user_credentials (tenant_id, user_id, email, password_hash, token_version, updated_at, last_login_at, reset_token_hash, reset_token_expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    );
    for (const c of Object.values(state.userCredentials)) {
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

    db.prepare('DELETE FROM revoked_sessions').run();
    const insertRevoked = db.prepare(
      'INSERT INTO revoked_sessions (jti, expires_at_ms) VALUES (?, ?)'
    );
    for (const [jti, expMs] of Object.entries(state.revokedSessionJtis)) {
      insertRevoked.run(jti, expMs);
    }

    db.prepare('DELETE FROM connector_registry').run();
    const insertConn = db.prepare(
      'INSERT INTO connector_registry (connector_id, tenant_id, token_version, site) VALUES (?, ?, ?, ?)'
    );
    for (const [connectorId, entry] of Object.entries(state.connectorRegistry)) {
      insertConn.run(connectorId, entry.tenantId, entry.tokenVersion, entry.site);
    }
  });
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
  const shouldWriteDigest = (bucket: string, nextDigest: string): boolean => {
    const cacheKey = `${hashPrefix}${bucket}`;
    if (sqliteCollectionHashes.get(cacheKey) === nextDigest) {
      return false;
    }
    pendingHashUpdates.push([cacheKey, nextDigest]);
    return true;
  };

  withSqliteTransaction(db, () => {
    const settingsJson = JSON.stringify(tenantDb.settings);
    const ackJson = JSON.stringify(tenantDb.acknowledgedAlerts ?? {});
    const undoJson = tenantDb.lastAutoGroupUndo ? JSON.stringify(tenantDb.lastAutoGroupUndo) : null;
    const wizardJson = tenantDb.wizardProgress ? JSON.stringify(tenantDb.wizardProgress) : null;
    if (shouldWriteDigest('state', hashStrings([settingsJson, ackJson, undoJson ?? 'null', wizardJson ?? 'null']))) {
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
      ).run(tenantId, settingsJson, ackJson, undoJson, wizardJson, now);
    }

    const usersPack = serializeItemsOnce(tenantDb.users);
    if (shouldWriteDigest('users', usersPack.digest)) {
      db.prepare('DELETE FROM users WHERE tenant_id = ?').run(tenantId);
      const insertUser = db.prepare(
        'INSERT OR REPLACE INTO users (tenant_id, id, email, name, role, department, active, password_set, last_login_at, sort_order) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
      );
      tenantDb.users.forEach((u, i) => {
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
          i
        );
      });
    }

    const assetsPack = serializeItemsOnce(tenantDb.assets);
    if (shouldWriteDigest('assets', assetsPack.digest)) {
      db.prepare('DELETE FROM assets WHERE tenant_id = ?').run(tenantId);
      const insertAsset = db.prepare(
        `INSERT OR REPLACE INTO assets (
          tenant_id, id, hostname, ip_primary, mac_address, asset_type, site, department,
          environment, criticality, group_tag, sub_group_tag, connector_health,
          support_status, last_scan_at, credential_ref_id, sort_order, data_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      tenantDb.assets.forEach((a, i) => {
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
          i,
          assetsPack.serialized[i]
        );
      });
    }

    const swPack = serializeItemsOnce(tenantDb.installedSoftware);
    if (shouldWriteDigest('installedSoftware', swPack.digest)) {
      db.prepare('DELETE FROM installed_software WHERE tenant_id = ?').run(tenantId);
      const insertSw = db.prepare(
        'INSERT OR REPLACE INTO installed_software (tenant_id, id, asset_id, name, vendor, version, source_category, sort_order, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
      );
      tenantDb.installedSoftware.forEach((s, i) => {
        insertSw.run(
          tenantId,
          s.id,
          s.assetId,
          s.name,
          s.vendor,
          s.version,
          s.sourceCategory ?? null,
          i,
          swPack.serialized[i]
        );
      });
    }

    const updatesPack = serializeItemsOnce(tenantDb.updates);
    if (shouldWriteDigest('updates', updatesPack.digest)) {
      db.prepare('DELETE FROM updates WHERE tenant_id = ?').run(tenantId);
      const insertUpd = db.prepare(
        'INSERT OR REPLACE INTO updates (tenant_id, id, external_id, severity, update_type, known_exploited, release_date, sort_order, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
      );
      tenantDb.updates.forEach((u, i) => {
        insertUpd.run(
          tenantId,
          u.id,
          u.externalId,
          u.severity,
          u.updateType,
          u.knownExploited ? 1 : 0,
          u.releaseDate,
          i,
          updatesPack.serialized[i]
        );
      });
    }

    const auPack = serializeItemsOnce(tenantDb.assetUpdates);
    if (shouldWriteDigest('assetUpdates', auPack.digest)) {
      db.prepare('DELETE FROM asset_updates WHERE tenant_id = ?').run(tenantId);
      const insertAu = db.prepare(
        'INSERT OR REPLACE INTO asset_updates (tenant_id, id, asset_id, update_id, status, updated_at, sort_order, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      );
      tenantDb.assetUpdates.forEach((au, i) => {
        insertAu.run(
          tenantId,
          au.id,
          au.assetId,
          au.updateId,
          au.status,
          au.updatedAt,
          i,
          auPack.serialized[i]
        );
      });
    }

    const auditPack = serializeItemsOnce(tenantDb.auditLog);
    if (shouldWriteDigest('auditLog', auditPack.digest)) {
      db.prepare('DELETE FROM audit_log WHERE tenant_id = ?').run(tenantId);
      const insertAudit = db.prepare(
        'INSERT OR REPLACE INTO audit_log (tenant_id, id, timestamp, actor_user_id, action, target_type, target_id, sort_order, data_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
      );
      tenantDb.auditLog.forEach((ev, i) => {
        insertAudit.run(
          tenantId,
          ev.id,
          ev.timestamp,
          ev.actorUserId,
          ev.action,
          ev.targetType,
          ev.targetId,
          i,
          auditPack.serialized[i]
        );
      });
    }

    const deleteDocStmt = db.prepare(
      'DELETE FROM tenant_documents WHERE tenant_id = ? AND doc_type = ?'
    );
    const insertDoc = db.prepare(
      'INSERT OR REPLACE INTO tenant_documents (tenant_id, doc_type, item_id, sort_order, data_json) VALUES (?, ?, ?, ?, ?)'
    );
    for (const key of TENANT_DOC_KEYS) {
      const items = tenantDb[key];
      const safeItems = Array.isArray(items) ? items : [];
      const docPack = serializeItemsOnce(safeItems);
      if (!shouldWriteDigest(`doc:${key}`, docPack.digest)) continue;
      deleteDocStmt.run(tenantId, key);
      safeItems.forEach((item, i) => {
        const rec = item as { id?: string; date?: string };
        const itemId = rec.id || (key === 'trendHistory' && rec.date ? `${rec.date}-${i}` : `${key}-${i}`);
        insertDoc.run(tenantId, key, itemId, i, docPack.serialized[i]);
      });
    }
  });

  for (const [cacheKey, digest] of pendingHashUpdates) {
    sqliteCollectionHashes.set(cacheKey, digest);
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
  });
  clearTenantCollectionHashes(tenantId);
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
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } catch {
    // Best-effort checkpoint; WAL remains intact on failure
  }
}

export function createSqliteBackupFile(dataDir: string): {
  filename: string;
  sizeBytes: number;
  createdAt: string;
} {
  const db = openSqliteDatabase(dataDir);
  const backupsDir = path.resolve(dataDir, 'backups');
  if (!fs.existsSync(backupsDir)) {
    fs.mkdirSync(backupsDir, { recursive: true, mode: 0o700 });
  }
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const filename = `patchpilot-backup-${stamp}-${crypto.randomBytes(3).toString('hex')}.sqlite`;
  const destPath = path.resolve(backupsDir, filename);
  if (!destPath.startsWith(backupsDir + path.sep)) {
    throw new Error('Backup destination escaped confined backups directory.');
  }

  db.exec('PRAGMA wal_checkpoint(PASSIVE)');
  try {
    db.prepare('VACUUM INTO ?').run(destPath);
  } catch {
    // Fallback for SQLite builds that disallow bound parameters in VACUUM INTO
    const escaped = destPath.replace(/'/g, "''");
    db.exec(`VACUUM INTO '${escaped}'`);
  }
  try {
    fs.chmodSync(destPath, 0o600);
  } catch {
    // Windows ignores POSIX chmod
  }
  const stats = fs.statSync(destPath);
  return {
    filename,
    sizeBytes: stats.size,
    createdAt: new Date().toISOString(),
  };
}
