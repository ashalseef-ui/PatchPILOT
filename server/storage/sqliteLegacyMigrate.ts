import type { DatabaseSync } from 'node:sqlite';
import type {
  Asset,
  AssetUpdate,
  AuditEvent,
  AutoGroupUndoSnapshot,
  GovernanceSettings,
  InstalledSoftware,
  SetupWizardProgress,
  SsoConfig,
  TenantRecord,
  UpdateItem,
} from '../../shared/types.ts';
import { applyCollectionDiff } from './sqliteCollectionsCodec.ts';
import {
  NORMALIZED_SCHEMA_SQL,
  SQLITE_NORMALIZED_SCHEMA_VERSION,
  tableExists,
  tableHasColumn,
  TENANT_COLLECTION_KEYS,
  type TenantCollectionKey,
  withSqliteTransaction,
} from './sqliteSchema.ts';
import {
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
} from './sqliteTenantCodec.ts';

function parseLegacyJson<T>(raw: string, context: string): T {
  try {
    return JSON.parse(raw) as T;
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'invalid JSON';
    throw new Error(`Corrupt JSON in legacy SQLite ${context}: ${reason}`);
  }
}

export function needsLegacyBlobMigration(db: DatabaseSync): boolean {
  return (
    tableHasColumn(db, 'tenants', 'sso_config_json') ||
    tableExists(db, 'tenant_state') ||
    tableExists(db, 'tenant_documents') ||
    tableHasColumn(db, 'assets', 'data_json') ||
    tableHasColumn(db, 'installed_software', 'data_json') ||
    tableHasColumn(db, 'updates', 'data_json') ||
    tableHasColumn(db, 'asset_updates', 'data_json') ||
    tableHasColumn(db, 'audit_log', 'data_json')
  );
}

/**
 * Atomically migrates any pre-v2 blob-based PatchPilot SQLite database
 * (`tenant_documents`, `data_json`, `tenant_state.*_json`, `tenants.sso_config_json`)
 * into the fully normalized relational schema without losing any rows.
 */
export function ensureNormalizedSqliteSchema(db: DatabaseSync): void {
  if (!needsLegacyBlobMigration(db)) {
    db.exec(NORMALIZED_SCHEMA_SQL);
    db.prepare(
      'INSERT INTO platform_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
    ).run('sqliteSchemaVersion', SQLITE_NORMALIZED_SCHEMA_VERSION);
    return;
  }

  // Disable foreign_keys outside the transaction so table rebuilds cannot cascade-delete rows.
  db.exec('PRAGMA foreign_keys = OFF');
  try {
    withSqliteTransaction(db, () => {
      // 1. Read all legacy data before dropping/recreating tables.
      const legacyTenants: TenantRecord[] = [];
      if (tableHasColumn(db, 'tenants', 'sso_config_json')) {
        const rows = db
          .prepare(
            'SELECT id, name, slug, subscription_status, billing_email, created_at, updated_at, sso_config_json FROM tenants'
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
        for (const r of rows) {
          legacyTenants.push({
            id: r.id,
            name: r.name,
            slug: r.slug,
            subscriptionStatus: r.subscription_status,
            billingEmail: r.billing_email || '',
            createdAt: r.created_at,
            updatedAt: r.updated_at,
            ssoConfig: parseLegacyJson<SsoConfig>(r.sso_config_json, `tenants[${r.id}].sso_config_json`),
          });
        }
      }

      const legacyStates: Array<{
        tenantId: string;
        settings: GovernanceSettings;
        acknowledgedAlerts: Record<string, { by: string; at: string }>;
        lastAutoGroupUndo: AutoGroupUndoSnapshot | null;
        wizardProgress: SetupWizardProgress | null;
        updatedAt: string;
      }> = [];
      if (tableExists(db, 'tenant_state')) {
        const hasWizard = tableHasColumn(db, 'tenant_state', 'wizard_progress_json');
        const rows = db
          .prepare(
            hasWizard
              ? 'SELECT tenant_id, settings_json, acknowledged_alerts_json, last_auto_group_undo_json, wizard_progress_json, updated_at FROM tenant_state'
              : 'SELECT tenant_id, settings_json, acknowledged_alerts_json, last_auto_group_undo_json, NULL AS wizard_progress_json, updated_at FROM tenant_state'
          )
          .all() as Array<{
          tenant_id: string;
          settings_json: string;
          acknowledged_alerts_json: string;
          last_auto_group_undo_json: string | null;
          wizard_progress_json: string | null;
          updated_at: string;
        }>;
        for (const r of rows) {
          legacyStates.push({
            tenantId: r.tenant_id,
            settings: parseLegacyJson<GovernanceSettings>(r.settings_json, `tenant_state[${r.tenant_id}].settings_json`),
            acknowledgedAlerts: parseLegacyJson<Record<string, { by: string; at: string }>>(
              r.acknowledged_alerts_json || '{}',
              `tenant_state[${r.tenant_id}].acknowledged_alerts_json`
            ),
            lastAutoGroupUndo: r.last_auto_group_undo_json
              ? parseLegacyJson<AutoGroupUndoSnapshot>(
                  r.last_auto_group_undo_json,
                  `tenant_state[${r.tenant_id}].last_auto_group_undo_json`
                )
              : null,
            wizardProgress: r.wizard_progress_json
              ? parseLegacyJson<SetupWizardProgress>(
                  r.wizard_progress_json,
                  `tenant_state[${r.tenant_id}].wizard_progress_json`
                )
              : null,
            updatedAt: r.updated_at || new Date().toISOString(),
          });
        }
      }

      const readBlobRows = <T>(table: string): Array<{ tenantId: string; id: string; sortOrder: number; item: T }> => {
        if (!tableHasColumn(db, table, 'data_json')) return [];
        const rows = db
          .prepare(`SELECT tenant_id, id, sort_order, data_json FROM ${table} ORDER BY tenant_id ASC, sort_order ASC`)
          .all() as Array<{ tenant_id: string; id: string; sort_order: number; data_json: string }>;
        return rows.map((r) => ({
          tenantId: r.tenant_id,
          id: r.id,
          sortOrder: r.sort_order,
          item: parseLegacyJson<T>(r.data_json, `${table}[${r.tenant_id}:${r.id}].data_json`),
        }));
      };

      const legacyAssets = readBlobRows<Asset>('assets');
      const legacySoftware = readBlobRows<InstalledSoftware>('installed_software');
      const legacyUpdates = readBlobRows<UpdateItem>('updates');
      const legacyAssetUpdates = readBlobRows<AssetUpdate>('asset_updates');
      const legacyAudit = readBlobRows<AuditEvent>('audit_log');

      const docKeySet = new Set<string>(TENANT_COLLECTION_KEYS);
      const legacyDocs = new Map<string, Map<TenantCollectionKey, Array<{ id: string; sortOrder: number; item: unknown }>>>();
      if (tableExists(db, 'tenant_documents')) {
        const rows = db
          .prepare('SELECT tenant_id, doc_type, item_id, sort_order, data_json FROM tenant_documents ORDER BY tenant_id ASC, doc_type ASC, sort_order ASC')
          .all() as Array<{ tenant_id: string; doc_type: string; item_id: string; sort_order: number; data_json: string }>;
        for (const r of rows) {
          if (!docKeySet.has(r.doc_type)) continue;
          const docKey = r.doc_type as TenantCollectionKey;
          let byType = legacyDocs.get(r.tenant_id);
          if (!byType) {
            byType = new Map();
            legacyDocs.set(r.tenant_id, byType);
          }
          let arr = byType.get(docKey);
          if (!arr) {
            arr = [];
            byType.set(docKey, arr);
          }
          arr.push({
            id: r.item_id,
            sortOrder: r.sort_order,
            item: parseLegacyJson<unknown>(r.data_json, `tenant_documents[${r.tenant_id}:${docKey}:${r.item_id}].data_json`),
          });
        }
      }

      // 2. Replace legacy blob tables with clean normalized schema.
      if (tableHasColumn(db, 'tenants', 'sso_config_json')) db.exec('DROP TABLE tenants');
      if (tableExists(db, 'tenant_state')) db.exec('DROP TABLE tenant_state');
      if (tableExists(db, 'tenant_documents')) db.exec('DROP TABLE tenant_documents');
      if (tableHasColumn(db, 'assets', 'data_json')) db.exec('DROP TABLE assets');
      if (tableHasColumn(db, 'installed_software', 'data_json')) db.exec('DROP TABLE installed_software');
      if (tableHasColumn(db, 'updates', 'data_json')) db.exec('DROP TABLE updates');
      if (tableHasColumn(db, 'asset_updates', 'data_json')) db.exec('DROP TABLE asset_updates');
      if (tableHasColumn(db, 'audit_log', 'data_json')) db.exec('DROP TABLE audit_log');

      db.exec(NORMALIZED_SCHEMA_SQL);

      // 3. Reinsert all migrated rows relationally.
      for (const t of legacyTenants) upsertTenantWithSso(db, t);
      for (const st of legacyStates) {
        saveTenantSettings(db, st.tenantId, st.settings, st.updatedAt);
        saveAcknowledgedAlerts(db, st.tenantId, st.acknowledgedAlerts);
        saveAutoGroupUndo(db, st.tenantId, st.lastAutoGroupUndo);
        saveWizardProgress(db, st.tenantId, st.wizardProgress);
      }

      const byTenant = <T>(rows: Array<{ tenantId: string; id: string; sortOrder: number; item: T }>) => {
        const map = new Map<string, Array<{ id: string; sortOrder: number; item: T }>>();
        for (const r of rows) {
          const arr = map.get(r.tenantId);
          if (arr) arr.push({ id: r.id, sortOrder: r.sortOrder, item: r.item });
          else map.set(r.tenantId, [{ id: r.id, sortOrder: r.sortOrder, item: r.item }]);
        }
        return map;
      };

      for (const [tid, recs] of byTenant(legacyAssets)) upsertAssetsRelational(db, tid, recs);
      for (const [tid, recs] of byTenant(legacySoftware)) upsertInstalledSoftwareRelational(db, tid, recs);
      for (const [tid, recs] of byTenant(legacyUpdates)) upsertUpdatesRelational(db, tid, recs);
      for (const [tid, recs] of byTenant(legacyAssetUpdates)) upsertAssetUpdatesRelational(db, tid, recs);
      for (const [tid, recs] of byTenant(legacyAudit)) upsertAuditLogRelational(db, tid, recs);

      for (const [tid, byType] of legacyDocs) {
        for (const [docKey, recs] of byType) {
          applyCollectionDiff(db, tid, docKey, false, [], recs);
        }
      }

      db.prepare(
        'INSERT INTO platform_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
      ).run('sqliteSchemaVersion', SQLITE_NORMALIZED_SCHEMA_VERSION);
    });
    console.info('[storage] Migrated legacy SQLite JSON blobs to normalized relational tables (schema v2).');
  } finally {
    db.exec('PRAGMA foreign_keys = ON');
  }
}
