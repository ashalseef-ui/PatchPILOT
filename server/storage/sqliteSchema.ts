import type { DatabaseSync } from 'node:sqlite';
import type { PatchPilotDatabase } from '../../shared/types.ts';

export type TenantDocCollectionKey = Exclude<
  keyof PatchPilotDatabase,
  | 'users'
  | 'assets'
  | 'installedSoftware'
  | 'updates'
  | 'assetUpdates'
  | 'auditLog'
  | 'settings'
  | 'acknowledgedAlerts'
  | 'lastAutoGroupUndo'
  | 'wizardProgress'
>;

const TENANT_DOC_KEY_MAP: Record<TenantDocCollectionKey, true> = {
  stagedPatches: true,
  customUpdateSources: true,
  maintenanceWindows: true,
  deployments: true,
  deploymentTargets: true,
  approvals: true,
  exclusions: true,
  connectors: true,
  jobs: true,
  jobEvents: true,
  configurationBackups: true,
  credentialRefs: true,
  savedFilters: true,
  trendHistory: true,
  autoGroupRules: true,
  discoveryProfiles: true,
  domainScanJobs: true,
  uninstallJobs: true,
  quarantinedPatches: true,
};

export const TENANT_DOC_KEYS: ReadonlyArray<TenantDocCollectionKey> = Object.keys(
  TENANT_DOC_KEY_MAP
) as TenantDocCollectionKey[];

export function initSqliteSchema(db: DatabaseSync): void {
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;
    PRAGMA foreign_keys = ON;
    PRAGMA wal_autocheckpoint = 1000;
    PRAGMA temp_store = MEMORY;
    PRAGMA cache_size = -32000;
    PRAGMA mmap_size = 134217728;

    CREATE TABLE IF NOT EXISTS platform_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tenants (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL,
      subscription_status TEXT NOT NULL,
      billing_email TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      sso_config_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS user_credentials (
      tenant_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      email TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      token_version INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL,
      last_login_at TEXT,
      reset_token_hash TEXT,
      reset_token_expires_at TEXT,
      PRIMARY KEY (tenant_id, user_id)
    );
    CREATE INDEX IF NOT EXISTS idx_user_credentials_email ON user_credentials (email);

    CREATE TABLE IF NOT EXISTS revoked_sessions (
      jti TEXT PRIMARY KEY,
      expires_at_ms INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS connector_registry (
      connector_id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      token_version INTEGER NOT NULL,
      site TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS tenant_state (
      tenant_id TEXT PRIMARY KEY,
      settings_json TEXT NOT NULL,
      acknowledged_alerts_json TEXT NOT NULL DEFAULT '{}',
      last_auto_group_undo_json TEXT,
      wizard_progress_json TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      tenant_id TEXT NOT NULL,
      id TEXT NOT NULL,
      email TEXT NOT NULL,
      name TEXT NOT NULL,
      role TEXT NOT NULL,
      department TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      password_set INTEGER NOT NULL DEFAULT 0,
      last_login_at TEXT,
      sort_order INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (tenant_id, id)
    );
    CREATE INDEX IF NOT EXISTS idx_users_tenant_email ON users (tenant_id, email);

    CREATE TABLE IF NOT EXISTS assets (
      tenant_id TEXT NOT NULL,
      id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      ip_primary TEXT,
      mac_address TEXT,
      asset_type TEXT NOT NULL,
      site TEXT NOT NULL,
      department TEXT NOT NULL,
      environment TEXT NOT NULL,
      criticality TEXT NOT NULL,
      group_tag TEXT,
      sub_group_tag TEXT,
      connector_health TEXT NOT NULL,
      support_status TEXT NOT NULL,
      last_scan_at TEXT,
      credential_ref_id TEXT,
      sort_order INTEGER NOT NULL DEFAULT 0,
      data_json TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id)
    );
    CREATE INDEX IF NOT EXISTS idx_assets_tenant_hostname ON assets (tenant_id, hostname);
    CREATE INDEX IF NOT EXISTS idx_assets_tenant_site ON assets (tenant_id, site);
    CREATE INDEX IF NOT EXISTS idx_assets_tenant_group ON assets (tenant_id, group_tag);
    CREATE INDEX IF NOT EXISTS idx_assets_tenant_health ON assets (tenant_id, connector_health);
    CREATE INDEX IF NOT EXISTS idx_assets_tenant_cred ON assets (tenant_id, credential_ref_id);
    CREATE INDEX IF NOT EXISTS idx_assets_tenant_last_scan ON assets (tenant_id, last_scan_at);

    CREATE TABLE IF NOT EXISTS installed_software (
      tenant_id TEXT NOT NULL,
      id TEXT NOT NULL,
      asset_id TEXT NOT NULL,
      name TEXT NOT NULL,
      vendor TEXT NOT NULL,
      version TEXT NOT NULL,
      source_category TEXT,
      sort_order INTEGER NOT NULL DEFAULT 0,
      data_json TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id)
    );
    CREATE INDEX IF NOT EXISTS idx_software_tenant_asset ON installed_software (tenant_id, asset_id);
    CREATE INDEX IF NOT EXISTS idx_software_tenant_name ON installed_software (tenant_id, name);

    CREATE TABLE IF NOT EXISTS updates (
      tenant_id TEXT NOT NULL,
      id TEXT NOT NULL,
      external_id TEXT NOT NULL,
      severity TEXT NOT NULL,
      update_type TEXT NOT NULL,
      known_exploited INTEGER NOT NULL DEFAULT 0,
      release_date TEXT NOT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0,
      data_json TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id)
    );
    CREATE INDEX IF NOT EXISTS idx_updates_tenant_external ON updates (tenant_id, external_id);
    CREATE INDEX IF NOT EXISTS idx_updates_tenant_sev ON updates (tenant_id, severity);

    CREATE TABLE IF NOT EXISTS asset_updates (
      tenant_id TEXT NOT NULL,
      id TEXT NOT NULL,
      asset_id TEXT NOT NULL,
      update_id TEXT NOT NULL,
      status TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0,
      data_json TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id)
    );
    CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_asset ON asset_updates (tenant_id, asset_id);
    CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_update ON asset_updates (tenant_id, update_id);
    CREATE INDEX IF NOT EXISTS idx_asset_updates_tenant_status ON asset_updates (tenant_id, status);

    CREATE TABLE IF NOT EXISTS audit_log (
      tenant_id TEXT NOT NULL,
      id TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      actor_user_id TEXT NOT NULL,
      action TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0,
      data_json TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id)
    );
    CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_log (tenant_id, timestamp);
    CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts_desc ON audit_log (tenant_id, timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_audit_tenant_action ON audit_log (tenant_id, action);

    CREATE TABLE IF NOT EXISTS tenant_documents (
      tenant_id TEXT NOT NULL,
      doc_type TEXT NOT NULL,
      item_id TEXT NOT NULL,
      sort_order INTEGER NOT NULL DEFAULT 0,
      data_json TEXT NOT NULL,
      PRIMARY KEY (tenant_id, doc_type, item_id)
    );
    CREATE INDEX IF NOT EXISTS idx_tenant_docs_lookup ON tenant_documents (tenant_id, doc_type, sort_order);

    CREATE TABLE IF NOT EXISTS vault_entries (
      vault_key_id TEXT PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      encrypted_payload TEXT NOT NULL,
      iv TEXT NOT NULL,
      tag TEXT NOT NULL,
      key_version INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_vault_entries_tenant ON vault_entries (tenant_id);
  `);

  migrateLegacyAssetsTable(db);
  migrateTenantStateWizardColumn(db);
}

function migrateTenantStateWizardColumn(db: DatabaseSync): void {
  const columns = db.prepare('PRAGMA table_info(tenant_state)').all() as Array<{ name: string }>;
  if (columns.some((col) => col.name === 'wizard_progress_json')) return;
  db.exec('ALTER TABLE tenant_state ADD COLUMN wizard_progress_json TEXT');
}

/**
 * Removes the legacy unused `ring_id` column from pre-v1.0.0 SQLite databases
 * while preserving every existing asset row and index.
 */
function migrateLegacyAssetsTable(db: DatabaseSync): void {
  const columns = db.prepare('PRAGMA table_info(assets)').all() as Array<{ name: string }>;
  if (!columns.some((col) => col.name === 'ring_id')) return;

  withSqliteTransaction(db, () => {
    db.exec(`
      CREATE TABLE assets_new (
        tenant_id TEXT NOT NULL,
        id TEXT NOT NULL,
        hostname TEXT NOT NULL,
        ip_primary TEXT,
        mac_address TEXT,
        asset_type TEXT NOT NULL,
        site TEXT NOT NULL,
        department TEXT NOT NULL,
        environment TEXT NOT NULL,
        criticality TEXT NOT NULL,
        group_tag TEXT,
        sub_group_tag TEXT,
        connector_health TEXT NOT NULL,
        support_status TEXT NOT NULL,
        last_scan_at TEXT,
        credential_ref_id TEXT,
        sort_order INTEGER NOT NULL DEFAULT 0,
        data_json TEXT NOT NULL,
        PRIMARY KEY (tenant_id, id)
      );
      INSERT INTO assets_new (
        tenant_id, id, hostname, ip_primary, mac_address, asset_type, site, department,
        environment, criticality, group_tag, sub_group_tag, connector_health,
        support_status, last_scan_at, credential_ref_id, sort_order, data_json
      )
      SELECT
        tenant_id, id, hostname, ip_primary, mac_address, asset_type, site, department,
        environment, criticality, group_tag, sub_group_tag, connector_health,
        support_status, last_scan_at, credential_ref_id, sort_order, data_json
      FROM assets;
      DROP TABLE assets;
      ALTER TABLE assets_new RENAME TO assets;
      CREATE INDEX IF NOT EXISTS idx_assets_tenant_hostname ON assets (tenant_id, hostname);
      CREATE INDEX IF NOT EXISTS idx_assets_tenant_site ON assets (tenant_id, site);
      CREATE INDEX IF NOT EXISTS idx_assets_tenant_group ON assets (tenant_id, group_tag);
      CREATE INDEX IF NOT EXISTS idx_assets_tenant_health ON assets (tenant_id, connector_health);
      CREATE INDEX IF NOT EXISTS idx_assets_tenant_cred ON assets (tenant_id, credential_ref_id);
      CREATE INDEX IF NOT EXISTS idx_assets_tenant_last_scan ON assets (tenant_id, last_scan_at);
    `);
  });
}

export function withSqliteTransaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // Ignore rollback failure when connection already closed/rolled back
    }
    throw err;
  }
}
