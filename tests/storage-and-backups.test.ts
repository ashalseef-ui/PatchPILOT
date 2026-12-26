import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, describe, it } from 'node:test';
import { appendAudit } from '../server/engine/context.ts';
import { buildFullDatabaseExcelBuffer } from '../server/services/exportExcel.ts';
import { buildXlsxBuffer } from '../server/services/xlsxWriter.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  checkpointSqlite,
  closeSqlite,
  createSqliteBackupFile,
  deleteTenantFromSqlite,
  getSqliteDatabasePath,
  loadTenantFromSqlite,
  loadVaultEntriesFromSqlite,
  saveTenantToSqlite,
  upsertVaultEntryInSqlite,
  verifySqliteIntegrity,
} from '../server/storage/sqlite/db.ts';
import { makeAsset, makeAssetUpdate, makePlatformState, makeSoftware, makeUpdate } from './helpers/testFixtures.ts';

const tmpDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function runIsolatedNodeScript(
  script: string,
  envOverrides: Record<string, string | undefined>
): { status: number | null; stdout: string; stderr: string } {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  const result = spawnSync(process.execPath, ['--import', 'tsx', '-e', script], {
    cwd: process.cwd(),
    env,
    encoding: 'utf8',
    timeout: 30_000,
  });
  return { status: result.status, stdout: result.stdout || '', stderr: result.stderr || '' };
}

function inspectZipWithPython(xlsxBuffer: Buffer): {
  entries: string[];
  sheetCount: number;
  assetsXml: string;
  workbookXml: string;
  summaryXml: string;
} {
  const tmpDir = createTempDir('pp-xlsx-test-');
  const filePath = path.join(tmpDir, 'out.xlsx');
  fs.writeFileSync(filePath, xlsxBuffer);
  const py = `
import json, sys, zipfile, xml.etree.ElementTree as ET
with zipfile.ZipFile(sys.argv[1], 'r') as zf:
    bad = zf.testzip()
    assert bad is None, f"CRC mismatch in {bad}"
    names = zf.namelist()
    for n in names:
        if n.endswith('.xml') or n.endswith('.rels'):
            ET.fromstring(zf.read(n))
    sheets = [n for n in names if n.startswith('xl/worksheets/sheet') and n.endswith('.xml')]
    print(json.dumps({
        "entries": names,
        "sheetCount": len(sheets),
        "workbookXml": zf.read("xl/workbook.xml").decode("utf-8"),
        "summaryXml": zf.read("xl/worksheets/sheet1.xml").decode("utf-8"),
        "assetsXml": zf.read("xl/worksheets/sheet2.xml").decode("utf-8"),
    }))
`;
  const res = spawnSync('python3', ['-c', py, filePath], { encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr || res.stdout);
  return JSON.parse(res.stdout.trim());
}

after(() => {
  closeSqlite();
  for (const dir of tmpDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup race
    }
  }
});

describe('SQLite Storage, Stress/Recovery, Encrypted Backups (.ppbackup) & OOXML Exports', () => {
  it('migrates legacy JSON shards byte-safely, handles custom SQLite paths, incremental row diffs, wizard progress, and WAL backups', async () => {
    const dataDir = createTempDir('pp-sqlite-migrate-');
    const tenantDir = path.join(dataDir, 'tenants', 'tenant-default');
    fs.mkdirSync(tenantDir, { recursive: true });

    const seed = createLiveDatabase();
    seed.settings.orgName = 'Portable Test Corp';
    seed.users = [{ id: 'usr-admin', tenantId: 'tenant-default', name: 'Admin User', email: 'admin@portable.test', role: 'Administrator', department: 'IT', active: true, passwordSet: false }];
    seed.assets = [makeAsset({ id: 'asset-1', hostname: 'WIN-SQL-01', ipAddresses: ['10.1.0.10'] }), makeAsset({ id: 'asset-2', hostname: 'WIN-SQL-02', ipAddresses: [] })];
    seed.installedSoftware = [makeSoftware({ id: 'sw-1', assetId: 'asset-1', name: '7-Zip' })];
    seed.updates = [makeUpdate({ id: 'upd-1', externalId: 'KB5000001' })];
    seed.assetUpdates = [makeAssetUpdate({ id: 'au-1', assetId: 'asset-1', updateId: 'upd-1' })];
    seed.auditLog = [{ id: 'aud-1', timestamp: '2026-12-20T00:00:00.000Z', actorUserId: 'usr-admin', actorName: 'Admin User', actorRole: 'Administrator', action: 'TestAction', targetType: 'Asset', targetId: 'asset-1', targetLabel: 'WIN-SQL-01', previousValue: 'old', newValue: 'new', reason: 'Migrated event', correlationId: 'corr-1' }];

    const { installedSoftware, auditLog, ...core } = seed;
    const platformJson = JSON.stringify(makePlatformState(
      'tenant-default',
      'Portable Test Corp',
      'admin@portable.test',
      {
        emailIndex: { 'admin@portable.test': { tenantId: 'tenant-default', userId: 'usr-admin' } },
        revokedSessionJtis: { 'jti-revoked-1': Date.now() + 60_000 },
        connectorRegistry: { 'conn-legacy': { tenantId: 'tenant-default', tokenVersion: 2, site: 'HQ' } },
      }
    ));
    const coreJson = JSON.stringify(core);
    const invJson = JSON.stringify(installedSoftware);
    const auditJson = JSON.stringify(auditLog);

    const platformFile = path.join(dataDir, 'platform.json');
    const coreFile = path.join(tenantDir, 'core.json');
    const invFile = path.join(tenantDir, 'inventory.json');
    const auditFile = path.join(tenantDir, 'audit.json');
    fs.writeFileSync(platformFile, platformJson, 'utf8');
    fs.writeFileSync(coreFile, coreJson, 'utf8');
    fs.writeFileSync(invFile, invJson, 'utf8');
    fs.writeFileSync(auditFile, auditJson, 'utf8');

    const prevSqliteFile = process.env.PATCHPILOT_SQLITE_FILE;
    delete process.env.PATCHPILOT_SQLITE_FILE;

    try {
      const migRes = runIsolatedNodeScript(
        `
          import assert from 'node:assert/strict';
          import fs from 'node:fs';
          import * as storage from './server/storage/index.ts';
          import { getSqliteDatabasePath, getSqliteFileSizeBytes, loadPlatformFromSqlite, loadTenantFromSqlite, checkpointSqlite } from './server/storage/sqlite/db.ts';
          const dataDir = process.env.PATCHPILOT_DATA_DIR;
          const platform = storage.getPlatformState();
          assert.equal(platform.tenants[0]?.name, 'Portable Test Corp');
          assert.equal(platform.connectorRegistry['conn-legacy']?.tokenVersion, 2);
          assert.equal(Boolean(platform.revokedSessionJtis['jti-revoked-1']), true);
          assert.equal(storage.getStorageHealth('tenant-default').mode, 'sqlite');
          assert.ok(fs.existsSync(getSqliteDatabasePath(dataDir)) && getSqliteFileSizeBytes(dataDir) > 0);
          const reloadedPlatform = loadPlatformFromSqlite(dataDir);
          assert.equal(reloadedPlatform?.bootstrapClaimed, true);
          assert.equal(reloadedPlatform?.emailIndex['admin@portable.test']?.userId, 'usr-admin');
          const reloadedTenant = loadTenantFromSqlite(dataDir, 'tenant-default');
          assert.equal(reloadedTenant?.assets.length, 2);
          assert.equal(reloadedTenant?.auditLog[0]?.reason, 'Migrated event');
          checkpointSqlite(dataDir);
          console.log('OK_SQLITE_MIGRATE');
        `,
        { PATCHPILOT_DATA_DIR: dataDir, PATCHPILOT_SQLITE_FILE: undefined, PATCHPILOT_KEYS_FILE: undefined }
      );
      assert.equal(migRes.status, 0, migRes.stderr || migRes.stdout);
      assert.ok(migRes.stdout.includes('OK_SQLITE_MIGRATE'));
      assert.equal(fs.readFileSync(platformFile, 'utf8'), platformJson);
      assert.equal(fs.readFileSync(coreFile, 'utf8'), coreJson);
      assert.equal(fs.readFileSync(invFile, 'utf8'), invJson);
      assert.equal(fs.readFileSync(auditFile, 'utf8'), auditJson);

      // Custom SQLite path, duplicate IDs, missing ipAddresses, wizard progress + WAL backup
      const dirCustom = createTempDir('pp-sqlite-custom-');
      const customPath = path.join(dirCustom, 'portable', 'custom.sqlite');
      process.env.PATCHPILOT_SQLITE_FILE = customPath;
      assert.equal(getSqliteDatabasePath(dirCustom), customPath);

      const dbCustom = createLiveDatabase();
      const partialAsset = makeAsset({ id: 'no-ip', hostname: 'HOST-NOIP' }) as unknown as Record<string, unknown>;
      delete partialAsset.ipAddresses;
      dbCustom.assets = [makeAsset({ id: 'dup-1', hostname: 'HOST-OLD' }), makeAsset({ id: 'dup-1', hostname: 'HOST-NEW' }), partialAsset as unknown as (typeof dbCustom.assets)[number]];
      dbCustom.wizardProgress = { lastStepId: 'discover', skippedStepIds: ['credentials'], credentialsPending: true, completedAt: null, savedAt: new Date().toISOString() };
      saveTenantToSqlite(dirCustom, 't-custom', dbCustom);
      checkpointSqlite(dirCustom);

      const loadedCustom = loadTenantFromSqlite(dirCustom, 't-custom');
      assert.equal(loadedCustom?.assets.find((a) => a.id === 'dup-1')?.hostname, 'HOST-NEW');
      assert.equal(loadedCustom?.assets.some((a) => a.id === 'no-ip'), true);
      assert.equal(loadedCustom?.wizardProgress?.credentialsPending, true);

      const walBackup = createSqliteBackupFile(dirCustom);
      assert.ok(walBackup.sizeBytes > 0 && walBackup.filename.endsWith('.sqlite'));
      assert.equal(fs.existsSync(path.resolve(dirCustom, 'backups', walBackup.filename)), true);

      // Incremental row diffs & optimization indexes
      delete process.env.PATCHPILOT_SQLITE_FILE;
      const optDir = createTempDir('pp-sqlite-opt-');
      const dbOpt = createLiveDatabase();
      dbOpt.assets = [makeAsset({ id: 'a-1', hostname: 'HOST-1' }), makeAsset({ id: 'a-2', hostname: 'HOST-2' })];
      dbOpt.auditLog = [{ id: 'aud-1', timestamp: '2026-12-20T00:00:00.000Z', actorUserId: 'u-1', actorName: 'Admin', actorRole: 'Administrator', action: 'INIT', targetType: 'System', targetId: 'sys', targetLabel: 'System', previousValue: '', newValue: '1', reason: 'seed', correlationId: 'c-1' }];
      saveTenantToSqlite(optDir, 't-opt', dbOpt);
      dbOpt.assets = [makeAsset({ id: 'a-1', hostname: 'HOST-1-UPDATED' })];
      dbOpt.assets.unshift(makeAsset({ id: 'a-0', hostname: 'HOST-0-PREPENDED' }));
      dbOpt.savedFilters = [{ id: 'sf-1', view: 'assets', name: 'Prod', criteria: { env: 'Production' } }];
      dbOpt.customUpdateSources = [
        {
          id: 'cus-1',
          category: 'ms-catalog',
          label: 'Internal Vendor Mirror',
          hostPattern: 'updates.corp.example',
          url: 'https://updates.corp.example/feed',
          description: 'Custom vendor patches',
          protocol: 'HTTPS',
          allowBinaryDownload: true,
          enabled: true,
          createdAt: '2026-12-25T00:00:00.000Z',
          updatedAt: '2026-12-25T00:00:00.000Z',
        },
      ];
      dbOpt.auditLog.unshift({ id: 'aud-2', timestamp: '2026-12-21T00:00:00.000Z', actorUserId: 'u-1', actorName: 'Admin', actorRole: 'Administrator', action: 'EDIT', targetType: 'Asset', targetId: 'a-1', targetLabel: 'HOST-1-UPDATED', previousValue: 'HOST-1', newValue: 'HOST-1-UPDATED', reason: 'rename', correlationId: 'c-2' });
      saveTenantToSqlite(optDir, 't-opt', dbOpt);
      dbOpt.savedFilters.unshift({ id: 'sf-2', view: 'assets', name: 'Critical', criteria: { criticality: 'Critical' } });
      saveTenantToSqlite(optDir, 't-opt', dbOpt);
      // No-op save after no mutations should succeed cleanly without opening a write transaction
      saveTenantToSqlite(optDir, 't-opt', dbOpt);
      checkpointSqlite(optDir);
      closeSqlite();

      const reloadedOpt = loadTenantFromSqlite(optDir, 't-opt');
      assert.deepEqual(reloadedOpt?.assets.map((a) => `${a.id}:${a.hostname}`), ['a-0:HOST-0-PREPENDED', 'a-1:HOST-1-UPDATED']);
      assert.deepEqual(reloadedOpt?.savedFilters.map((f) => f.id), ['sf-2', 'sf-1']);
      assert.deepEqual(reloadedOpt?.customUpdateSources?.map((s) => s.id), ['cus-1']);
      assert.deepEqual(reloadedOpt?.auditLog.map((e) => e.id), ['aud-2', 'aud-1']);

      const probe = new DatabaseSync(getSqliteDatabasePath(optDir), { readOnly: true });
      try {
        const names = new Set((probe.prepare("SELECT name FROM sqlite_master WHERE type = 'index'").all() as Array<{ name: string }>).map((r) => r.name));
        assert.ok(names.has('idx_assets_tenant_cred') && names.has('idx_assets_tenant_last_scan') && names.has('idx_audit_tenant_ts_desc'));
      } finally {
        probe.close();
      }
    } finally {
      closeSqlite();
      if (prevSqliteFile === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqliteFile;
    }
  });

  it('stores vault secrets exclusively in SQLite vault_entries, migrates legacy vault-store.json, guards corrupt keys, and isolates tenant deletes', () => {
    const dataDir = createTempDir('pp-vault-sqlite-');
    const keysFile = path.join(dataDir, '.patchpilot-keys.json');
    const legacyVaultFile = path.join(dataDir, 'vault-store.json');

    const writeRes = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import path from 'node:path';
        import { getVaultDiagnostics, storeVaultSecret, getVaultSecret } from './server/security/vault.ts';
        assert.equal(getVaultDiagnostics().storageBackend, 'sqlite');
        storeVaultSecret('cred-sqlite-1', 'ultra-secret-password', 'tenant-a');
        assert.equal(getVaultSecret('cred-sqlite-1', 'tenant-a'), 'ultra-secret-password');
        assert.equal(getVaultSecret('cred-sqlite-1', 'tenant-b'), null);
        assert.equal(fs.existsSync(path.join(process.env.PATCHPILOT_DATA_DIR, 'vault-store.json')), false);
        console.log('OK_SQLITE_WRITE');
      `,
      { PATCHPILOT_DATA_DIR: dataDir, PATCHPILOT_KEYS_FILE: keysFile, PATCHPILOT_SQLITE_FILE: undefined, PATCHPILOT_VAULT_KEY: undefined }
    );
    assert.equal(writeRes.status, 0, writeRes.stderr || writeRes.stdout);
    assert.ok(writeRes.stdout.includes('OK_SQLITE_WRITE'));

    const rows = loadVaultEntriesFromSqlite(dataDir);
    assert.equal(rows.length, 1);
    fs.writeFileSync(legacyVaultFile, JSON.stringify({
      'cred-sqlite-1': { encryptedPayload: 'stale-legacy-payload', iv: 'stale-iv', tag: 'stale-tag', tenantId: 'tenant-a', keyVersion: 1, updatedAt: '2020-01-01T00:00:00.000Z' },
      'cred-legacy-migrated': rows[0],
    }), 'utf8');

    const migrateRes = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import { getVaultDiagnostics, getVaultSecret, deleteVaultSecret } from './server/security/vault.ts';
        const diag = getVaultDiagnostics();
        assert.equal(diag.legacyVaultFilePresent, false);
        assert.equal(diag.vaultEntries, 2);
        assert.equal(getVaultSecret('cred-sqlite-1', 'tenant-a'), 'ultra-secret-password');
        assert.equal(deleteVaultSecret('cred-legacy-migrated', 'tenant-a'), true);
        console.log('OK_SQLITE_MIGRATED');
      `,
      { PATCHPILOT_DATA_DIR: dataDir, PATCHPILOT_KEYS_FILE: keysFile, PATCHPILOT_SQLITE_FILE: undefined, PATCHPILOT_VAULT_KEY: undefined }
    );
    assert.equal(migrateRes.status, 0, migrateRes.stderr || migrateRes.stdout);
    assert.equal(fs.readdirSync(dataDir).filter((f) => f.startsWith('vault-store.json.migrated.')).length, 1);
    assert.equal(loadVaultEntriesFromSqlite(dataDir).length, 1);

    // Corrupt keys guard on SQLite vault + corrupt vault-store.json backup recovery
    fs.writeFileSync(keysFile, '{broken-key-bundle', 'utf8');
    const guardRes = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import { getVaultDiagnostics } from './server/security/vault.ts';
        const diag = getVaultDiagnostics();
        assert.equal(diag.persistentKeysActive, false);
        assert.ok(diag.keyLoadError && diag.keyLoadError.length > 0);
        assert.equal(fs.readFileSync(process.env.PATCHPILOT_KEYS_FILE, 'utf8'), '{broken-key-bundle');
        console.log('OK_SQLITE_KEY_GUARD');
      `,
      { PATCHPILOT_DATA_DIR: dataDir, PATCHPILOT_KEYS_FILE: keysFile, PATCHPILOT_SQLITE_FILE: undefined, PATCHPILOT_VAULT_KEY: undefined }
    );
    assert.equal(guardRes.status, 0, guardRes.stderr || guardRes.stdout);

    const vaultDir = createTempDir('pp-vault-store-corrupt-');
    fs.writeFileSync(path.join(vaultDir, 'vault-store.json'), '[not-an-object', 'utf8');
    const vaultCheck = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import { getVaultDiagnostics, storeVaultSecret, getVaultSecret } from './server/security/vault.ts';
        assert.ok((getVaultDiagnostics().vaultLoadError || '').length > 0);
        storeVaultSecret('recovered-key', 's3cr3t-value', 'tenant-default');
        assert.equal(getVaultSecret('recovered-key', 'tenant-default'), 's3cr3t-value');
        console.log('OK_VAULT_RECOVERED');
      `,
      { PATCHPILOT_DATA_DIR: vaultDir, PATCHPILOT_KEYS_FILE: undefined, PATCHPILOT_SQLITE_FILE: undefined }
    );
    assert.equal(vaultCheck.status, 0, vaultCheck.stderr || vaultCheck.stdout);
    assert.equal(fs.readdirSync(vaultDir).filter((f) => f.includes('vault-store.json.corrupt.')).length, 1);

    // Tenant delete only removes that tenant's vault entries
    const delDir = createTempDir('pp-vault-tenant-del-');
    upsertVaultEntryInSqlite(delDir, { vaultKeyId: 'k-t1', tenantId: 'tenant-1', encryptedPayload: 'p1', iv: 'i1', tag: 'g1', keyVersion: 1, updatedAt: '2026-12-25T00:00:00.000Z' });
    upsertVaultEntryInSqlite(delDir, { vaultKeyId: 'k-t2', tenantId: 'tenant-2', encryptedPayload: 'p2', iv: 'i2', tag: 'g2', keyVersion: 1, updatedAt: '2026-12-25T00:00:00.000Z' });
    deleteTenantFromSqlite(delDir, 'tenant-1');
    const rem = loadVaultEntriesFromSqlite(delDir);
    assert.equal(rem.length, 1);
    assert.equal(rem[0]?.tenantId, 'tenant-2');
  });

  it('handles 500-asset fleet stress, tenant delete/resave isolation, corrupt JSON error, 5,000 audit FIFO cap, and ACID commit rollback', () => {
    const prevSqliteFile = process.env.PATCHPILOT_SQLITE_FILE;
    delete process.env.PATCHPILOT_SQLITE_FILE;
    try {
      const dataDir = createTempDir('pp-stress-fleet-');
      const db = createLiveDatabase();
      const assetCount = 500;
      db.assets = Array.from({ length: assetCount }, (_, i) => makeAsset({ id: `asset-${i}`, hostname: `WIN-NODE-${String(i).padStart(4, '0')}`, ipAddresses: [`10.20.${Math.floor(i / 250)}.${(i % 250) + 1}`] }));
      db.installedSoftware = Array.from({ length: assetCount * 10 }, (_, i) => makeSoftware({ id: `sw-${i}`, assetId: `asset-${i % assetCount}`, name: `App-${i % 40}`, version: `1.${i % 10}.0` }));
      db.updates = Array.from({ length: 20 }, (_, i) => makeUpdate({ id: `upd-${i}`, externalId: `KB5090${String(i).padStart(3, '0')}` }));
      db.assetUpdates = Array.from({ length: 2000 }, (_, i) => makeAssetUpdate({ id: `au-${i}`, assetId: `asset-${i % assetCount}`, updateId: `upd-${i % 20}` }));
      db.auditLog = Array.from({ length: 2000 }, (_, i) => ({ id: `aud-${i}`, timestamp: new Date(Date.now() - i * 1000).toISOString(), actorUserId: 'usr-admin', actorName: 'Admin', actorRole: 'Administrator', action: 'SCAN_COMPLETED', targetType: 'Asset', targetId: `asset-${i % assetCount}`, targetLabel: `WIN-NODE-${i}`, previousValue: 'old', newValue: 'new', reason: 'Stress', correlationId: `corr-${i}` }));

      const startMs = Date.now();
      saveTenantToSqlite(dataDir, 't-fleet', db);
      assert.ok(Date.now() - startMs < 15_000);
      for (let round = 0; round < 5; round++) {
        db.assets[0] = { ...db.assets[0], site: `HQ-Round-${round}` };
        saveTenantToSqlite(dataDir, 't-fleet', db);
      }
      closeSqlite();
      assert.equal(verifySqliteIntegrity(dataDir).ok, true);
      const reloaded = loadTenantFromSqlite(dataDir, 't-fleet');
      assert.equal(reloaded?.assets.length, 500);
      assert.equal(reloaded?.assets[0]?.site, 'HQ-Round-4');
      assert.equal(reloaded?.installedSoftware.length, 5000);
      assert.equal(reloaded?.assetUpdates.length, 2000);

      // Interleaved multi-tenant delete & re-save + corrupt JSON error
      const tenantDir = createTempDir('pp-stress-tenants-');
      const dbA = createLiveDatabase();
      const dbB = createLiveDatabase();
      dbA.assets = [makeAsset({ id: 'shared-id', hostname: 'ALPHA-01' })];
      dbB.assets = [makeAsset({ id: 'shared-id', hostname: 'BETA-01' })];
      saveTenantToSqlite(tenantDir, 't-alpha', dbA);
      saveTenantToSqlite(tenantDir, 't-beta', dbB);
      deleteTenantFromSqlite(tenantDir, 't-alpha');
      assert.equal(loadTenantFromSqlite(tenantDir, 't-alpha'), null);
      assert.equal(loadTenantFromSqlite(tenantDir, 't-beta')?.assets[0]?.hostname, 'BETA-01');
      saveTenantToSqlite(tenantDir, 't-alpha', dbA);
      assert.equal(loadTenantFromSqlite(tenantDir, 't-alpha')?.assets[0]?.hostname, 'ALPHA-01');

      const schemaDir = createTempDir('pp-normalized-schema-');
      saveTenantToSqlite(schemaDir, 't-norm', dbA);
      closeSqlite();
      const normDb = new DatabaseSync(getSqliteDatabasePath(schemaDir), { readOnly: true });
      try {
        const tables = (normDb.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((r) => r.name);
        assert.equal(tables.includes('tenant_documents'), false, 'tenant_documents blob table must not exist');
        assert.equal(tables.includes('tenant_state'), false, 'tenant_state JSON table must not exist');
        for (const t of tables) {
          const cols = (normDb.prepare(`PRAGMA table_info("${t.replace(/"/g, '""')}")`).all() as Array<{ name: string }>).map((c) => c.name);
          assert.equal(cols.some((c) => c.endsWith('_json')), false, `Table ${t} must not contain any *_json blob column`);
        }
      } finally {
        normDb.close();
      }

      // Legacy v1 blob SQLite database auto-migrates losslessly to normalized v2 schema
      const legacyDir = createTempDir('pp-legacy-blob-migrate-');
      const rawLegacy = new DatabaseSync(getSqliteDatabasePath(legacyDir));
      rawLegacy.exec(`
        CREATE TABLE platform_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL, subscription_status TEXT NOT NULL, billing_email TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, sso_config_json TEXT NOT NULL);
        CREATE TABLE tenant_state (tenant_id TEXT PRIMARY KEY, settings_json TEXT NOT NULL, acknowledged_alerts_json TEXT NOT NULL DEFAULT '{}', last_auto_group_undo_json TEXT, wizard_progress_json TEXT, updated_at TEXT NOT NULL);
        CREATE TABLE users (tenant_id TEXT NOT NULL, id TEXT NOT NULL, email TEXT NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL, department TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, password_set INTEGER NOT NULL DEFAULT 0, last_login_at TEXT, sort_order INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (tenant_id, id));
        CREATE TABLE assets (tenant_id TEXT NOT NULL, id TEXT NOT NULL, hostname TEXT NOT NULL, ip_primary TEXT, mac_address TEXT, asset_type TEXT NOT NULL, site TEXT NOT NULL, department TEXT NOT NULL, environment TEXT NOT NULL, criticality TEXT NOT NULL, group_tag TEXT, sub_group_tag TEXT, connector_health TEXT NOT NULL, support_status TEXT NOT NULL, last_scan_at TEXT, credential_ref_id TEXT, sort_order INTEGER NOT NULL DEFAULT 0, data_json TEXT NOT NULL, PRIMARY KEY (tenant_id, id));
        CREATE TABLE tenant_documents (tenant_id TEXT NOT NULL, doc_type TEXT NOT NULL, item_id TEXT NOT NULL, sort_order INTEGER NOT NULL DEFAULT 0, data_json TEXT NOT NULL, PRIMARY KEY (tenant_id, doc_type, item_id));
      `);
      rawLegacy.prepare('INSERT INTO platform_meta (key, value) VALUES (?, ?)').run('schemaVersion', '3');
      rawLegacy.prepare('INSERT INTO tenants VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
        't-old', 'Legacy Corp', 'legacy-corp', 'Active', 'ops@legacy.test', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z',
        JSON.stringify({ enabled: true, provider: 'OIDC', issuerUrl: 'https://idp.legacy.test', clientId: 'cid', domainHint: 'legacy.test', enforceSso: false, defaultRole: 'Read-only user' })
      );
      rawLegacy.prepare('INSERT INTO tenant_state VALUES (?, ?, ?, ?, ?, ?)').run(
        't-old', JSON.stringify(dbA.settings), JSON.stringify({ 'alert-1': { by: 'Admin', at: '2026-01-02T00:00:00.000Z' } }),
        null, JSON.stringify({ lastStepId: 'discover', skippedStepIds: ['credentials'], credentialsPending: true, completedAt: null, savedAt: '2026-01-02T00:00:00.000Z' }), '2026-01-02T00:00:00.000Z'
      );
      rawLegacy.prepare('INSERT INTO assets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
        't-old', 'old-ast-1', 'LEGACY-HOST-01', '10.9.9.9', 'aa:bb:cc:dd:ee:ff', 'Windows Server', 'HQ', 'IT', 'Production', 'High', null, null, 'Healthy', 'Supported', null, null, 0,
        JSON.stringify(makeAsset({ id: 'old-ast-1', hostname: 'LEGACY-HOST-01', ipAddresses: ['10.9.9.9'], tags: ['migrated'] }))
      );
      rawLegacy.prepare('INSERT INTO tenant_documents VALUES (?, ?, ?, ?, ?)').run(
        't-old', 'savedFilters', 'sf-old', 0, JSON.stringify({ id: 'sf-old', view: 'assets', name: 'Migrated Filter', criteria: { site: 'HQ' } })
      );
      rawLegacy.close();
      const migratedOld = loadTenantFromSqlite(legacyDir, 't-old');
      assert.equal(migratedOld?.assets[0]?.hostname, 'LEGACY-HOST-01');
      assert.deepEqual(migratedOld?.assets[0]?.ipAddresses, ['10.9.9.9']);
      assert.deepEqual(migratedOld?.assets[0]?.tags, ['migrated']);
      assert.equal(migratedOld?.acknowledgedAlerts?.['alert-1']?.by, 'Admin');
      assert.equal(migratedOld?.wizardProgress?.credentialsPending, true);
      assert.equal(migratedOld?.savedFilters[0]?.criteria?.site, 'HQ');
      closeSqlite();
      const postMigProbe = new DatabaseSync(getSqliteDatabasePath(legacyDir), { readOnly: true });
      try {
        const migTables = (postMigProbe.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((r) => r.name);
        assert.equal(migTables.includes('tenant_documents'), false);
        assert.equal(migTables.includes('tenant_state'), false);
      } finally {
        postMigProbe.close();
      }


      // Audit FIFO cap at 5,000
      const capDb = createLiveDatabase();
      const actor = { id: 'usr-1', name: 'Admin', role: 'Administrator' as const };
      for (let i = 0; i < 5150; i++) appendAudit(capDb, actor, 'TEST_EVT', 'Asset', `a-${i}`, `HOST-${i}`, '', `${i}`, 'cap');
      assert.equal(capDb.auditLog.length, 5000);
      assert.equal(capDb.auditLog[0]?.targetId, 'a-5149');
      assert.equal(capDb.auditLog[4999]?.targetId, 'a-150');

      // SQLite ABORT commit failure rolls back in-memory platform mutations
      const rbDir = createTempDir('pp-rollback-');
      const rbRes = runIsolatedNodeScript(
        `
          import assert from 'node:assert/strict';
          import { DatabaseSync } from 'node:sqlite';
          import { closeStorage, getPlatformState, isSessionJtiRevoked, registerConnectorInPlatform, revokeSessionJti, verifyConnectorRegistration } from './server/storage/index.ts';
          import { getSqliteDatabasePath } from './server/storage/sqlite/db.ts';
          getPlatformState();
          closeStorage();
          const raw = new DatabaseSync(getSqliteDatabasePath(process.env.PATCHPILOT_DATA_DIR));
          raw.exec("CREATE TRIGGER fail_revoked BEFORE INSERT ON revoked_sessions BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
          raw.exec("CREATE TRIGGER fail_conn BEFORE INSERT ON connector_registry BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
          raw.close();
          assert.throws(() => revokeSessionJti('jti-should-rollback', Date.now() + 60_000), /Storage persistence error/);
          assert.equal(isSessionJtiRevoked('jti-should-rollback'), false);
          assert.throws(() => registerConnectorInPlatform('conn-rollback', 'tenant-default', 'HQ'), /Storage persistence error/);
          assert.equal(verifyConnectorRegistration('conn-rollback', 'tenant-default', 1), false);
          console.log('OK_ROLLBACK');
        `,
        { PATCHPILOT_DATA_DIR: rbDir, PATCHPILOT_SQLITE_FILE: undefined, PATCHPILOT_KEYS_FILE: undefined }
      );
      assert.equal(rbRes.status, 0, rbRes.stderr || rbRes.stdout);
      assert.ok(rbRes.stdout.includes('OK_ROLLBACK'));
    } finally {
      closeSqlite();
      if (prevSqliteFile === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqliteFile;
    }
  });

  it('creates encrypted .ppbackup archives with retention/tamper/KDF/symlink checks and performs cross-install disaster restore', () => {
    const tmpRoot = createTempDir('pp-backup-test-');
    const dataDir = path.join(tmpRoot, 'data');
    const extDir = path.join(tmpRoot, 'external-backups');
    const freshDataDir = path.join(tmpRoot, 'fresh-data');
    const exportPath = path.join(tmpRoot, 'saved.ppbackup');

    const createRes = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import path from 'node:path';
        import { getTenantDatabase, persistTenantDatabase, DEFAULT_TENANT_ID } from './server/storage/store.ts';
        import { storeVaultSecret, getVaultSecret } from './server/security/vault.ts';
        import {
          updateBackupConfig, createEncryptedBackup, listBackupArchives,
          previewEncryptedBackup, deleteLocalBackupArchive, resolveSafeBackupFile, validateExternalBackupDir,
        } from './server/services/backup/index.ts';

        const db = getTenantDatabase(DEFAULT_TENANT_ID);
        db.assets.push({
          id: 'ast-bak-1', hostname: 'WS-BACKUP-01', ipAddresses: ['10.20.30.40'], macAddress: '00:11:22:33:44:55',
          assetType: 'Windows Workstation', osOrFirmwareVersion: 'Windows 11 23H2', site: 'HQ', department: 'IT',
          environment: 'Production', criticality: 'High', connectorHealth: 'Healthy', supportStatus: 'Supported',
          lastScanAt: new Date().toISOString(), tags: [],
        });
        db.stagedPatches = [{ id: 'sp-1', filename: 'KB9999999.msu', relativePath: 'OS_Patches/KB9999999.msu', sizeBytes: 123456, sha256: 'abc123', stagedAt: new Date().toISOString(), updateId: 'upd-1' }];
        db.credentialRefs.push({ id: 'cred-bak-1', name: 'Backup Domain Cred', protocol: 'Domain User / Password', scope: 'All Windows', rotatedAt: new Date().toISOString(), vaultKeyId: 'vk-bak-1' });
        db.deployments.push({
          id: 'dep-bak-1', name: 'Test Rollout', updateId: 'upd-1', updateTitle: 'KB Test', targetAssetIds: ['ast-bak-1'], targetCount: 1,
          environment: 'Production', status: 'Scheduled', createdBy: 'Admin', createdAt: new Date().toISOString(), maintenanceWindowId: null,
          outsideWindowOverride: false, requiresSecondApproval: false, approvalsGranted: 0, failureThresholdPercent: 25, requirePreBackup: false, rollbackPlan: 'Revert',
        } as unknown as (typeof db.deployments)[number]);
        persistTenantDatabase(DEFAULT_TENANT_ID);

        storeVaultSecret('vk-bak-1', 'super-secret-winrm-password', DEFAULT_TENANT_ID);
        assert.equal(getVaultSecret('vk-bak-1', DEFAULT_TENANT_ID), 'super-secret-winrm-password');
        assert.throws(() => validateExternalBackupDir('/etc'), /system directory/i);
        assert.throws(() => validateExternalBackupDir(process.env.PATCHPILOT_DATA_DIR!), /internal data/i);

        const cfg = updateBackupConfig({ enabled: true, intervalHours: 24, retentionCount: 3, externalDir: process.env.TEST_EXT_DIR!, passphrase: 'CorrectHorseBatteryStaple!' });
        assert.equal(cfg.passphraseConfigured, true);

        let lastBackup = createEncryptedBackup({ reason: 'manual' });
        for (let i = 0; i < 3; i++) lastBackup = createEncryptedBackup({ reason: 'scheduled' });
        assert.equal(listBackupArchives().length, 3);
        assert.equal(lastBackup.archive.location, 'both');
        assert.equal(lastBackup.archive.externalCopyVerified, true);

        const rawText = lastBackup.content.toString('utf8');
        assert.ok(!rawText.includes('super-secret-winrm-password'));
        assert.throws(() => previewEncryptedBackup({ backupId: lastBackup.archive.id, passphrase: 'WrongPassword123!' }), /Wrong Backup Passphrase/i);

        const tampered = JSON.parse(rawText);
        tampered.ciphertext = tampered.ciphertext.slice(0, -4) + (tampered.ciphertext.endsWith('A') ? 'B' : 'A') + 'AAA';
        assert.throws(() => previewEncryptedBackup({ archiveContent: JSON.stringify(tampered), filename: 'tampered.ppbackup', passphrase: 'CorrectHorseBatteryStaple!' }), /integrity check failed/i);

        const preview = previewEncryptedBackup({ backupId: lastBackup.archive.id, passphrase: 'CorrectHorseBatteryStaple!' });
        assert.equal(preview.valid, true);
        assert.equal(preview.excludedPatchBinaries, 1);
        assert.equal(preview.counts.vaultEntries, 1);
        assert.equal(preview.counts.credentials, 1);
        assert.equal(preview.counts.deployments, 1);

        assert.throws(() => resolveSafeBackupFile('../.patchpilot-keys.json'), /Invalid backup/i);
        assert.throws(() => deleteLocalBackupArchive('../../etc/passwd'), /Invalid backup/i);

        const badKdf1 = JSON.parse(rawText); badKdf1.kdf.N = 16385;
        assert.throws(() => previewEncryptedBackup({ archiveContent: JSON.stringify(badKdf1), filename: 'b1.ppbackup', passphrase: 'CorrectHorseBatteryStaple!' }), /encryption parameters are invalid/i);
        const badKdf2 = JSON.parse(rawText); badKdf2.kdf.N = 131072;
        assert.throws(() => previewEncryptedBackup({ archiveContent: JSON.stringify(badKdf2), filename: 'b2.ppbackup', passphrase: 'CorrectHorseBatteryStaple!' }), /encryption parameters are invalid/i);
        const badIv = JSON.parse(rawText); badIv.iv = Buffer.alloc(8).toString('base64');
        assert.throws(() => previewEncryptedBackup({ archiveContent: JSON.stringify(badIv), filename: 'b3.ppbackup', passphrase: 'CorrectHorseBatteryStaple!' }), /cryptographic header lengths are invalid/i);
        const badTag = JSON.parse(rawText); badTag.tag = Buffer.alloc(12).toString('base64');
        assert.throws(() => previewEncryptedBackup({ archiveContent: JSON.stringify(badTag), filename: 'b4.ppbackup', passphrase: 'CorrectHorseBatteryStaple!' }), /cryptographic header lengths are invalid/i);

        const symlinkName = 'patchpilot-symlink-test.ppbackup';
        const symlinkPath = path.join(process.env.PATCHPILOT_DATA_DIR!, 'backups', symlinkName);
        try {
          fs.symlinkSync(path.join(process.env.PATCHPILOT_DATA_DIR!, '.patchpilot-keys.json'), symlinkPath);
          assert.throws(() => resolveSafeBackupFile(symlinkName), /not found/i);
          assert.throws(() => deleteLocalBackupArchive(symlinkName), /not found/i);
          fs.unlinkSync(symlinkPath);
        } catch {
          // Windows without symlink privileges
        }

        fs.writeFileSync(process.env.TEST_EXPORT_PATH!, lastBackup.content);
        console.log('BACKUP_CREATE_OK');
      `,
      {
        NODE_ENV: 'test',
        PATCHPILOT_REQUIRE_AUTH: 'false',
        PATCHPILOT_DATA_DIR: dataDir,
        PATCHPILOT_SQLITE_FILE: path.join(dataDir, 'patchpilot.sqlite'),
        PATCHPILOT_KEYS_FILE: path.join(dataDir, '.patchpilot-keys.json'),
        TEST_EXT_DIR: extDir,
        TEST_EXPORT_PATH: exportPath,
      }
    );
    assert.equal(createRes.status, 0, `${createRes.stdout}\n${createRes.stderr}`);
    assert.match(createRes.stdout, /BACKUP_CREATE_OK/);

    const restoreRes = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import { getTenantDatabase, DEFAULT_TENANT_ID } from './server/storage/store.ts';
        import { getVaultSecret } from './server/security/vault.ts';
        import { restoreEncryptedBackup } from './server/services/backup/index.ts';

        const result = restoreEncryptedBackup({
          archiveContent: fs.readFileSync(process.env.TEST_BACKUP_FILE!, 'utf8'),
          filename: 'saved.ppbackup', passphrase: 'CorrectHorseBatteryStaple!', mode: 'full',
          actor: { id: 'usr-admin', name: 'Admin', email: 'admin@test.local', role: 'Administrator', department: 'IT', active: true },
        });
        assert.equal(result.ok, true);
        assert.equal(result.keysRestored, true);
        assert.equal(result.missingPatches.missingCount, 1);
        const db = getTenantDatabase(DEFAULT_TENANT_ID);
        assert.ok(db.assets.some((a) => a.id === 'ast-bak-1' && a.hostname === 'WS-BACKUP-01'));
        assert.ok(db.auditLog.some((e) => e.action === 'BACKUP_RESTORED'));
        assert.equal(getVaultSecret('vk-bak-1', DEFAULT_TENANT_ID), 'super-secret-winrm-password');
        console.log('FULL_DISASTER_RESTORE_OK');
      `,
      {
        NODE_ENV: 'test',
        PATCHPILOT_REQUIRE_AUTH: 'false',
        PATCHPILOT_DATA_DIR: freshDataDir,
        PATCHPILOT_SQLITE_FILE: path.join(freshDataDir, 'patchpilot.sqlite'),
        PATCHPILOT_KEYS_FILE: path.join(freshDataDir, '.patchpilot-keys.json'),
        TEST_BACKUP_FILE: exportPath,
      }
    );
    assert.equal(restoreRes.status, 0, `${restoreRes.stdout}\n${restoreRes.stderr}`);
    assert.match(restoreRes.stdout, /FULL_DISASTER_RESTORE_OK/);
  });

  it('exports valid multi-sheet OOXML (.xlsx) archives with formula neutralization, control-char stripping, and safe sheet names', () => {
    const db = createLiveDatabase();
    db.settings.orgName = 'Acme & Co <Ops> "IT"';
    db.assets = [makeAsset({ id: 'asset-xml-1', hostname: '=cmd|\' /C calc\'!A0', site: 'HQ & Lab\u0007', department: 'R&D' })];
    db.installedSoftware = [makeSoftware({ id: 'sw-1', assetId: 'asset-xml-1', name: 'App +1 @test', version: '2.0.1' })];

    const { buffer, filename, sheetCount } = buildFullDatabaseExcelBuffer(db, 'Admin <test@acme.local>');
    assert.ok(filename.endsWith('.xlsx') && buffer.length > 500);
    assert.equal(buffer.readUInt32LE(0), 0x04034b50);

    const inspected = inspectZipWithPython(buffer);
    assert.equal(inspected.sheetCount, sheetCount);
    assert.ok(inspected.entries.includes('[Content_Types].xml') && inspected.entries.includes('xl/workbook.xml'));
    assert.ok(inspected.assetsXml.includes('&apos;=cmd|'));
    assert.ok(!inspected.assetsXml.includes('\u0007'));
    assert.ok(inspected.assetsXml.includes('HQ &amp; Lab'));
    assert.ok(inspected.assetsXml.includes('r="AA1"'));
    assert.ok(inspected.summaryXml.includes('Acme &amp; Co &lt;Ops&gt; &quot;IT&quot;'));

    const bufNames = buildXlsxBuffer([
      { name: 'Bad/Name\\With?Invalid*Chars:[1]', headers: ['ColA', 'ColB'], rows: [[42, true]] },
      { name: 'Bad/Name\\With?Invalid*Chars:[1]', headers: ['ColA'], rows: [['second']] },
      { name: '', headers: ['Status'], rows: [['ok']] },
    ]);
    const namesInspected = inspectZipWithPython(bufNames);
    assert.equal(namesInspected.sheetCount, 3);
    assert.ok(namesInspected.workbookXml.includes('Bad_Name_With_Invalid_Chars__1_'));
    assert.ok(namesInspected.workbookXml.includes('_2') && namesInspected.workbookXml.includes('Sheet3'));
    assert.ok(namesInspected.summaryXml.includes('<v>42</v>') && namesInspected.summaryXml.includes('t="b"><v>1</v>'));
  });
});
