import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  checkpointSqlite,
  deleteTenantFromSqlite,
  getSqliteDatabasePath,
  getSqliteFileSizeBytes,
  loadPlatformFromSqlite,
  loadTenantFromSqlite,
  loadVaultEntriesFromSqlite,
  saveTenantToSqlite,
  upsertVaultEntryInSqlite,
} from '../server/storage/sqliteDb.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { makeAsset, makeSoftware, makeUpdate, makeAssetUpdate } from './testFixtures.ts';

function runIsolatedVaultScript(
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
  });
  return {
    status: result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
  };
}

const tmpDirs: string[] = [];

function createTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tmpDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup race on Windows/temp files
    }
  }
});

describe('Portable SQLite storage', () => {
  it('migrates legacy JSON shards into patchpilot.sqlite without modifying originals', async () => {
    const dataDir = createTempDir('pp-sqlite-migrate-');
    const tenantDir = path.join(dataDir, 'tenants', 'tenant-default');
    fs.mkdirSync(tenantDir, { recursive: true });

    const seed = createLiveDatabase();
    seed.settings.orgName = 'Portable Test Corp';
    seed.users = [
      {
        id: 'usr-admin',
        tenantId: 'tenant-default',
        name: 'Admin User',
        email: 'admin@portable.test',
        role: 'Administrator',
        department: 'IT',
        active: true,
        passwordSet: false,
      },
    ];
    seed.assets = [
      makeAsset({ id: 'asset-1', hostname: 'WIN-SQL-01', ipAddresses: ['10.1.0.10'] }),
      makeAsset({ id: 'asset-2', hostname: 'WIN-SQL-02', ipAddresses: [] }),
    ];
    seed.installedSoftware = [makeSoftware({ id: 'sw-1', assetId: 'asset-1', name: '7-Zip' })];
    seed.updates = [makeUpdate({ id: 'upd-1', externalId: 'KB5000001' })];
    seed.assetUpdates = [makeAssetUpdate({ id: 'au-1', assetId: 'asset-1', updateId: 'upd-1' })];
    seed.auditLog = [
      {
        id: 'aud-1',
        timestamp: '2026-12-20T00:00:00.000Z',
        actorUserId: 'usr-admin',
        actorName: 'Admin User',
        actorRole: 'Administrator',
        action: 'TestAction',
        targetType: 'Asset',
        targetId: 'asset-1',
        targetLabel: 'WIN-SQL-01',
        previousValue: 'old',
        newValue: 'new',
        reason: 'Migrated event',
        correlationId: 'corr-1',
      },
    ];

    const { installedSoftware, auditLog, ...core } = seed;
    const platformJson = JSON.stringify({
      schemaVersion: 3,
      bootstrapClaimed: true,
      tenants: [
        {
          id: 'tenant-default',
          name: 'Portable Test Corp',
          slug: 'portable-test-corp',
          subscriptionStatus: 'Active',
          billingEmail: 'admin@portable.test',
          createdAt: '2026-12-20T00:00:00.000Z',
          updatedAt: '2026-12-20T00:00:00.000Z',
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
        },
      ],
      userCredentials: {},
      emailIndex: { 'admin@portable.test': { tenantId: 'tenant-default', userId: 'usr-admin' } },
      revokedSessionJtis: { 'jti-revoked-1': Date.now() + 60_000 },
      connectorRegistry: {
        'conn-legacy': { tenantId: 'tenant-default', tokenVersion: 2, site: 'HQ' },
      },
    });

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

    const prevDataDir = process.env.PATCHPILOT_DATA_DIR;
    const prevSqliteFile = process.env.PATCHPILOT_SQLITE_FILE;
    process.env.PATCHPILOT_DATA_DIR = dataDir;
    delete process.env.PATCHPILOT_SQLITE_FILE;

    try {
      const storage = await import('../server/storage.ts');
      const platform = storage.getPlatformState();
      assert.equal(platform.tenants[0]?.name, 'Portable Test Corp');
      assert.equal(platform.connectorRegistry['conn-legacy']?.tokenVersion, 2);
      assert.equal(Boolean(platform.revokedSessionJtis['jti-revoked-1']), true);

      const health = storage.getStorageHealth('tenant-default');
      assert.equal(health.mode, 'sqlite');
      assert.ok(health.tenantBytes > 0);

      // Independently reload straight from the SQLite file on disk
      const sqlitePath = getSqliteDatabasePath(dataDir);
      assert.equal(fs.existsSync(sqlitePath), true);
      assert.ok(getSqliteFileSizeBytes(dataDir) > 0);

      const reloadedPlatform = loadPlatformFromSqlite(dataDir);
      assert.ok(reloadedPlatform);
      assert.equal(reloadedPlatform.bootstrapClaimed, true);
      assert.equal(
        reloadedPlatform.emailIndex['admin@portable.test']?.userId,
        'usr-admin'
      );

      const reloadedTenant = loadTenantFromSqlite(dataDir, 'tenant-default');
      assert.ok(reloadedTenant);
      assert.equal(reloadedTenant.settings.orgName, 'Portable Test Corp');
      assert.equal(reloadedTenant.assets.length, 2);
      assert.equal(reloadedTenant.installedSoftware.length, 1);
      assert.equal(reloadedTenant.updates.length, 1);
      assert.equal(reloadedTenant.assetUpdates.length, 1);
      assert.equal(reloadedTenant.auditLog.length, 1);
      assert.equal(reloadedTenant.auditLog[0]?.reason, 'Migrated event');

      // Original JSON backup files must remain byte-for-byte intact
      assert.equal(fs.readFileSync(platformFile, 'utf8'), platformJson);
      assert.equal(fs.readFileSync(coreFile, 'utf8'), coreJson);
      assert.equal(fs.readFileSync(invFile, 'utf8'), invJson);
      assert.equal(fs.readFileSync(auditFile, 'utf8'), auditJson);

      checkpointSqlite(dataDir);
    } finally {
      if (prevDataDir === undefined) delete process.env.PATCHPILOT_DATA_DIR;
      else process.env.PATCHPILOT_DATA_DIR = prevDataDir;
      if (prevSqliteFile === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqliteFile;
    }
  });

  it('supports custom PATCHPILOT_SQLITE_FILE path and duplicate IDs cleanly', () => {
    const dir = createTempDir('pp-sqlite-custom-');
    const customPath = path.join(dir, 'portable', 'custom.sqlite');
    const prevSqliteFile = process.env.PATCHPILOT_SQLITE_FILE;
    process.env.PATCHPILOT_SQLITE_FILE = customPath;

    try {
      assert.equal(getSqliteDatabasePath(dir), customPath);

      const db = createLiveDatabase();
      db.assets = [
        makeAsset({ id: 'dup-1', hostname: 'HOST-OLD' }),
        makeAsset({ id: 'dup-1', hostname: 'HOST-NEW' }),
      ];
      // Simulate malformed legacy record missing ipAddresses
      const partialAsset = makeAsset({ id: 'no-ip', hostname: 'HOST-NOIP' }) as unknown as Record<
        string,
        unknown
      >;
      delete partialAsset.ipAddresses;
      db.assets.push(partialAsset as unknown as (typeof db.assets)[number]);

      saveTenantToSqlite(dir, 't-custom', db);
      checkpointSqlite(dir);

      assert.equal(fs.existsSync(customPath), true);
      const loaded = loadTenantFromSqlite(dir, 't-custom');
      assert.ok(loaded);
      assert.equal(loaded.assets.find((a) => a.id === 'dup-1')?.hostname, 'HOST-NEW');
      assert.equal(loaded.assets.some((a) => a.id === 'no-ip'), true);

      // Modify only updates & auditLog while keeping assets/installedSoftware unchanged across incremental saves
      loaded.updates.push(makeUpdate({ id: 'upd-inc-1', externalId: 'KB5050001' }));
      saveTenantToSqlite(dir, 't-custom', loaded);
      checkpointSqlite(dir);

      const reloadedAgain = loadTenantFromSqlite(dir, 't-custom');
      assert.ok(reloadedAgain);
      assert.equal(reloadedAgain.updates.some((u) => u.id === 'upd-inc-1'), true);
      assert.equal(reloadedAgain.assets.find((a) => a.id === 'dup-1')?.hostname, 'HOST-NEW');
    } finally {
      if (prevSqliteFile === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqliteFile;
    }
  });

  it('stores encrypted vault secrets strictly inside SQLite vault_entries and archives legacy vault-store.json on migration', () => {
    const dataDir = createTempDir('pp-vault-sqlite-');
    const keysFile = path.join(dataDir, '.patchpilot-keys.json');
    const legacyVaultFile = path.join(dataDir, 'vault-store.json');

    // Step 1: Write secrets purely through vault API -> must live in SQLite, never create vault-store.json
    const writeRes = runIsolatedVaultScript(
      `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import path from 'node:path';
        import { getVaultDiagnostics, storeVaultSecret, getVaultSecret } from './server/security/vault.ts';
        const diag = getVaultDiagnostics();
        assert.equal(diag.storageBackend, 'sqlite');
        storeVaultSecret('cred-sqlite-1', 'ultra-secret-password', 'tenant-a');
        assert.equal(getVaultSecret('cred-sqlite-1', 'tenant-a'), 'ultra-secret-password');
        assert.equal(getVaultSecret('cred-sqlite-1', 'tenant-b'), null);
        assert.equal(fs.existsSync(path.join(process.env.PATCHPILOT_DATA_DIR, 'vault-store.json')), false);
        console.log('OK_SQLITE_WRITE');
      `,
      {
        PATCHPILOT_DATA_DIR: dataDir,
        PATCHPILOT_KEYS_FILE: keysFile,
        PATCHPILOT_SQLITE_FILE: undefined,
        PATCHPILOT_VAULT_KEY: undefined,
      }
    );
    assert.equal(writeRes.status, 0, writeRes.stderr || writeRes.stdout);
    assert.ok(writeRes.stdout.includes('OK_SQLITE_WRITE'));
    assert.equal(fs.existsSync(legacyVaultFile), false);

    // Step 2: Verify persistence across restart + inject a legacy vault-store.json entry and verify one-time migration
    const rows = loadVaultEntriesFromSqlite(dataDir);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]?.vaultKeyId, 'cred-sqlite-1');
    assert.equal(rows[0]?.tenantId, 'tenant-a');

    // Seed legacy JSON with an older copy of an existing key plus a new migrated key
    fs.writeFileSync(
      legacyVaultFile,
      JSON.stringify({
        'cred-sqlite-1': {
          encryptedPayload: 'stale-legacy-payload',
          iv: 'stale-iv',
          tag: 'stale-tag',
          tenantId: 'tenant-a',
          keyVersion: 1,
          updatedAt: '2020-01-01T00:00:00.000Z',
        },
        'cred-legacy-migrated': {
          encryptedPayload: rows[0]!.encryptedPayload,
          iv: rows[0]!.iv,
          tag: rows[0]!.tag,
          tenantId: rows[0]!.tenantId,
          keyVersion: rows[0]!.keyVersion,
          updatedAt: rows[0]!.updatedAt,
        },
      }),
      'utf8'
    );

    const migrateRes = runIsolatedVaultScript(
      `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import path from 'node:path';
        import { getVaultDiagnostics, getVaultSecret, deleteVaultSecret } from './server/security/vault.ts';
        const diag = getVaultDiagnostics();
        assert.equal(diag.storageBackend, 'sqlite');
        assert.equal(diag.legacyVaultFilePresent, false);
        assert.equal(diag.vaultEntries, 2);
        // Existing SQLite row must NOT be overwritten by stale legacy JSON
        assert.equal(getVaultSecret('cred-sqlite-1', 'tenant-a'), 'ultra-secret-password');
        // Delete migrated entry so next restart proves it stays deleted
        assert.equal(deleteVaultSecret('cred-legacy-migrated', 'tenant-a'), true);
        assert.equal(fs.existsSync(path.join(process.env.PATCHPILOT_DATA_DIR, 'vault-store.json')), false);
        console.log('OK_SQLITE_MIGRATED');
      `,
      {
        PATCHPILOT_DATA_DIR: dataDir,
        PATCHPILOT_KEYS_FILE: keysFile,
        PATCHPILOT_SQLITE_FILE: undefined,
        PATCHPILOT_VAULT_KEY: undefined,
      }
    );
    assert.equal(migrateRes.status, 0, migrateRes.stderr || migrateRes.stdout);
    assert.ok(migrateRes.stdout.includes('OK_SQLITE_MIGRATED'));
    const migratedBaks = fs
      .readdirSync(dataDir)
      .filter((f) => f.startsWith('vault-store.json.migrated.'));
    assert.equal(migratedBaks.length, 1);

    // Deleted migrated secret must remain absent on subsequent boot
    const remainingRows = loadVaultEntriesFromSqlite(dataDir);
    assert.equal(remainingRows.length, 1);
    assert.equal(remainingRows[0]?.vaultKeyId, 'cred-sqlite-1');

    // Corrupt keys guard must also protect SQLite-only vault entries
    fs.writeFileSync(keysFile, '{broken-key-bundle', 'utf8');
    const guardRes = runIsolatedVaultScript(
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
      {
        PATCHPILOT_DATA_DIR: dataDir,
        PATCHPILOT_KEYS_FILE: keysFile,
        PATCHPILOT_SQLITE_FILE: undefined,
        PATCHPILOT_VAULT_KEY: undefined,
      }
    );
    assert.equal(guardRes.status, 0, guardRes.stderr || guardRes.stdout);
    assert.ok(guardRes.stdout.includes('OK_SQLITE_KEY_GUARD'));
  });

  it('removes tenant vault_entries on deleteTenantFromSqlite without affecting other tenants', () => {
    const dataDir = createTempDir('pp-vault-tenant-del-');
    upsertVaultEntryInSqlite(dataDir, {
      vaultKeyId: 'k-t1',
      tenantId: 'tenant-1',
      encryptedPayload: 'p1',
      iv: 'i1',
      tag: 'g1',
      keyVersion: 1,
      updatedAt: '2026-12-25T00:00:00.000Z',
    });
    upsertVaultEntryInSqlite(dataDir, {
      vaultKeyId: 'k-t2',
      tenantId: 'tenant-2',
      encryptedPayload: 'p2',
      iv: 'i2',
      tag: 'g2',
      keyVersion: 1,
      updatedAt: '2026-12-25T00:00:00.000Z',
    });

    deleteTenantFromSqlite(dataDir, 'tenant-1');
    const rows = loadVaultEntriesFromSqlite(dataDir);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]?.tenantId, 'tenant-2');
    assert.equal(rows[0]?.vaultKeyId, 'k-t2');
  });

  it('performs row-level incremental diffs on audit unshift/asset edits/deletes and creates optimization indexes', async () => {
    const dataDir = createTempDir('pp-sqlite-opt-');
    const prevSqliteFile = process.env.PATCHPILOT_SQLITE_FILE;
    delete process.env.PATCHPILOT_SQLITE_FILE;

    try {
      const db = createLiveDatabase();
      db.assets = [
        makeAsset({ id: 'a-1', hostname: 'HOST-1' }),
        makeAsset({ id: 'a-2', hostname: 'HOST-2' }),
      ];
      db.auditLog = [
        {
          id: 'aud-1',
          timestamp: '2026-12-20T00:00:00.000Z',
          actorUserId: 'u-1',
          actorName: 'Admin',
          actorRole: 'Administrator',
          action: 'INIT',
          targetType: 'System',
          targetId: 'sys',
          targetLabel: 'System',
          previousValue: '',
          newValue: '1',
          reason: 'seed',
          correlationId: 'c-1',
        },
      ];
      saveTenantToSqlite(dataDir, 't-opt', db);

      db.assets = [makeAsset({ id: 'a-1', hostname: 'HOST-1-UPDATED' })];
      db.auditLog.unshift({
        id: 'aud-2',
        timestamp: '2026-12-21T00:00:00.000Z',
        actorUserId: 'u-1',
        actorName: 'Admin',
        actorRole: 'Administrator',
        action: 'EDIT',
        targetType: 'Asset',
        targetId: 'a-1',
        targetLabel: 'HOST-1-UPDATED',
        previousValue: 'HOST-1',
        newValue: 'HOST-1-UPDATED',
        reason: 'rename',
        correlationId: 'c-2',
      });
      saveTenantToSqlite(dataDir, 't-opt', db);

      db.auditLog.unshift({
        id: 'aud-3',
        timestamp: '2026-12-22T00:00:00.000Z',
        actorUserId: 'u-1',
        actorName: 'Admin',
        actorRole: 'Administrator',
        action: 'DELETE',
        targetType: 'Asset',
        targetId: 'a-2',
        targetLabel: 'HOST-2',
        previousValue: 'HOST-2',
        newValue: 'removed',
        reason: 'decommission',
        correlationId: 'c-3',
      });
      saveTenantToSqlite(dataDir, 't-opt', db);
      checkpointSqlite(dataDir);

      const loaded = loadTenantFromSqlite(dataDir, 't-opt');
      assert.ok(loaded);
      assert.deepEqual(
        loaded.assets.map((a) => `${a.id}:${a.hostname}`),
        ['a-1:HOST-1-UPDATED']
      );
      assert.deepEqual(
        loaded.auditLog.map((ev) => ev.id),
        ['aud-3', 'aud-2', 'aud-1']
      );

      const { DatabaseSync } = await import('node:sqlite');
      const probe = new DatabaseSync(getSqliteDatabasePath(dataDir), { readOnly: true });
      try {
        const indexes = probe
          .prepare("SELECT name FROM sqlite_master WHERE type = 'index'")
          .all() as Array<{ name: string }>;
        const names = new Set(indexes.map((r) => r.name));
        assert.ok(names.has('idx_assets_tenant_cred'));
        assert.ok(names.has('idx_assets_tenant_last_scan'));
        assert.ok(names.has('idx_audit_tenant_ts_desc'));
      } finally {
        probe.close();
      }
    } finally {
      if (prevSqliteFile === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqliteFile;
    }
  });
});
