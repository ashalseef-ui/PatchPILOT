import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  checkpointSqlite,
  getSqliteDatabasePath,
  getSqliteFileSizeBytes,
  loadPlatformFromSqlite,
  loadTenantFromSqlite,
  saveTenantToSqlite,
} from '../server/storage/sqliteDb.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { makeAsset, makeSoftware, makeUpdate, makeAssetUpdate } from './testFixtures.ts';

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
});
