import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, describe, it } from 'node:test';
import { appendAudit } from '../server/engine/context.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  closeSqlite,
  deleteTenantFromSqlite,
  getSqliteDatabasePath,
  loadTenantFromSqlite,
  saveTenantToSqlite,
  verifySqliteIntegrity,
} from '../server/storage/sqliteDb.ts';
import { makeAsset, makeAssetUpdate, makeSoftware, makeUpdate } from './testFixtures.ts';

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
  const result = spawnSync(
    process.execPath,
    ['--import', 'tsx', '-e', script],
    {
      cwd: process.cwd(),
      env,
      encoding: 'utf8',
    }
  );
  return {
    status: result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
  };
}

after(() => {
  closeSqlite();
  for (const dir of tmpDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      // Ignore temp cleanup race
    }
  }
});

describe('Database & persistence stress and recovery', () => {
  it('handles a 500-asset fleet with incremental updates, WAL checkpoint, and integrity check', () => {
    const dataDir = createTempDir('pp-stress-fleet-');
    const prevSqliteFile = process.env.PATCHPILOT_SQLITE_FILE;
    delete process.env.PATCHPILOT_SQLITE_FILE;

    try {
      const db = createLiveDatabase();
      const assetCount = 500;
      const updatesCount = 20;

      db.assets = Array.from({ length: assetCount }, (_, i) =>
        makeAsset({
          id: `asset-${i}`,
          hostname: `WIN-NODE-${String(i).padStart(4, '0')}`,
          ipAddresses: [`10.20.${Math.floor(i / 250)}.${(i % 250) + 1}`],
        })
      );
      db.installedSoftware = Array.from({ length: assetCount * 10 }, (_, i) =>
        makeSoftware({
          id: `sw-${i}`,
          assetId: `asset-${i % assetCount}`,
          name: `App-${i % 40}`,
          version: `1.${i % 10}.0`,
        })
      );
      db.updates = Array.from({ length: updatesCount }, (_, i) =>
        makeUpdate({
          id: `upd-${i}`,
          externalId: `KB5090${String(i).padStart(3, '0')}`,
        })
      );
      db.assetUpdates = Array.from({ length: 2000 }, (_, i) =>
        makeAssetUpdate({
          id: `au-${i}`,
          assetId: `asset-${i % assetCount}`,
          updateId: `upd-${i % updatesCount}`,
        })
      );
      db.auditLog = Array.from({ length: 2000 }, (_, i) => ({
        id: `aud-${i}`,
        timestamp: new Date(Date.now() - i * 1000).toISOString(),
        actorUserId: 'usr-admin',
        actorName: 'Admin',
        actorRole: 'Administrator',
        action: 'SCAN_COMPLETED',
        targetType: 'Asset',
        targetId: `asset-${i % assetCount}`,
        targetLabel: `WIN-NODE-${String(i % assetCount).padStart(4, '0')}`,
        previousValue: 'old',
        newValue: 'new',
        reason: 'Stress test event',
        correlationId: `corr-${i}`,
      }));

      const fullStart = Date.now();
      saveTenantToSqlite(dataDir, 't-fleet', db);
      const fullMs = Date.now() - fullStart;
      assert.ok(fullMs < 15_000, `Expected full fleet save < 15s, took ${fullMs}ms`);

      // Modify only a single asset and perform 5 rapid sequential saves
      for (let round = 0; round < 5; round++) {
        db.assets[0] = { ...db.assets[0], site: `HQ-Round-${round}` };
        saveTenantToSqlite(dataDir, 't-fleet', db);
      }

      // Close, checkpoint WAL, reopen fresh, and verify exact fidelity + integrity
      closeSqlite();
      const integrity = verifySqliteIntegrity(dataDir);
      assert.equal(integrity.ok, true, `SQLite quick_check failed: ${integrity.details.join(', ')}`);

      const reloaded = loadTenantFromSqlite(dataDir, 't-fleet');
      assert.ok(reloaded);
      assert.equal(reloaded.assets.length, assetCount);
      assert.equal(reloaded.assets[0]?.site, 'HQ-Round-4');
      assert.equal(reloaded.installedSoftware.length, assetCount * 10);
      assert.equal(reloaded.updates.length, updatesCount);
      assert.equal(reloaded.assetUpdates.length, 2000);
      assert.equal(reloaded.auditLog.length, 2000);
    } finally {
      closeSqlite();
      if (prevSqliteFile === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqliteFile;
    }
  });

  it('isolates interleaved multi-tenant saves and deletes a tenant cleanly', () => {
    const dataDir = createTempDir('pp-stress-tenants-');
    const prevSqliteFile = process.env.PATCHPILOT_SQLITE_FILE;
    delete process.env.PATCHPILOT_SQLITE_FILE;

    try {
      const dbA = createLiveDatabase();
      const dbB = createLiveDatabase();
      dbA.settings.orgName = 'Alpha Corp';
      dbB.settings.orgName = 'Beta Corp';
      dbA.assets = [makeAsset({ id: 'shared-id', hostname: 'ALPHA-01' })];
      dbB.assets = [makeAsset({ id: 'shared-id', hostname: 'BETA-01' })];

      saveTenantToSqlite(dataDir, 't-alpha', dbA);
      saveTenantToSqlite(dataDir, 't-beta', dbB);

      deleteTenantFromSqlite(dataDir, 't-alpha');

      assert.equal(loadTenantFromSqlite(dataDir, 't-alpha'), null);
      const beta = loadTenantFromSqlite(dataDir, 't-beta');
      assert.ok(beta);
      assert.equal(beta.settings.orgName, 'Beta Corp');
      assert.equal(beta.assets[0]?.hostname, 'BETA-01');

      // Re-saving t-alpha after deletion must write fresh rows even though hash cache was cleared
      saveTenantToSqlite(dataDir, 't-alpha', dbA);
      const alphaAgain = loadTenantFromSqlite(dataDir, 't-alpha');
      assert.ok(alphaAgain);
      assert.equal(alphaAgain.assets[0]?.hostname, 'ALPHA-01');
    } finally {
      closeSqlite();
      if (prevSqliteFile === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqliteFile;
    }
  });

  it('throws a contextual error identifying table and row when JSON is corrupt', () => {
    const dataDir = createTempDir('pp-corrupt-json-');
    const prevSqliteFile = process.env.PATCHPILOT_SQLITE_FILE;
    delete process.env.PATCHPILOT_SQLITE_FILE;

    try {
      const db = createLiveDatabase();
      db.assets = [makeAsset({ id: 'asset-bad-json', hostname: 'BROKEN-PC' })];
      saveTenantToSqlite(dataDir, 't-bad', db);
      closeSqlite();

      const rawDb = new DatabaseSync(getSqliteDatabasePath(dataDir));
      rawDb
        .prepare('UPDATE assets SET data_json = ? WHERE tenant_id = ? AND id = ?')
        .run('{not-valid-json', 't-bad', 'asset-bad-json');
      rawDb.close();

      assert.throws(
        () => loadTenantFromSqlite(dataDir, 't-bad'),
        /Corrupt JSON in SQLite assets\[t-bad:asset-bad-json\]\.data_json/
      );
    } finally {
      closeSqlite();
      if (prevSqliteFile === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqliteFile;
    }
  });

  it('caps audit log growth at 5,000 newest events in appendAudit', () => {
    const db = createLiveDatabase();
    const actor = { id: 'usr-1', name: 'Admin', role: 'Administrator' as const };
    for (let i = 0; i < 5150; i++) {
      appendAudit(db, actor, 'TEST_EVT', 'Asset', `a-${i}`, `HOST-${i}`, '', `${i}`, 'cap check');
    }
    assert.equal(db.auditLog.length, 5000);
    assert.equal(db.auditLog[0]?.targetId, 'a-5149');
    assert.equal(db.auditLog[db.auditLog.length - 1]?.targetId, 'a-150');
  });

  it('backs up corrupt vault/key files and refuses to silently overwrite keys when vault exists', () => {
    const dataDir = createTempDir('pp-vault-corrupt-');
    const keysFile = path.join(dataDir, '.patchpilot-keys.json');
    const vaultFile = path.join(dataDir, 'vault-store.json');

    fs.writeFileSync(keysFile, '{corrupt-keys', 'utf8');
    fs.writeFileSync(
      vaultFile,
      JSON.stringify({ 'cred-1': { encryptedPayload: 'abc', iv: 'def', tag: 'ghi', tenantId: 't-1', keyVersion: 1, updatedAt: new Date().toISOString() } }),
      'utf8'
    );

    const keyCheck = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import { getVaultDiagnostics } from './server/security/vault.ts';
        const diag = getVaultDiagnostics();
        assert.equal(diag.persistentKeysActive, false);
        assert.ok(diag.keyLoadError && diag.keyLoadError.length > 0);
        assert.equal(fs.readFileSync(process.env.PATCHPILOT_KEYS_FILE, 'utf8'), '{corrupt-keys');
        console.log('OK_KEYS_GUARDED');
      `,
      {
        PATCHPILOT_DATA_DIR: dataDir,
        PATCHPILOT_KEYS_FILE: keysFile,
        PATCHPILOT_VAULT_KEY: undefined,
        PATCHPILOT_SQLITE_FILE: undefined,
      }
    );
    assert.equal(keyCheck.status, 0, keyCheck.stderr || keyCheck.stdout);
    assert.ok(keyCheck.stdout.includes('OK_KEYS_GUARDED'));
    const backupFiles = fs.readdirSync(dataDir).filter((f) => f.includes('.patchpilot-keys.json.corrupt.'));
    assert.equal(backupFiles.length, 1);

    // Separate temp dir for corrupt vault-store.json recovery
    const vaultDir = createTempDir('pp-vault-store-corrupt-');
    const vaultFile2 = path.join(vaultDir, 'vault-store.json');
    fs.writeFileSync(vaultFile2, '[not-an-object', 'utf8');

    const vaultCheck = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import { getVaultDiagnostics, storeVaultSecret, getVaultSecret } from './server/security/vault.ts';
        const diag = getVaultDiagnostics();
        assert.ok(diag.vaultLoadError && diag.vaultLoadError.length > 0);
        storeVaultSecret('recovered-key', 's3cr3t-value', 'tenant-default');
        assert.equal(getVaultSecret('recovered-key', 'tenant-default'), 's3cr3t-value');
        console.log('OK_VAULT_RECOVERED');
      `,
      {
        PATCHPILOT_DATA_DIR: vaultDir,
        PATCHPILOT_KEYS_FILE: undefined,
        PATCHPILOT_SQLITE_FILE: undefined,
      }
    );
    assert.equal(vaultCheck.status, 0, vaultCheck.stderr || vaultCheck.stdout);
    assert.ok(vaultCheck.stdout.includes('OK_VAULT_RECOVERED'));
    const vaultBackups = fs.readdirSync(vaultDir).filter((f) => f.includes('vault-store.json.corrupt.'));
    assert.equal(vaultBackups.length, 1);
  });

  it('rolls back in-memory platform mutations when SQLite refuses a commit', () => {
    const dataDir = createTempDir('pp-rollback-');
    const res = runIsolatedNodeScript(
      `
        import assert from 'node:assert/strict';
        import { DatabaseSync } from 'node:sqlite';
        import {
          closeStorage,
          getPlatformState,
          isSessionJtiRevoked,
          registerConnectorInPlatform,
          revokeSessionJti,
          verifyConnectorRegistration,
        } from './server/storage.ts';
        import { getSqliteDatabasePath } from './server/storage/sqliteDb.ts';

        // Initialize schema & baseline platform state
        getPlatformState();
        closeStorage();

        // Inject SQLite ABORT triggers to simulate a disk/constraint failure on commit
        const dbPath = getSqliteDatabasePath(process.env.PATCHPILOT_DATA_DIR);
        const raw = new DatabaseSync(dbPath);
        raw.exec("CREATE TRIGGER fail_revoked BEFORE INSERT ON revoked_sessions BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
        raw.exec("CREATE TRIGGER fail_conn BEFORE INSERT ON connector_registry BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
        raw.close();

        assert.throws(() => revokeSessionJti('jti-should-rollback', Date.now() + 60_000), /Storage persistence error/);
        assert.equal(isSessionJtiRevoked('jti-should-rollback'), false);

        assert.throws(() => registerConnectorInPlatform('conn-rollback', 'tenant-default', 'HQ'), /Storage persistence error/);
        assert.equal(verifyConnectorRegistration('conn-rollback', 'tenant-default', 1), false);

        console.log('OK_ROLLBACK');
      `,
      {
        PATCHPILOT_DATA_DIR: dataDir,
        PATCHPILOT_SQLITE_FILE: undefined,
        PATCHPILOT_KEYS_FILE: undefined,
      }
    );
    assert.equal(res.status, 0, res.stderr || res.stdout);
    assert.ok(res.stdout.includes('OK_ROLLBACK'));
  });
});
