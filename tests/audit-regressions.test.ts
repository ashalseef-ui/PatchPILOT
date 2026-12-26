import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { doesAssetMatchAffectedProduct, extractVersionAfterProduct } from '../server/adapters/versions.ts';
import { buildRemoteWindowsDeployPsScript } from '../server/remote-scan/windowsDeploy.ts';
import { buildStandaloneAgentScript } from '../server/services/agentScript.ts';
import { decryptEnvelope, encryptBackupPayload, parseEnvelope } from '../server/services/backup/crypto.ts';
import { buildAutoGroupPreview } from '../src/utils/assetGrouping.ts';
import { makeAsset } from './helpers/testFixtures.ts';



function runIsolated(code: string, env: Record<string, string | undefined>) {
  const merged: Record<string, string | undefined> = { ...process.env, ...env };
  for (const [k, v] of Object.entries(merged)) if (v === undefined) delete merged[k];
  return spawnSync(process.execPath, ['--input-type=module', '-e', code], {
    cwd: process.cwd(),
    env: merged as NodeJS.ProcessEnv,
    encoding: 'utf8',
    timeout: 20000,
  });
}

describe('Audit Regression & Hardening Coverage (P0–P2)', () => {
  it('enforces primary-tenant guard on /admin/sqlite-backup, role guard on /tenant/wizard-progress, and read-only /quarantine access', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-audit-routes-'));
    try {
      const res = runIsolated(
        `
        import assert from 'node:assert/strict';
        import crypto from 'node:crypto';
        import { createApiApp } from './server.ts';
        import { DEFAULT_TENANT_ID, getPlatformState, getTenantDatabase, persistPlatformState, persistTenantDatabase, registerNewTenant, runInTenantContext, setUserCredential } from './server/storage/store.ts';
        import { hashPassword, signSessionToken } from './server/security/vault.ts';

        const p = getPlatformState();
        p.bootstrapClaimed = true;
        const primaryDb = getTenantDatabase(DEFAULT_TENANT_ID);
        const auditor = { id: 'usr-aud-1', name: 'Aud', email: 'aud@primary.local', role: 'Auditor', department: 'Sec', active: true };
        primaryDb.users.push(auditor);
        setUserCredential(DEFAULT_TENANT_ID, auditor, hashPassword('Str0ng!Pass#123'), false);
        const operator = { id: 'usr-op-1', name: 'Op', email: 'op@primary.local', role: 'Operator', department: 'IT', active: true };
        primaryDb.users.push(operator);
        setUserCredential(DEFAULT_TENANT_ID, operator, hashPassword('Str0ng!Pass#123'), false);
        const admin = primaryDb.users.find((u) => u.role === 'Administrator');
        setUserCredential(DEFAULT_TENANT_ID, admin, hashPassword('Str0ng!Pass#123'), false);
        persistTenantDatabase(DEFAULT_TENANT_ID);
        persistPlatformState();

        const secTenant = registerNewTenant({
          name: 'Second Co',
          adminName: 'Sec Admin',
          adminEmail: 'admin@second.local',
          adminPasswordHash: hashPassword('Str0ng!Pass#123'),
        });

        const audTok = signSessionToken({ tenantId: DEFAULT_TENANT_ID, userId: auditor.id, role: auditor.role, name: auditor.name, email: auditor.email, tokenVersion: 1 }).token;
        const opTok = signSessionToken({ tenantId: DEFAULT_TENANT_ID, userId: operator.id, role: operator.role, name: operator.name, email: operator.email, tokenVersion: 1 }).token;
        const secTok = signSessionToken({ tenantId: secTenant.tenant.id, userId: secTenant.adminUser.id, role: 'Administrator', name: secTenant.adminUser.name, email: secTenant.adminUser.email, tokenVersion: 1 }).token;

        const app = createApiApp();
        const server = app.listen(0, '127.0.0.1');
        await new Promise((r) => server.once('listening', r));
        const base = 'http://127.0.0.1:' + server.address().port;
        try {
          // 1. Secondary tenant admin cannot trigger instance-wide SQLite backup
          const bakRes = await fetch(base + '/api/admin/sqlite-backup', { method: 'POST', headers: { Authorization: 'Bearer ' + secTok } });
          assert.equal(bakRes.status, 403);

          // 2. Auditor cannot overwrite wizard progress, Operator can
          const wizDeny = await fetch(base + '/api/tenant/wizard-progress', {
            method: 'PUT',
            headers: { Authorization: 'Bearer ' + audTok, 'Content-Type': 'application/json' },
            body: JSON.stringify({ lastStepId: 'credentials' }),
          });
          assert.equal(wizDeny.status, 403);
          const wizOk = await fetch(base + '/api/tenant/wizard-progress', {
            method: 'PUT',
            headers: { Authorization: 'Bearer ' + opTok, 'Content-Type': 'application/json' },
            body: JSON.stringify({ lastStepId: 'discover' }),
          });
          assert.equal(wizOk.status, 200);

          // 3. Auditor CAN read quarantine, CANNOT delete from quarantine
          const qRead = await fetch(base + '/api/patch-repo/quarantine', { headers: { Authorization: 'Bearer ' + audTok } });
          assert.equal(qRead.status, 200);
          const qDel = await fetch(base + '/api/patch-repo/quarantine/fake-id', { method: 'DELETE', headers: { Authorization: 'Bearer ' + audTok } });
          assert.equal(qDel.status, 403);

          // 4. Invalid/inactive alert IDs rejected cleanly
          const badAlr = await fetch(base + '/api/alerts/bad%20alert!/acknowledge', { method: 'POST', headers: { Authorization: 'Bearer ' + opTok } });
          assert.equal(badAlr.status, 400);
          const missAlr = await fetch(base + '/api/alerts/alr-does-not-exist/acknowledge', { method: 'POST', headers: { Authorization: 'Bearer ' + opTok } });
          assert.equal(missAlr.status, 404);

          console.log('AUDIT_ROUTES_OK');
        } finally {
          await new Promise((r) => server.close(r));
        }
        `,
        {
          NODE_ENV: 'test',
          PATCHPILOT_REQUIRE_AUTH: 'true',
          PATCHPILOT_DATA_DIR: tmpDir,
          PATCHPILOT_SQLITE_FILE: path.join(tmpDir, 'audit.sqlite'),
          PATCHPILOT_KEYS_FILE: path.join(tmpDir, '.keys.json'),
          PATCHPILOT_SESSION_SECRET: crypto.randomBytes(24).toString('hex'),
          PATCHPILOT_CONNECTOR_SECRET: crypto.randomBytes(24).toString('hex'),
          PATCHPILOT_VAULT_KEY: crypto.randomBytes(24).toString('hex'),
        }
      );
      assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
      assert.match(res.stdout, /AUDIT_ROUTES_OK/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects short env secrets, guards env-pinned key restores, and preserves corrupt backup configs', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-audit-vault-'));
    try {
      // Short env secret fails fast instead of silently generating disk keys
      const shortRes = runIsolated(
        `import './server/security/vault.ts';`,
        {
          NODE_ENV: 'production',
          PATCHPILOT_DATA_DIR: tmpDir,
          PATCHPILOT_SQLITE_FILE: path.join(tmpDir, 'v.sqlite'),
          PATCHPILOT_KEYS_FILE: path.join(tmpDir, '.k.json'),
          PATCHPILOT_VAULT_KEY: 'too-short-secret',
        }
      );
      assert.notEqual(shortRes.status, 0);
      assert.match(shortRes.stderr, /PATCHPILOT_VAULT_KEY must be at least 32/);

      // Env-pinned key conflict throws cleanly
      const conflictRes = runIsolated(
        `
        import assert from 'node:assert/strict';
        import crypto from 'node:crypto';
        import { restoreMasterKeyBundle } from './server/security/vault.ts';
        assert.throws(() => restoreMasterKeyBundle({
          sessionSecret: crypto.randomBytes(24).toString('hex'),
          connectorSecret: crypto.randomBytes(24).toString('hex'),
          vaultKey: crypto.randomBytes(24).toString('hex'),
          createdAt: new Date().toISOString(),
        }), /differing environment variable/);
        console.log('CONFLICT_GUARD_OK');
        `,
        {
          NODE_ENV: 'test',
          PATCHPILOT_DATA_DIR: tmpDir,
          PATCHPILOT_SQLITE_FILE: path.join(tmpDir, 'v2.sqlite'),
          PATCHPILOT_KEYS_FILE: path.join(tmpDir, '.k2.json'),
          PATCHPILOT_VAULT_KEY: crypto.randomBytes(24).toString('hex'),
        }
      );
      assert.equal(conflictRes.status, 0, `${conflictRes.stdout}\n${conflictRes.stderr}`);
      assert.match(conflictRes.stdout, /CONFLICT_GUARD_OK/);

      // Corrupt backup config preserved and surfaced as failed
      const cfgDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-audit-cfg-'));
      fs.writeFileSync(path.join(cfgDir, '.patchpilot-backup-config.json'), '{not-valid-json', 'utf8');
      const cfgRes = runIsolated(
        `
        import assert from 'node:assert/strict';
        import fs from 'node:fs';
        import path from 'node:path';
        import { readBackupConfig } from './server/services/backup/config.ts';
        const cfg = readBackupConfig();
        assert.equal(cfg.lastStatus, 'failed');
        assert.match(cfg.lastError || '', /corrupt/i);
        const files = fs.readdirSync(process.env.PATCHPILOT_DATA_DIR);
        assert.ok(files.some((f) => f.includes('.corrupt.') && f.endsWith('.bak')));
        console.log('CORRUPT_CFG_OK');
        `,
        {
          PATCHPILOT_DATA_DIR: cfgDir,
          PATCHPILOT_SQLITE_FILE: path.join(cfgDir, 'c.sqlite'),
          PATCHPILOT_KEYS_FILE: path.join(cfgDir, '.ck.json'),
        }
      );
      assert.equal(cfgRes.status, 0, `${cfgRes.stdout}\n${cfgRes.stderr}`);
      assert.match(cfgRes.stdout, /CORRUPT_CFG_OK/);
      fs.rmSync(cfgDir, { recursive: true, force: true });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects disallowed msiexec args, inactive reset-password users, unapproved Operator reboots, oversized connector summaries, and partial SSO mutation', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-audit-api-'));
    try {
      const res = runIsolated(
        `
        import assert from 'node:assert/strict';
        import crypto from 'node:crypto';
        import { createApiApp } from './server.ts';
        import { DEFAULT_TENANT_ID, getPlatformState, getTenantDatabase, persistPlatformState, persistTenantDatabase, setUserCredential } from './server/storage/store.ts';
        import { deriveConnectorHmacKey, hashOpaqueToken, hashPassword, issueConnectorToken, signSessionToken } from './server/security/vault.ts';

        const p = getPlatformState();
        p.bootstrapClaimed = true;
        const db = getTenantDatabase(DEFAULT_TENANT_ID);
        db.settings.requireRebootApproval = true;
        const admin = db.users.find((u) => u.role === 'Administrator');
        const op = { id: 'usr-op-2', name: 'Op2', email: 'op2@test.local', role: 'Operator', department: 'IT', active: true };
        const disabled = { id: 'usr-dis-1', name: 'Dis', email: 'dis@test.local', role: 'Operator', department: 'IT', active: false };
        db.users.push(op, disabled);
        setUserCredential(DEFAULT_TENANT_ID, admin, hashPassword('Str0ng!Pass#123'), false);
        setUserCredential(DEFAULT_TENANT_ID, op, hashPassword('Str0ng!Pass#123'), false);
        const disCred = setUserCredential(DEFAULT_TENANT_ID, disabled, hashPassword('Str0ng!Pass#123'), false);
        const resetTok = 'reset-tok-test-123456';
        disCred.resetTokenHash = hashOpaqueToken(resetTok);
        disCred.resetTokenExpiresAt = new Date(Date.now() + 3600_000).toISOString();
        db.assets.push({ id: 'ast-msi-1', hostname: 'WIN-MSI-1', ipAddresses: ['10.0.0.10'], macAddress: '00:11:22:33:44:55', assetType: 'Windows Server', site: 'HQ', department: 'IT', owner: 'Ops', criticality: 'Medium', manufacturer: 'Dell', model: 'R640', osOrFirmwareVersion: 'Windows Server 2022', connectionMethod: 'AD / WinRM', status: 'Online', lastSeen: new Date().toISOString(), tags: [], groupTag: '' });
        db.deployments.push({ id: 'dep-reb-1', name: 'Test Dep', updateId: 'upd-1', updateExternalId: 'KB5001', status: 'Partially Completed', createdAt: new Date().toISOString(), createdBy: 'Admin', riskLevel: 'Medium', rollbackAvailable: false, approvedBy: null, maintenanceWindowId: null, outsideWindowOverride: false, overrideReason: null, targetAssetIds: ['ast-msi-1'], rebootRequired: true });
        db.connectors.push({ id: 'conn-sum-1', name: 'C1', site: 'HQ', version: '1.0.0', status: 'Online', lastHeartbeat: new Date().toISOString(), capabilities: [], allowedCidrs: ['10.0.0.0/8'], tokenVersion: 1 });
        p.connectorRegistry['conn-sum-1'] = { tenantId: DEFAULT_TENANT_ID, tokenVersion: 1, site: 'HQ' };
        db.jobs.push({ id: 'job-sum-1', jobType: 'Uninstall', connectorId: 'conn-sum-1', state: 'Queued', createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(), targetAssetIds: ['ast-msi-1'], summary: 'Queued' });
        persistTenantDatabase(DEFAULT_TENANT_ID);
        persistPlatformState();

        const adminTok = signSessionToken({ tenantId: DEFAULT_TENANT_ID, userId: admin.id, role: 'Administrator', name: admin.name, email: admin.email, tokenVersion: 1 }).token;
        const opTok = signSessionToken({ tenantId: DEFAULT_TENANT_ID, userId: op.id, role: 'Operator', name: op.name, email: op.email, tokenVersion: 1 }).token;
        const connTok = issueConnectorToken('conn-sum-1', 'HQ', 60, DEFAULT_TENANT_ID, 1).token;

        const app = createApiApp();
        const server = app.listen(0, '127.0.0.1');
        await new Promise((r) => server.once('listening', r));
        const base = 'http://127.0.0.1:' + server.address().port;
        try {
          // 1. Disallowed MSI args rejected
          const msiBad = await fetch(base + '/api/assets/ast-msi-1/install-msi', {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + adminTok, 'Content-Type': 'application/json' },
            body: JSON.stringify({ filename: 'agent.msi', contentBase64: Buffer.from('test').toString('base64'), additionalArgs: 'TRANSFORMS=evil.mst' }),
          });
          assert.equal(msiBad.status, 400);
          const msiForce = await fetch(base + '/api/assets/ast-msi-1/install-msi', {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + adminTok, 'Content-Type': 'application/json' },
            body: JSON.stringify({ filename: 'agent.msi', contentBase64: Buffer.from('test').toString('base64'), additionalArgs: 'REBOOT=Force' }),
          });
          assert.equal(msiForce.status, 400);

          // 2. Inactive user cannot complete password reset
          const rst = await fetch(base + '/api/auth/reset-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email: 'dis@test.local', resetToken: resetTok, newPassword: 'NewStr0ng!Password' }),
          });
          assert.equal(rst.status, 400);

          // 3. Operator cannot self-approve reboot wave via approvedReboot boolean
          const rebDeny = await fetch(base + '/api/deployments/dep-reb-1/reboot-orchestrate', {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + opTok, 'Content-Type': 'application/json' },
            body: JSON.stringify({ strategy: 'Immediate', approvedReboot: true }),
          });
          assert.equal(rebDeny.status, 403);

          // 4. Oversized connector summary rejected before HMAC check
          const longRes = await fetch(base + '/api/connector/jobs/job-sum-1/result', {
            method: 'POST',
            headers: { 'X-Connector-Token': connTok, 'Content-Type': 'application/json' },
            body: JSON.stringify({ status: 'Completed', completedAt: new Date().toISOString(), summary: 'x'.repeat(2005), signature: 'a'.repeat(64) }),
          });
          assert.equal(longRes.status, 400);

          // 5. Partial mutation prevented on PUT /tenant/sso
          const ssoBefore = (await (await fetch(base + '/api/tenant/sso', { headers: { Authorization: 'Bearer ' + adminTok } })).json()).ssoConfig;
          const ssoBad = await fetch(base + '/api/tenant/sso', {
            method: 'PUT',
            headers: { Authorization: 'Bearer ' + adminTok, 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: true, clientId: 'should-not-persist', defaultRole: 'SuperFakeRole' }),
          });
          assert.equal(ssoBad.status, 400);
          const ssoAfter = (await (await fetch(base + '/api/tenant/sso', { headers: { Authorization: 'Bearer ' + adminTok } })).json()).ssoConfig;
          assert.equal(ssoAfter.clientId, ssoBefore.clientId);
          assert.equal(ssoAfter.enabled, ssoBefore.enabled);

          console.log('AUDIT_API_OK');
        } finally {
          await new Promise((r) => server.close(r));
        }
        `,
        {
          NODE_ENV: 'test',
          PATCHPILOT_REQUIRE_AUTH: 'true',
          PATCHPILOT_DATA_DIR: tmpDir,
          PATCHPILOT_SQLITE_FILE: path.join(tmpDir, 'api.sqlite'),
          PATCHPILOT_KEYS_FILE: path.join(tmpDir, '.ak.json'),
          PATCHPILOT_SESSION_SECRET: crypto.randomBytes(24).toString('hex'),
          PATCHPILOT_CONNECTOR_SECRET: crypto.randomBytes(24).toString('hex'),
          PATCHPILOT_VAULT_KEY: crypto.randomBytes(24).toString('hex'),
        }
      );
      assert.equal(res.status, 0, `${res.stdout}\n${res.stderr}`);
      assert.match(res.stdout, /AUDIT_API_OK/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('hardens agentScript, windowsDeploy WUA timeout buffer, assetGrouping regex guard, versions matching, and backupCrypto tamper check', () => {
    // agentScript checks
    const agent = buildStandaloneAgentScript();
    assert.match(agent, /Refusing to send connector credentials over plaintext HTTP/);
    assert.match(agent, /Passing --token or --signing-key via CLI arguments/);
    assert.match(agent, /if \(err\)/);
    assert.match(agent, /clearInterval\(timer\)/);

    // windowsDeploy WUA timeout buffer (< 300s WinRM OperationTimeout)
    const ps = buildRemoteWindowsDeployPsScript();
    assert.match(ps, /for\(\$i=0;\$i -lt 120;\$i\+\+\)/);

    // assetGrouping nested quantifier ReDoS guard
    const assets = [makeAsset({ id: 'a1', hostname: 'aaaaaaaaaaaaaaaaaaaa!' })];
    const dangerous = buildAutoGroupPreview({
      assets,
      strategy: 'customRule',
      onlyUngrouped: false,
      customField: 'hostname',
      customOp: 'regex',
      customPattern: '(a+)+$',
      customGroupName: 'ReDoS',
    });
    assert.equal(dangerous.length, 0);

    // versions matching
    const winAsset = makeAsset({ id: 'a2', hostname: 'WIN-11-1', osOrFirmwareVersion: 'Microsoft Windows 11 Pro 23H2 (Build 10.0.22631.4317)' });
    assert.equal(doesAssetMatchAffectedProduct(winAsset, 'Windows 11 Version 23H2'), true);
    assert.equal(extractVersionAfterProduct(winAsset.osOrFirmwareVersion, 'Windows 11'), '10.0.22631.4317');

    // backupCrypto round-trip + tamper rejection
    const rawSqlite = Buffer.from('sqlite');
    const { content } = encryptBackupPayload(
      {
        manifest: {
          formatVersion: 1,
          appVersion: '1.0.0',
          createdAt: new Date().toISOString(),
          reason: 'manual',
          dbSha256: crypto.createHash('sha256').update(rawSqlite).digest('hex'),
          sqliteBytes: rawSqlite.byteLength,
          counts: {
            tenants: 1,
            assets: 0,
            software: 0,
            updates: 0,
            deployments: 0,
            credentials: 0,
            users: 1,
            auditEvents: 0,
            vaultEntries: 0,
          },
          excludedPatchBinaries: 0,
        },
        sqliteBase64: Buffer.from('sqlite').toString('base64'),
        keys: null,
      },
      'CorrectHorseBatteryStaple!',
      { createdAt: new Date().toISOString(), reason: 'manual', includesKeys: false }
    );
    const env = parseEnvelope(content);
    const dec = decryptEnvelope(env, 'CorrectHorseBatteryStaple!');
    assert.equal(dec.sqliteBase64, Buffer.from('sqlite').toString('base64'));
    assert.throws(() => decryptEnvelope(env, 'WrongPassphrase!'));
  });
});
