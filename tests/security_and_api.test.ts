import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import type http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-sec-test-'));
const savedEnv = {
  PATCHPILOT_DATA_DIR: process.env.PATCHPILOT_DATA_DIR,
  PATCHPILOT_KEYS_FILE: process.env.PATCHPILOT_KEYS_FILE,
  PATCHPILOT_REQUIRE_AUTH: process.env.PATCHPILOT_REQUIRE_AUTH,
  PATCHPILOT_ADMIN_PASSCODE: process.env.PATCHPILOT_ADMIN_PASSCODE,
  PATCHPILOT_ALLOW_SIGNUP: process.env.PATCHPILOT_ALLOW_SIGNUP,
  NODE_ENV: process.env.NODE_ENV,
};

process.env.PATCHPILOT_DATA_DIR = path.join(tmpRoot, 'data');
process.env.PATCHPILOT_KEYS_FILE = path.join(tmpRoot, 'keys', '.patchpilot-keys.json');
delete process.env.PATCHPILOT_REQUIRE_AUTH;
delete process.env.PATCHPILOT_ADMIN_PASSCODE;
process.env.PATCHPILOT_ALLOW_SIGNUP = 'true';
process.env.NODE_ENV = 'test';

let server: http.Server;
let baseUrl = '';
let tenantAToken = '';
let tenantAId = '';
let tenantBToken = '';
let tenantBId = '';

// Dynamically loaded after isolated env setup so storage.ts & vault.ts bind to tmpRoot
let storageMod: typeof import('../server/storage.ts');
let vaultMod: typeof import('../server/vault.ts');
let middlewareMod: typeof import('../server/middleware.ts');
let patchRepoMod: typeof import('../server/patchRepo.ts');
let ssoMod: typeof import('../server/sso.ts');
let workspaceMod: typeof import('../server/routes/workspace.ts');
let contextMod: typeof import('../server/engine/context.ts');

before(async () => {
  storageMod = await import('../server/storage.ts');
  vaultMod = await import('../server/vault.ts');
  middlewareMod = await import('../server/middleware.ts');
  patchRepoMod = await import('../server/patchRepo.ts');
  ssoMod = await import('../server/sso.ts');
  workspaceMod = await import('../server/routes/workspace.ts');
  contextMod = await import('../server/engine/context.ts');
  const { createApiApp } = await import('../server.ts');

  const app = createApiApp();
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  if (server) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
  const createdDirsToClean = [
    tenantBId ? path.resolve(process.cwd(), 'patch-repository', tenantBId) : null,
  ].filter((p): p is string => Boolean(p));
  for (const dir of createdDirsToClean) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });

  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

describe('Security, Auth, Tenant Isolation, and HTTP APIs', () => {
  it('opens directly to the dashboard by default and enforces auth when PATCHPILOT_REQUIRE_AUTH=true', async () => {
    delete process.env.PATCHPILOT_REQUIRE_AUTH;
    assert.equal(middlewareMod.isAuthBypassed(), true);

    const openStatusRes = await fetch(`${baseUrl}/api/auth/status`);
    assert.equal(openStatusRes.status, 200);
    const openStatusJson = (await openStatusRes.json()) as {
      authDisabled: boolean;
      needsBootstrap: boolean;
    };
    assert.equal(openStatusJson.authDisabled, true);
    assert.equal(openStatusJson.needsBootstrap, false);

    const openWs = await fetch(`${baseUrl}/api/workspace`);
    assert.equal(openWs.status, 200);

    process.env.PATCHPILOT_REQUIRE_AUTH = 'true';
    assert.equal(middlewareMod.isAuthBypassed(), false);

    const statusRes = await fetch(`${baseUrl}/api/auth/status`);
    assert.equal(statusRes.status, 200);
    const statusJson = (await statusRes.json()) as {
      authDisabled: boolean;
      needsBootstrap: boolean;
    };
    assert.equal(statusJson.authDisabled, false);
    assert.equal(statusJson.needsBootstrap, true);

    const wsUnauth = await fetch(`${baseUrl}/api/workspace`);
    assert.equal(wsUnauth.status, 401);
  });

  it('completes one-time bootstrap, blocks repeat bootstrap, and signs up isolated second tenant', async () => {
    const bootRes = await fetch(`${baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        orgName: 'Alpha Security Corp',
        name: 'Alice Admin',
        email: 'alice@alphasec.test',
        password: 'StrongPassword#2026',
      }),
    });
    assert.equal(bootRes.status, 201);
    const bootJson = (await bootRes.json()) as {
      token: string;
      tenant: { id: string };
      user: { role: string };
    };
    assert.ok(bootJson.token);
    assert.equal(bootJson.user.role, 'Administrator');
    tenantAToken = bootJson.token;
    tenantAId = bootJson.tenant.id;

    // Second bootstrap attempt must fail cleanly
    const secondBoot = await fetch(`${baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        orgName: 'Hijack Corp',
        name: 'Mallory',
        email: 'mallory@evil.test',
        password: 'AnotherPassword#2026',
      }),
    });
    assert.equal(secondBoot.status, 409);

    // Self-service signup for Tenant B
    const signupRes = await fetch(`${baseUrl}/api/auth/signup-tenant`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        orgName: 'Beta Cloud Inc',
        name: 'Bob Admin',
        email: 'bob@betacloud.test',
        password: 'BetaPassword#2026',
      }),
    });
    assert.equal(signupRes.status, 201);
    const signupJson = (await signupRes.json()) as {
      token: string;
      tenant: { id: string };
    };
    tenantBToken = signupJson.token;
    tenantBId = signupJson.tenant.id;
    assert.notEqual(tenantAId, tenantBId);
  });

  it('confines patch repository directories per tenant and serves verified artifacts safely', async () => {
    // Configure Tenant A to an isolated directory inside tmpRoot
    const tenantARepo = path.join(tmpRoot, 'tenant-a-repo');
    const cfgRes = await fetch(`${baseUrl}/api/patch-repo/config`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        localPatchRepoPath: tenantARepo,
        requireStagedPackageChecksum: true,
      }),
    });
    assert.equal(cfgRes.status, 200);

    // Block internal workspace dirs like DATA_DIR, .git, and node_modules
    assert.throws(() => patchRepoMod.resolvePatchRepoDir(process.env.PATCHPILOT_DATA_DIR!));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('./.git'));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('./node_modules'));

    // Non-default tenant confinement: default path resolves under patch-repository/<tenantBId>,
    // while absolute/traversal paths escape attempts throw
    const tenantBDefault = patchRepoMod.resolvePatchRepoDir('./patch-repository', tenantBId);
    assert.equal(
      tenantBDefault,
      path.resolve(process.cwd(), 'patch-repository', tenantBId)
    );
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('/srv/shared', tenantBId));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('../tenant-default', tenantBId));
    assert.throws(() =>
      patchRepoMod.resolvePatchRepoDir(`./patch-repository/${tenantBId}`, tenantAId)
    );

    // Enable writable mode on Tenant A so stage-file succeeds
    const settingsRes = await fetch(`${baseUrl}/api/settings`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ readOnlyMode: false }),
    });
    assert.equal(settingsRes.status, 200);

    const samplePayload = Buffer.from('verified-patch-binary-content-123456');
    const stageRes = await fetch(`${baseUrl}/api/patch-repo/stage-file`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        filename: 'security-fix-1.0.deb',
        contentBase64: samplePayload.toString('base64'),
      }),
    });
    assert.equal(stageRes.status, 201);
    const stageJson = (await stageRes.json()) as {
      staged: { filename: string; sha256: string };
    };

    // Unauthenticated download must be rejected
    const unauthDownload = await fetch(`${baseUrl}/api/patch-repo/files/security-fix-1.0.deb`);
    assert.equal(unauthDownload.status, 401);

    // Tenant B token cannot read Tenant A's artifact
    const crossTenantDownload = await fetch(
      `${baseUrl}/api/patch-repo/files/security-fix-1.0.deb`,
      { headers: { Authorization: `Bearer ${tenantBToken}` } }
    );
    assert.equal(crossTenantDownload.status, 404);

    // Tenant A download returns artifact with strict download security headers + SHA-256
    const okDownload = await fetch(`${baseUrl}/api/patch-repo/files/security-fix-1.0.deb`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(okDownload.status, 200);
    assert.equal(okDownload.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(okDownload.headers.get('x-patch-sha256'), stageJson.staged.sha256);
    assert.match(okDownload.headers.get('content-disposition') || '', /^attachment; filename="/);
    const downloadedBuf = Buffer.from(await okDownload.arrayBuffer());
    assert.deepEqual(downloadedBuf, samplePayload);
  });

  it('uses dedicated derived HMAC key (not raw connector bearer token) for connector job results', async () => {
    const regRes = await fetch(`${baseUrl}/api/connectors`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ name: 'Site A Collector', site: 'HQ' }),
    });
    assert.equal(regRes.status, 201);
    const regJson = (await regRes.json()) as {
      connector: { id: string };
      token: string;
      payloadSigningKey: string;
    };
    assert.ok(regJson.token.startsWith('ppc_'));
    assert.match(regJson.payloadSigningKey, /^[a-f0-9]{64}$/);
    assert.notEqual(regJson.payloadSigningKey, regJson.token);

    const jobId = 'job-hmac-test-1';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      db.jobs.unshift({
        id: jobId,
        deploymentId: null,
        connectorId: regJson.connector.id,
        jobType: 'Discovery',
        state: 'Queued',
        idempotencyKey: 'idem-hmac-1',
        attempts: 1,
        maxRetries: 3,
        timeoutSeconds: 300,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });
      contextMod.persistDatabase();
    });

    const completedAt = new Date().toISOString();
    const summary = 'Inventory check completed safely';
    const canonical = JSON.stringify({
      jobId,
      connectorId: regJson.connector.id,
      status: 'Completed',
      completedAt,
      summary,
    });

    // Attempt signed with raw bearer token MUST be rejected
    const badSig = crypto.createHmac('sha256', regJson.token).update(canonical).digest('hex');
    const badRes = await fetch(`${baseUrl}/api/connector/jobs/${jobId}/result`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Connector-Token': regJson.token,
        'X-Connector-Id': regJson.connector.id,
      },
      body: JSON.stringify({ status: 'Completed', completedAt, summary, signature: badSig }),
    });
    assert.equal(badRes.status, 401);

    // Stale replay timestamp (>24h old) MUST be rejected even with valid signing key
    const staleAt = new Date(Date.now() - 25 * 60 * 60_000).toISOString();
    const staleCanonical = JSON.stringify({
      jobId,
      connectorId: regJson.connector.id,
      status: 'Completed',
      completedAt: staleAt,
      summary,
    });
    const staleSig = crypto
      .createHmac('sha256', regJson.payloadSigningKey)
      .update(staleCanonical)
      .digest('hex');
    const staleRes = await fetch(`${baseUrl}/api/connector/jobs/${jobId}/result`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Connector-Token': regJson.token,
        'X-Connector-Id': regJson.connector.id,
      },
      body: JSON.stringify({
        status: 'Completed',
        completedAt: staleAt,
        summary,
        signature: staleSig,
      }),
    });
    assert.equal(staleRes.status, 400);

    // Properly keyed signature MUST succeed
    const goodSig = crypto
      .createHmac('sha256', regJson.payloadSigningKey)
      .update(canonical)
      .digest('hex');
    const goodRes = await fetch(`${baseUrl}/api/connector/jobs/${jobId}/result`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Connector-Token': regJson.token,
        'X-Connector-Id': regJson.connector.id,
      },
      body: JSON.stringify({ status: 'Completed', completedAt, summary, signature: goodSig }),
    });
    assert.equal(goodRes.status, 200);
  });

  it('enforces scoped route body size limits', async () => {
    // 2.5 MB JSON to standard route should be rejected with 413
    const oversizedPayload = JSON.stringify({ orgName: 'x'.repeat(2_500_000) });
    const stdRes = await fetch(`${baseUrl}/api/settings`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: oversizedPayload,
    });
    assert.equal(stdRes.status, 413);

    // /api/patch-repo/stage-file allows >2 MB JSON bodies while enforcing base64 byte cap
    const largeStageRes = await fetch(`${baseUrl}/api/patch-repo/stage-file`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        filename: 'chunked-test.bin',
        contentBase64: Buffer.alloc(2_200_000, 65).toString('base64'),
      }),
    });
    assert.equal(largeStageRes.status, 201);
  });

  it('verifies vault encryption tenant isolation, async chunked SHA-256 caching, URL validation, and audit filtering', async () => {
    // Vault encryption & tenant AAD isolation
    const pwHash = vaultMod.hashPassword('SecretPassphrase#99');
    assert.equal(vaultMod.verifyPassword('SecretPassphrase#99', pwHash), true);
    assert.equal(vaultMod.verifyPassword('wrong-password', pwHash), false);

    vaultMod.storeVaultSecret('vk-test-1', 'ad-bind-secret-value', tenantAId);
    assert.equal(vaultMod.getVaultSecret('vk-test-1', tenantAId), 'ad-bind-secret-value');
    assert.equal(vaultMod.getVaultSecret('vk-test-1', tenantBId), null);

    // Async streaming SHA-256 matches sync chunked SHA-256 across >64 KB boundaries
    const bigFile = path.join(tmpRoot, 'multi-chunk-patch.bin');
    fs.writeFileSync(bigFile, crypto.randomBytes(150 * 1024));
    const syncHash = patchRepoMod.computeFileSha256(bigFile);
    const asyncHash = await patchRepoMod.computeFileSha256Async(bigFile);
    assert.equal(asyncHash, syncHash);

    // SSRF / URL validation
    for (const badUrl of [
      'http://example.com/patch.bin',
      'https://user:pass@example.com/patch.bin',
      'https://169.254.169.254/latest/meta-data/',
      'https://127.0.0.1/admin',
      'https://10.20.30.40/secret',
      'https://[::1]/local',
      'https://localhost/test',
    ]) {
      await assert.rejects(() => ssoMod.validateAndResolveSafeHttpsUrl(badUrl, 'Test URL'));
    }

    // Shared audit log filtering helper
    const filtered = workspaceMod.filterAuditEvents(
      [
        {
          id: 'ev-1',
          timestamp: '2026-06-10T10:00:00.000Z',
          actorUserId: 'u-1',
          actorName: 'Alice Admin',
          actorRole: 'Administrator',
          action: 'PATCH_REPO_SCANNED',
          targetType: 'PatchRepository',
          targetId: 'repo',
          targetLabel: 'Central Repo',
          previousValue: '',
          newValue: '2 files',
          reason: 'Routine check',
          correlationId: 'corr-111',
        },
        {
          id: 'ev-2',
          timestamp: '2026-06-01T10:00:00.000Z',
          actorUserId: 'u-2',
          actorName: 'Bob Operator',
          actorRole: 'Operator',
          action: 'DEPLOYMENT_CREATED',
          targetType: 'Deployment',
          targetId: 'dep-1',
          targetLabel: 'Rollout',
          previousValue: '',
          newValue: 'Queued',
          reason: 'Monthly cycle',
          correlationId: 'corr-222',
        },
      ],
      { action: 'PATCH_REPO_SCANNED', search: 'alice', dateFrom: '2026-06-05' }
    );
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].id, 'ev-1');
  });

  it('enforces read-only guard on POST /api/uninstalls, allows sole-admin immediate executeNow, and preserves dual-admin segregation', async () => {
    const now = new Date().toISOString();
    let connId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const existingOnline = db.connectors.find((c) => c.status === 'Online');
      connId = existingOnline?.id || 'conn-uninst-1';
      if (!existingOnline) {
        db.connectors.push({
          id: connId,
          name: 'Uninstall Test Collector',
          site: 'HQ',
          hostname: 'conn-u1',
          version: '4.1.0',
          status: 'Online',
          authMode: 'Token',
          tokenExpiresAt: now,
          lastHeartbeatAt: now,
          managedAssetCount: 1,
          capabilities: ['Uninstall'],
        });
      }
      db.assets.push({
        id: 'asset-uninst-1',
        hostname: 'CRIT-HOST-01',
        ipAddresses: ['10.20.0.10'],
        macAddress: '00:11:22:33:44:99',
        serialNumber: 'SN-U1',
        assetType: 'Windows Server',
        manufacturer: 'Dell',
        model: 'PowerEdge',
        osOrFirmwareVersion: 'Windows Server 2022',
        site: 'HQ',
        department: 'IT',
        owner: 'Ops',
        environment: 'Production',
        criticality: 'Critical',
        ringId: 'ring-1',
        maintenanceGroup: 'MG-1',
        tags: [],
        lastDiscoveryAt: now,
        lastCheckInAt: now,
        lastScanAt: now,
        lastSuccessfulUpdateAt: null,
        connectionMethod: 'AD / WinRM',
        connectorId: connId,
        connectorHealth: 'Healthy',
        discoveryError: null,
        supportStatus: 'Supported',
        eolDate: null,
        credentialRefId: null,
      });
      db.installedSoftware.push({
        id: 'sw-u-1',
        assetId: 'asset-uninst-1',
        name: '7-Zip',
        vendor: 'Igor Pavlov',
        version: '24.08',
        installDate: now,
        source: 'Registry',
        sourceCategory: 'Registry',
      });
      db.settings.readOnlyMode = true;
      contextMod.persistDatabase();
    });

    // Read-only mode must block mutating POST /api/uninstalls
    const roRes = await fetch(`${baseUrl}/api/uninstalls`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        packageName: '7-Zip',
        targetAssetIds: ['asset-uninst-1'],
        sourceCategory: 'Registry',
        reason: 'Remove unapproved utility',
        executeNow: true,
      }),
    });
    assert.equal(roRes.status, 403);

    // Enable Managed Mode
    const unlockRes = await fetch(`${baseUrl}/api/settings`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ readOnlyMode: false }),
    });
    assert.equal(unlockRes.status, 200);

    // Sole Administrator + executeNow: true on Critical asset auto-approves (1/1) & dispatches (Running)
    const soleRes = await fetch(`${baseUrl}/api/uninstalls`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        packageName: '7-Zip',
        targetAssetIds: ['asset-uninst-1'],
        sourceCategory: 'Registry',
        reason: 'Remove utility via sole admin',
        executeNow: true,
      }),
    });
    assert.equal(soleRes.status, 201);
    const soleJson = (await soleRes.json()) as {
      uninstallJob: { status: string; requiredApprovals: number; approvedByUserIds: string[] };
    };
    assert.equal(soleJson.uninstallJob.requiredApprovals, 1);
    assert.equal(soleJson.uninstallJob.approvedByUserIds.length, 1);
    assert.equal(soleJson.uninstallJob.status, 'Running');

    // Add a second active Administrator -> segregation keeps new Critical uninstall in Pending Approval
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      db.users.push({
        id: 'adm-second-1',
        name: 'Second Admin',
        email: 'second@alphasec.test',
        role: 'Administrator',
        department: 'SecOps',
        active: true,
      });
      contextMod.persistDatabase();
    });

    const dualRes = await fetch(`${baseUrl}/api/uninstalls`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        packageName: '7-Zip',
        targetAssetIds: ['asset-uninst-1'],
        sourceCategory: 'Registry',
        reason: 'Remove utility with 2 admins',
        executeNow: true,
      }),
    });
    assert.equal(dualRes.status, 201);
    const dualJson = (await dualRes.json()) as {
      uninstallJob: { status: string; requiredApprovals: number };
    };
    assert.equal(dualJson.uninstallJob.requiredApprovals, 2);
    assert.equal(dualJson.uninstallJob.status, 'Pending Approval');
  });
});

