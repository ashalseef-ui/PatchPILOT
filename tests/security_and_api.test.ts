import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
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

    // Enable Local Shared Folder mode (auto-enables per-update folder organization)
    const sharedCfgRes = await fetch(`${baseUrl}/api/patch-repo/config`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        patchRepoMode: 'shared',
        sharedPatchFolderPath: '\\\\FILESERVER\\PatchShare',
        localPatchRepoPath: tenantARepo,
      }),
    });
    assert.equal(sharedCfgRes.status, 200);
    const sharedCfgJson = (await sharedCfgRes.json()) as {
      settings: { patchRepoMode: string; sharedPatchFolderPath: string; organizeByUpdateFolders: boolean };
    };
    assert.equal(sharedCfgJson.settings.patchRepoMode, 'shared');
    assert.equal(sharedCfgJson.settings.organizeByUpdateFolders, true);
    assert.equal(sharedCfgJson.settings.sharedPatchFolderPath, '\\\\FILESERVER\\PatchShare');

    // Import an update and stage a file for it -> stored under Application_Updates/CVE-2026-SHARED/
    const impRes = await fetch(`${baseUrl}/api/updates/import`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        externalId: 'CVE-2026-SHARED',
        title: 'Shared Folder App Update',
        updateType: 'Application Update',
        vendor: 'VendorX',
        severity: 'Important',
      }),
    });
    assert.equal(impRes.status, 201);
    const impJson = (await impRes.json()) as { update: { id: string } };

    const nestedPayload = Buffer.from('shared-folder-installer-bytes');
    const nestedStageRes = await fetch(`${baseUrl}/api/patch-repo/stage-file`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        filename: 'vendorx-patch.msi',
        updateId: impJson.update.id,
        contentBase64: nestedPayload.toString('base64'),
      }),
    });
    assert.equal(nestedStageRes.status, 201);
    const nestedStageJson = (await nestedStageRes.json()) as {
      staged: { relativePath?: string; folderName?: string };
    };
    assert.equal(nestedStageJson.staged.folderName, 'Application_Updates/CVE-2026-SHARED');
    assert.equal(
      nestedStageJson.staged.relativePath,
      'Application_Updates/CVE-2026-SHARED/vendorx-patch.msi'
    );

    const nestedDownload = await fetch(
      `${baseUrl}/api/patch-repo/files/Application_Updates/CVE-2026-SHARED/vendorx-patch.msi`,
      { headers: { Authorization: `Bearer ${tenantAToken}` } }
    );
    assert.equal(nestedDownload.status, 200);
    assert.deepEqual(Buffer.from(await nestedDownload.arrayBuffer()), nestedPayload);

    // Path traversal via encoded dot-dot must be rejected
    const traversalDownload = await fetch(
      `${baseUrl}/api/patch-repo/files/..%2F..%2Fetc%2Fpasswd`,
      { headers: { Authorization: `Bearer ${tenantAToken}` } }
    );
    assert.equal(traversalDownload.status, 400);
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

  it('manages multi-protocol vaulted credentials, blocks secret disclosure, probes endpoints safely, and unlinks on delete', async () => {
    // Catalog endpoint returns all 8 supported protocols
    const protoRes = await fetch(`${baseUrl}/api/credentials/protocols`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(protoRes.status, 200);
    const protoJson = (await protoRes.json()) as { protocols: Array<{ protocol: string }> };
    assert.equal(protoJson.protocols.length, 8);
    assert.ok(protoJson.protocols.some((p) => p.protocol === 'Domain User / Password'));

    const secretPrivateKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nTOP_SECRET_SSH_KEY_MATERIAL_987\n-----END OPENSSH PRIVATE KEY-----';
    const secretSudoPass = 'TOP_SECRET_SUDO_PASS_654';

    // Create SSH Ed25519 profile with sudo privilege escalation
    const createSshRes = await fetch(`${baseUrl}/api/credentials`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        name: 'Prod Linux Root Key',
        protocol: 'SSH Ed25519',
        username: 'patchpilot',
        port: 22,
        privilegeEscalation: 'sudo',
        scope: 'Production Linux Fleet',
        rotationIntervalDays: 90,
        secrets: {
          privateKeyPem: secretPrivateKey,
          escalationPassword: secretSudoPass,
        },
      }),
    });
    assert.equal(createSshRes.status, 201);
    const sshJson = (await createSshRes.json()) as {
      credentialRef: {
        id: string;
        fingerprint?: string;
        keyVersion?: number;
        secretPresent?: boolean;
        privilegeEscalation?: string;
      };
    };
    const sshId = sshJson.credentialRef.id;
    assert.ok(sshJson.credentialRef.fingerprint?.startsWith('sha256:'));
    assert.equal(sshJson.credentialRef.secretPresent, true);
    assert.equal(sshJson.credentialRef.privilegeEscalation, 'sudo');

    // SNMPv3 authPriv requires privacy key; omitting privPassphrase returns 400
    const badSnmpRes = await fetch(`${baseUrl}/api/credentials`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        name: 'Core Switch SNMP',
        protocol: 'SNMPv3',
        username: 'snmp-ops',
        snmpConfig: { securityLevel: 'authPriv', authProtocol: 'SHA-256', privProtocol: 'AES-128' },
        secrets: { authPassphrase: 'auth-only-missing-priv' },
      }),
    });
    assert.equal(badSnmpRes.status, 400);

    // Verify secrets are NEVER leaked in GET /api/credentials or GET /api/workspace
    const listRes = await fetch(`${baseUrl}/api/credentials`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    const listText = await listRes.text();
    assert.equal(listText.includes('TOP_SECRET_SSH_KEY_MATERIAL_987'), false);
    assert.equal(listText.includes('TOP_SECRET_SUDO_PASS_654'), false);

    const wsRes = await fetch(`${baseUrl}/api/workspace`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    const wsText = await wsRes.text();
    assert.equal(wsText.includes('TOP_SECRET_SSH_KEY_MATERIAL_987'), false);
    assert.equal(wsText.includes('TOP_SECRET_SUDO_PASS_654'), false);

    // Spin up ephemeral local TCP listener to test real transport probe path + block metadata IP
    const tcpServer = net.createServer((sock) => sock.end());
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', () => resolve()));
    const tcpAddr = tcpServer.address();
    assert.ok(tcpAddr && typeof tcpAddr === 'object');

    try {
      const ssrfTest = await fetch(`${baseUrl}/api/credentials/${sshId}/test`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({ targetHost: '169.254.169.254', port: 80 }),
      });
      assert.equal(ssrfTest.status, 400);

      const liveProbe = await fetch(`${baseUrl}/api/credentials/${sshId}/test`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({ targetHost: '127.0.0.1', port: tcpAddr.port }),
      });
      assert.equal(liveProbe.status, 200);
      const probeJson = (await liveProbe.json()) as {
        ok: boolean;
        transportProbe: { tested: boolean; reachable: boolean; port: number };
      };
      assert.equal(probeJson.ok, true);
      assert.equal(probeJson.transportProbe.tested, true);
      assert.equal(probeJson.transportProbe.reachable, true);
      assert.equal(probeJson.transportProbe.port, tcpAddr.port);
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }

    // Rotate secret increments keyVersion and changes non-reversible fingerprint
    const rotateRes = await fetch(`${baseUrl}/api/credentials/${sshId}/rotate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        secrets: {
          privateKeyPem: '-----BEGIN OPENSSH PRIVATE KEY-----\nROTATED_KEY_V2\n-----END OPENSSH PRIVATE KEY-----',
        },
        reason: 'Quarterly key rotation',
      }),
    });
    assert.equal(rotateRes.status, 200);
    const rotateJson = (await rotateRes.json()) as {
      credentialRef: { keyVersion: number; fingerprint: string };
    };
    assert.equal(rotateJson.credentialRef.keyVersion, 2);
    assert.notEqual(rotateJson.credentialRef.fingerprint, sshJson.credentialRef.fingerprint);

    // Assign credential to asset and verify asset binding & RBAC enforcement
    const assignRes = await fetch(`${baseUrl}/api/credentials/${sshId}/assign`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ assetIds: ['asset-uninst-1'], mode: 'replace' }),
    });
    assert.equal(assignRes.status, 200);
    const assignJson = (await assignRes.json()) as { totalBound: number; boundCount: number };
    assert.equal(assignJson.totalBound, 1);

    // Create an Operator user and confirm Operator cannot create or delete credentials
    const createOpRes = await fetch(`${baseUrl}/api/users`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        name: 'Ops User',
        email: 'ops@alphasec.test',
        role: 'Operator',
        department: 'IT Ops',
        password: 'OperatorPass#2026',
      }),
    });
    assert.equal(createOpRes.status, 201);
    const loginOpRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'ops@alphasec.test', password: 'OperatorPass#2026' }),
    });
    assert.equal(loginOpRes.status, 200);
    const { token: opToken } = (await loginOpRes.json()) as { token: string };

    const opCreateBlocked = await fetch(`${baseUrl}/api/credentials`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${opToken}`,
      },
      body: JSON.stringify({
        name: 'Unauthorized Token',
        protocol: 'Vendor API Token',
        secrets: { apiToken: 'tok-123' },
      }),
    });
    assert.equal(opCreateBlocked.status, 403);

    // Delete credential unlinks bound assets cleanly
    const delRes = await fetch(`${baseUrl}/api/credentials/${sshId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(delRes.status, 200);
    const delJson = (await delRes.json()) as { ok: boolean; clearedAssets: number };
    assert.equal(delJson.ok, true);
    assert.equal(delJson.clearedAssets, 1);

    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const unboundAsset = db.assets.find((a) => a.id === 'asset-uninst-1');
      assert.equal(unboundAsset?.credentialRefId, null);
    });
  });

  it('uses vaulted credentials for remote & AD scans while keeping basic CIDR scan uncredentialed', async () => {
    const validToken = 'ULTRA_SECRET_SCAN_TOKEN_555';
    const seenAuthHeaders: string[] = [];

    const apiServer = http.createServer((req, res) => {
      const auth = String(req.headers.authorization || '');
      seenAuthHeaders.push(auth);
      if (auth === `Bearer ${validToken}`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ FirmwareVersion: 'FW 9.4.2-Enterprise' }));
        return;
      }
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid token' }));
    });
    await new Promise<void>((resolve) => apiServer.listen(0, '127.0.0.1', () => resolve()));
    const apiAddr = apiServer.address();
    assert.ok(apiAddr && typeof apiAddr === 'object');

    let credId = '';
    let adCredId = '';
    let testAssetId = '';
    let profileId = '';

    try {
      // 1) Create a vaulted Vendor API Token credential pointing at loopback HTTP server
      const createCredRes = await fetch(`${baseUrl}/api/credentials`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({
          name: 'Edge Firewall API Token',
          protocol: 'Vendor API Token',
          useTls: false,
          port: apiAddr.port,
          endpointUrl: `http://127.0.0.1:${apiAddr.port}/api/v2/status`,
          scope: 'Network Infrastructure',
          secrets: { apiToken: validToken },
        }),
      });
      assert.equal(createCredRes.status, 201);
      credId = ((await createCredRes.json()) as { credentialRef: { id: string } }).credentialRef.id;

      // Create an asset bound to that vaulted credential
      const createAssetRes = await fetch(`${baseUrl}/api/assets`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({
          hostname: `fw-edge-test:${apiAddr.port}`,
          ipAddresses: ['127.0.0.1'],
          assetType: 'Firewall',
          connectionMethod: 'Vendor REST API',
          site: 'HQ',
          department: 'NetOps',
          environment: 'Production',
          criticality: 'High',
          credentialRefId: credId,
        }),
      });
      assert.equal(createAssetRes.status, 201);
      testAssetId = ((await createAssetRes.json()) as { asset: { id: string } }).asset.id;

      // 2) Run authenticated discovery scan against the asset
      const scanRes = await fetch(`${baseUrl}/api/assets/discover`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({ assetIds: [testAssetId] }),
      });
      assert.equal(scanRes.status, 200);
      const scanJson = (await scanRes.json()) as {
        discoveredCount: number;
        unreachableCount: number;
        credentialedCount: number;
        authFailedCount: number;
      };
      assert.equal(scanJson.discoveredCount, 1);
      assert.equal(scanJson.credentialedCount, 1);
      assert.equal(scanJson.authFailedCount, 0);
      assert.equal(seenAuthHeaders[0], `Bearer ${validToken}`);

      // Asset OS/firmware & credential verification telemetry updated
      storageMod.runInTenantContext(tenantAId, () => {
        const db = contextMod.getDatabase();
        const scannedAsset = db.assets.find((a) => a.id === testAssetId)!;
        const verifiedCred = db.credentialRefs.find((c) => c.id === credId)!;
        assert.equal(scannedAsset.connectorHealth, 'Healthy');
        assert.equal(scannedAsset.osOrFirmwareVersion, 'FW 9.4.2-Enterprise');
        assert.equal(verifiedCred.lastVerifiedStatus, 'Verified');
      });

      // 3) Rotate credential to wrong token & re-scan -> auth rejection marks Failed without leaking token
      await fetch(`${baseUrl}/api/credentials/${credId}/rotate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({ secrets: { apiToken: 'WRONG_SECRET_999' } }),
      });

      const badScanRes = await fetch(`${baseUrl}/api/assets/discover`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({ assetIds: [testAssetId] }),
      });
      assert.equal(badScanRes.status, 200);
      const badScanJson = (await badScanRes.json()) as {
        discoveredCount: number;
        unreachableCount: number;
        authFailedCount: number;
      };
      assert.equal(badScanJson.discoveredCount, 0);
      assert.equal(badScanJson.unreachableCount, 1);
      assert.equal(badScanJson.authFailedCount, 1);

      storageMod.runInTenantContext(tenantAId, () => {
        const db = contextMod.getDatabase();
        const failedAsset = db.assets.find((a) => a.id === testAssetId)!;
        const failedCred = db.credentialRefs.find((c) => c.id === credId)!;
        assert.equal(failedAsset.connectorHealth, 'Unreachable');
        assert.match(failedAsset.discoveryError || '', /401/);
        assert.equal(failedAsset.discoveryError?.includes('WRONG_SECRET_999'), false);
        assert.equal(failedCred.lastVerifiedStatus, 'Failed');
      });

      // 4) Vaulted AD credential wiring & rejection of unknown adCredentialRefId + zero secrets stored
      const badAdRes = await fetch(`${baseUrl}/api/assets/domain-scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({
          mode: 'ad',
          domain: 'corp.example.com',
          adCredentialRefId: 'cred-does-not-exist',
        }),
      });
      assert.equal(badAdRes.status, 400);

      const createAdCredRes = await fetch(`${baseUrl}/api/credentials`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({
          name: 'AD ReadOnly Bind',
          protocol: 'AD / LDAP Bind',
          username: 'CN=svc-ldap,DC=corp,DC=example,DC=com',
          domain: 'corp.example.com',
          useTls: true,
          port: 636,
          scope: 'AD Directory',
          secrets: { password: 'AD_SECRET_DO_NOT_LEAK_777' },
        }),
      });
      assert.equal(createAdCredRes.status, 201);
      adCredId = ((await createAdCredRes.json()) as { credentialRef: { id: string } }).credentialRef.id;

      const profRes = await fetch(`${baseUrl}/api/discovery-profiles`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({
          name: 'Corp AD Profile',
          request: {
            mode: 'ad',
            domain: 'corp.example.com',
            adCredentialRefId: adCredId,
          },
        }),
      });
      assert.equal(profRes.status, 201);
      const profJson = (await profRes.json()) as { profile: { id: string; request: { adCredentialRefId?: string } } };
      profileId = profJson.profile.id;
      assert.equal(profJson.profile.request.adCredentialRefId, adCredId);

      // 5) Basic CIDR scan stays completely uncredentialed
      const cidrRes = await fetch(`${baseUrl}/api/assets/domain-scan`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${tenantAToken}`,
        },
        body: JSON.stringify({
          mode: 'subnet',
          cidr: '127.0.0.1/32',
          ports: [apiAddr.port],
          timeoutMs: 250,
          adCredentialRefId: adCredId,
        }),
      });
      assert.equal(cidrRes.status, 200);
      const cidrJson = (await cidrRes.json()) as { mode: string; cidrScanned: string };
      assert.equal(cidrJson.mode, 'subnet');
      assert.equal(cidrJson.cidrScanned, '127.0.0.1/32');
    } finally {
      if (profileId) {
        await fetch(`${baseUrl}/api/discovery-profiles/${profileId}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${tenantAToken}` },
        });
      }
      if (credId) {
        await fetch(`${baseUrl}/api/credentials/${credId}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${tenantAToken}` },
        });
      }
      if (adCredId) {
        await fetch(`${baseUrl}/api/credentials/${adCredId}`, {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${tenantAToken}` },
        });
      }
      await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    }
  });

  it('supports laptops, VMs, mobile endpoints, department/criticality grouping rules, and auto-discovery sweeps', async () => {
    const critRuleRes = await fetch(`${baseUrl}/api/auto-group-rules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        name: 'Lab Separation Rule',
        field: 'environment',
        op: 'equals',
        pattern: 'Lab',
        targetGroup: 'Test & Lab Machines',
        addTag: 'non-prod',
        runNow: true,
      }),
    });
    assert.equal(critRuleRes.status, 201);

    const invalidRuleRes = await fetch(`${baseUrl}/api/auto-group-rules`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        name: 'Invalid Field',
        field: 'unsupportedField',
        op: 'equals',
        pattern: 'x',
        targetGroup: 'Y',
      }),
    });
    assert.equal(invalidRuleRes.status, 400);

    const createdLaptopRes = await fetch(`${baseUrl}/api/assets`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        hostname: 'macbook-qa-01',
        ipAddresses: ['10.99.1.44'],
        assetType: 'macOS Laptop',
        osOrFirmwareVersion: 'macOS 15.2 Sequoia',
        department: 'QA Engineering',
        environment: 'Lab',
        criticality: 'Low',
      }),
    });
    assert.equal(createdLaptopRes.status, 201);
    const createdLaptopJson = (await createdLaptopRes.json()) as {
      asset: { assetType: string; groupTag?: string };
    };
    assert.equal(createdLaptopJson.asset.assetType, 'macOS Laptop');
    assert.equal(createdLaptopJson.asset.groupTag, 'Test & Lab Machines');

    const settingsRes = await fetch(`${baseUrl}/api/settings`, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        autoDiscoveryIntervalHours: 12,
        autoDiscoveryCidrs: '127.0.0.1/32',
        autoImportDiscoveredHosts: false,
        lastAutoDiscoveryAt: '1999-01-01T00:00:00.000Z',
      }),
    });
    assert.equal(settingsRes.status, 200);
    const settingsJson = (await settingsRes.json()) as {
      settings: {
        autoDiscoveryIntervalHours?: number;
        autoDiscoveryCidrs?: string;
        lastAutoDiscoveryAt?: string | null;
      };
    };
    assert.equal(settingsJson.settings.autoDiscoveryIntervalHours, 12);
    assert.equal(settingsJson.settings.autoDiscoveryCidrs, '127.0.0.1/32');
    assert.notEqual(settingsJson.settings.lastAutoDiscoveryAt, '1999-01-01T00:00:00.000Z');

    const sweepRes = await fetch(`${baseUrl}/api/assets/auto-discovery/run`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        cidrOverride: '127.0.0.1/32',
        autoEnroll: false,
      }),
    });
    assert.equal(sweepRes.status, 200);
    const sweepJson = (await sweepRes.json()) as {
      result: { cidrsScanned: string[]; totalFound: number; summary: string };
      settings: { lastAutoDiscoveryAt: string | null };
    };
    assert.deepEqual(sweepJson.result.cidrsScanned, ['127.0.0.1/32']);
    assert.equal(typeof sweepJson.result.totalFound, 'number');
    assert.match(sweepJson.result.summary, /Scanned 127\.0\.0\.1\/32:/);
    assert.ok(sweepJson.settings.lastAutoDiscoveryAt);
  });

  it('persists Active Directory sub-groups while skipping AD OU paths, security groups, and manufacturer on domain-import', async () => {
    const importRes = await fetch(`${baseUrl}/api/assets/domain-import`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        hosts: [
          {
            id: 'ad-host-1',
            hostname: 'FIN-PC-101',
            fqdn: 'fin-pc-101.corp.local',
            ip: '10.40.1.101',
            osHint: 'Windows 11 Enterprise',
            osVersion: '10.0 (22631)',
            suggestedAssetType: 'Windows Desktop',
            ouGroup: 'Workstations',
            subGroup: 'Finance',
            ouPath: 'Workstations / Finance',
            distinguishedName: 'CN=FIN-PC-101,OU=Finance,OU=Workstations,DC=corp,DC=local',
            domain: 'corp.local',
            adSite: 'HQ-Floor3',
            adDepartment: 'Finance',
            adDescription: 'Accounting Workstation',
            adManagedBy: 'CFO IT Lead',
            adGroups: ['Win11-Workstations', 'Finance-Dept'],
            lastLogon: '2026-10-01T10:00:00.000Z',
            openPorts: [445, 5985],
            reachable: true,
            source: 'AD Directory',
            alreadyInInventory: false,
            existingAssetId: null,
          },
        ],
      }),
    });
    assert.equal(importRes.status, 201);
    const importJson = (await importRes.json()) as { createdCount: number };
    assert.equal(importJson.createdCount, 1);

    const listRes = await fetch(`${baseUrl}/api/assets?search=FIN-PC-101`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as {
      items: Array<{
        id: string;
        hostname: string;
        groupTag?: string;
        subGroupTag?: string;
        site: string;
        department: string;
        owner: string;
        manufacturer?: string;
        adMetadata?: { ouPath?: string | null; securityGroups?: string[] } | null;
      }>;
    };
    const imported = listJson.items.find((a) => a.hostname === 'FIN-PC-101');
    assert.ok(imported);
    assert.equal(imported.groupTag, 'Workstations');
    assert.equal(imported.subGroupTag, 'Finance');
    assert.equal(imported.site, 'HQ-Floor3');
    assert.equal(imported.department, 'Finance');
    assert.equal(imported.owner, 'CFO IT Lead');
    assert.equal(imported.manufacturer, '');
    assert.equal(imported.adMetadata?.ouPath, undefined);
    assert.equal(imported.adMetadata?.securityGroups, undefined);

    const patchRes = await fetch(`${baseUrl}/api/assets/${imported.id}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ subGroupTag: 'Finance / Win11-Pilot' }),
    });
    assert.equal(patchRes.status, 200);
    const patchJson = (await patchRes.json()) as { asset: { subGroupTag?: string } };
    assert.equal(patchJson.asset.subGroupTag, 'Finance / Win11-Pilot');

    const bulkRes = await fetch(`${baseUrl}/api/assets/bulk-update`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        assetIds: [imported.id],
        subGroupTag: 'Finance / Broad',
      }),
    });
    assert.equal(bulkRes.status, 200);

    const listAfterBulk = await fetch(`${baseUrl}/api/assets?search=FIN-PC-101`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    const listAfterJson = (await listAfterBulk.json()) as {
      items: Array<{ id: string; subGroupTag?: string }>;
    };
    assert.equal(
      listAfterJson.items.find((a) => a.id === imported.id)?.subGroupTag,
      'Finance / Broad'
    );
  });

  it('POST /api/assets/discover validates inline domain credentials and never persists or logs secrets', async () => {
    const assetsRes = await fetch(`${baseUrl}/api/assets?search=FIN-PC-101`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(assetsRes.status, 200);
    const assetsJson = (await assetsRes.json()) as {
      items: Array<{ id: string; credentialRefId?: string | null }>;
    };
    const targetAsset = assetsJson.items[0];
    assert.ok(targetAsset);

    // Username without password -> 400
    const partialRes = await fetch(`${baseUrl}/api/assets/discover`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        assetIds: [targetAsset.id],
        domainUsername: 'CORP\\svc-scan',
      }),
    });
    assert.equal(partialRes.status, 400);

    // Unsafe username -> 400
    const badUserRes = await fetch(`${baseUrl}/api/assets/discover`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        assetIds: [targetAsset.id],
        domainUsername: 'CORP\\admin;whoami',
        domainPassword: 'SuperSecretValue!99',
      }),
    });
    assert.equal(badUserRes.status, 400);

    // Valid ephemeral domain login -> runs credentialed scan without persisting password or ID
    const sentinelSecret = 'EphemeralTestSecret!42';
    const okRes = await fetch(`${baseUrl}/api/assets/discover`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        assetIds: [targetAsset.id],
        domainUsername: 'CORP\\svc-scan',
        domainPassword: sentinelSecret,
      }),
    });
    assert.equal(okRes.status, 200);
    const okJson = (await okRes.json()) as { credentialedCount?: number };
    assert.equal(okJson.credentialedCount, 1);

    const wsRes = await fetch(`${baseUrl}/api/workspace`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(wsRes.status, 200);
    const wsText = await wsRes.text();
    assert.ok(!wsText.includes(sentinelSecret), 'Plaintext domain password leaked into workspace');
    assert.ok(!wsText.includes('ephemeral-domain'), 'Ephemeral credential ID persisted into workspace');
  });

  it('POST /api/uninstalls validates inline domain credentials and never leaks secrets', async () => {
    const assetsRes = await fetch(`${baseUrl}/api/assets?search=FIN-PC-101`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    const assetsJson = (await assetsRes.json()) as { items: Array<{ id: string }> };
    const targetAsset = assetsJson.items[0];
    assert.ok(targetAsset);

    // Ensure writable mode for tenant A
    await fetch(`${baseUrl}/api/settings`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ readOnlyMode: false }),
    });

    const partialRes = await fetch(`${baseUrl}/api/uninstalls`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        packageName: 'Action1 Agent',
        targetAssetIds: [targetAsset.id],
        reason: 'Remove duplicate agent',
        executeNow: true,
        domainUsername: 'CORP\\svc-uninst',
      }),
    });
    assert.equal(partialRes.status, 400);

    const badUserRes = await fetch(`${baseUrl}/api/uninstalls`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        packageName: 'Action1 Agent',
        targetAssetIds: [targetAsset.id],
        reason: 'Remove duplicate agent',
        executeNow: true,
        domainUsername: 'CORP\\admin;whoami',
        domainPassword: 'SecretValue!99',
      }),
    });
    assert.equal(badUserRes.status, 400);

    const sentinelSecret = 'UninstallEphemeralSecret!88';
    const runRes = await fetch(`${baseUrl}/api/uninstalls`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        packageName: 'Action1 Agent',
        targetAssetIds: [targetAsset.id],
        reason: 'Remove duplicate agent',
        executeNow: true,
        domainUsername: 'CORP\\svc-uninst',
        domainPassword: sentinelSecret,
      }),
    });
    assert.equal(runRes.status, 201);

    const wsRes = await fetch(`${baseUrl}/api/workspace`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    const wsText = await wsRes.text();
    assert.ok(!wsText.includes(sentinelSecret), 'Plaintext domain password leaked into workspace');
    assert.ok(!wsText.includes('ephemeral-domain'), 'Ephemeral credential ID persisted into workspace');
  });

  it('does not import manufacturer via CSV import or manual asset create, and exposes activity stop endpoints', async () => {
    const csvRes = await fetch(`${baseUrl}/api/assets/import-csv`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        rows: [
          {
            hostname: 'CSV-NO-MFG-01',
            ip: '10.90.1.50',
            assetType: 'Windows Desktop',
            manufacturer: 'ShouldNotImport',
          },
        ],
      }),
    });
    assert.equal(csvRes.status, 201);

    const listRes = await fetch(`${baseUrl}/api/assets?search=CSV-NO-MFG-01`, {
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as {
      items: Array<{ hostname: string; manufacturer: string }>;
    };
    const row = listJson.items.find((a) => a.hostname === 'CSV-NO-MFG-01');
    assert.ok(row);
    assert.equal(row.manufacturer, '');

    const missingStop = await fetch(`${baseUrl}/api/activity/nonexistent-id/stop`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(missingStop.status, 404);

    const stopAll = await fetch(`${baseUrl}/api/activity/stop-all`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tenantAToken}` },
    });
    assert.equal(stopAll.status, 200);
    const stopAllJson = (await stopAll.json()) as { ok: boolean; stoppedCount: number };
    assert.equal(stopAllJson.ok, true);
  });

  it('installs MSI with SentinelOne site token and additional args while masking secrets', async () => {
    let testAssetId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const existing = db.assets.find((a) => a.hostname === 'CSV-NO-MFG-01');
      if (existing) {
        testAssetId = existing.id;
      }
    });
    assert.ok(testAssetId, 'Expected CSV-NO-MFG-01 to exist');

    // Validation checks
    const badExtRes = await fetch(`${baseUrl}/api/assets/${testAssetId}/install-msi`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ filename: 'not-an-msi.exe', contentBase64: 'abc' }),
    });
    assert.equal(badExtRes.status, 400);

    const missingBodyRes = await fetch(`${baseUrl}/api/assets/${testAssetId}/install-msi`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ filename: 'installer.msi' }),
    });
    assert.equal(missingBodyRes.status, 400);

    // Install SentinelOne MSI with token key and custom args
    const rawSecretToken = 'eyJ1cmwiOiAiaHR0cHM6Ly91c2VhMS0wMDMuc2VudGluZWxvbmUubmV0IiwgInNpdGVfa2V5IjogIjEyMzQ1NiJ9';
    const installRes = await fetch(`${baseUrl}/api/assets/${testAssetId}/install-msi`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        filename: 'SentinelAgent_Windows_v23_1.msi',
        contentBase64: Buffer.from('mock-sentinel-binary').toString('base64'),
        packageName: 'SentinelOne Agent',
        siteToken: `SITE_TOKEN="${rawSecretToken}"`,
        additionalArgs: 'ALLUSERS=1 REBOOT=ReallySuppress',
      }),
    });
    assert.equal(installRes.status, 201);
    const installJson = (await installRes.json()) as {
      ok: boolean;
      verified: boolean;
      status: string;
      message: string;
      commandExecuted: string;
      logs: string[];
    };
    assert.equal(installJson.ok, true);
    assert.equal(installJson.verified, false, 'Should NOT claim verified/success until confirmed');
    assert.ok(
      installJson.status === 'dispatched' || installJson.status === 'pending_verification',
      `Expected dispatched or pending_verification, got ${installJson.status}`
    );
    assert.ok(installJson.message.includes('Site Token applied'));
    assert.equal(installJson.message.includes('Successfully installed'), false, 'Must not say Successfully installed until confirmed');

    // Token is masked in returned command & logs
    assert.ok(installJson.commandExecuted.includes('SITE_TOKEN="eyJ1cm...NiJ9"'));
    assert.equal(installJson.commandExecuted.includes(rawSecretToken), false);
    assert.ok(installJson.commandExecuted.includes('ALLUSERS=1'));
    assert.ok(installJson.commandExecuted.includes('/qn'));
    assert.ok(installJson.commandExecuted.includes('/norestart'));

    // Check database audit entry does not leak raw secret token and specifies Awaiting Verification
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const audit = db.auditLog.find(
        (ev) => ev.action === 'MSI_INSTALLED_ON_ASSET' && ev.targetId === testAssetId
      );
      assert.ok(audit, 'Audit entry should be recorded');
      assert.ok(audit.newValue.includes('Token Provided'));
      assert.ok(audit.newValue.includes('Awaiting Verification'));
      assert.equal(audit.newValue.includes(rawSecretToken), false);
    });

    // Verification check before discovery/confirmation returns unverified
    const unverifiedCheck = await fetch(`${baseUrl}/api/assets/${testAssetId}/verify-software`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ search: 'Sentinel' }),
    });
    assert.equal(unverifiedCheck.status, 200);
    const unverifiedJson = (await unverifiedCheck.json()) as { ok: boolean; verified: boolean };
    assert.equal(unverifiedJson.verified, false);

    // Confirm software on the asset
    const confirmRes = await fetch(`${baseUrl}/api/assets/${testAssetId}/confirm-software`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({
        name: 'Sentinel Agent',
        version: '26.2.3.158',
        vendor: 'SentinelOne, Inc.',
      }),
    });
    assert.equal(confirmRes.status, 200);
    const confirmJson = (await confirmRes.json()) as { ok: boolean; verified: boolean; message: string };
    assert.equal(confirmJson.verified, true);
    assert.ok(confirmJson.message.includes('Installation confirmed'));

    // Re-verification now confirms presence
    const verifiedCheck = await fetch(`${baseUrl}/api/assets/${testAssetId}/verify-software`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${tenantAToken}`,
      },
      body: JSON.stringify({ search: 'Sentinel' }),
    });
    assert.equal(verifiedCheck.status, 200);
    const verifiedJson = (await verifiedCheck.json()) as { ok: boolean; verified: boolean; message: string };
    assert.equal(verifiedJson.verified, true);
    assert.ok(verifiedJson.message.includes('Installation confirmed'));
  });
});


