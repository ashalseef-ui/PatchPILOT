import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  ACCENT_PRESETS,
  applyThemeToDocument,
  DEFAULT_THEME_STATE,
  getAccessibleAccentFg,
  getThemePreset,
  LEGACY_THEME_STORAGE_KEYS,
  LAYOUT_OPTIONS,
  loadThemeState,
  resolveAccentHex,
  saveThemeState,
  THEME_PRESETS,
  THEME_STORAGE_KEYS,
  type StorageLike,
} from '../src/theme/themeConfig.ts';
import { makeAsset, makeConnector, makeDomainHost, makeJob, makeSoftware } from './helpers/testFixtures.ts';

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

let storageMod: typeof import('../server/storage/index.ts');
let vaultMod: typeof import('../server/security/vault.ts');
let middlewareMod: typeof import('../server/security/middleware.ts');
let patchRepoMod: typeof import('../server/patch-repo/index.ts');
let ssoMod: typeof import('../server/security/sso.ts');
let workspaceMod: typeof import('../server/routes/workspace.ts');
let contextMod: typeof import('../server/engine/context.ts');

async function reqApi(
  urlPath: string,
  opts: { method?: string; token?: string; body?: unknown; rawBody?: string; headers?: Record<string, string> } = {}
) {
  const headers: Record<string, string> = { ...(opts.headers || {}) };
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
  if ((opts.body !== undefined || opts.rawBody !== undefined) && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  return fetch(`${baseUrl}${urlPath}`, {
    method: opts.method || 'GET',
    headers,
    body: opts.rawBody !== undefined ? opts.rawBody : opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
}

before(async () => {
  [storageMod, vaultMod, middlewareMod, patchRepoMod, ssoMod, workspaceMod, contextMod] = await Promise.all([
    import('../server/storage/index.ts'),
    import('../server/security/vault.ts'),
    import('../server/security/middleware.ts'),
    import('../server/patch-repo/index.ts'),
    import('../server/security/sso.ts'),
    import('../server/routes/workspace.ts'),
    import('../server/engine/context.ts'),
  ]);
  const { createApiApp } = await import('../server.ts');

  const app = createApiApp();
  await new Promise<void>((resolve) => { server = app.listen(0, '127.0.0.1', () => resolve()); });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
  for (const dir of [tenantBId ? path.resolve(process.cwd(), 'patch-repository', tenantBId) : null].filter((p): p is string => Boolean(p))) {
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

    const openStatusRes = await reqApi('/api/auth/status');
    assert.equal(openStatusRes.status, 200);
    const openStatusJson = (await openStatusRes.json()) as { authDisabled: boolean; needsBootstrap: boolean };
    assert.equal(openStatusJson.authDisabled, true);
    assert.equal(openStatusJson.needsBootstrap, false);
    assert.equal((await reqApi('/api/workspace')).status, 200);

    process.env.PATCHPILOT_REQUIRE_AUTH = 'true';
    assert.equal(middlewareMod.isAuthBypassed(), false);

    const statusRes = await reqApi('/api/auth/status');
    assert.equal(statusRes.status, 200);
    const statusJson = (await statusRes.json()) as { authDisabled: boolean; needsBootstrap: boolean };
    assert.equal(statusJson.authDisabled, false);
    assert.equal(statusJson.needsBootstrap, true);
    assert.equal((await reqApi('/api/workspace')).status, 401);
  });

  it('completes one-time bootstrap, blocks repeat bootstrap, and signs up isolated second tenant', async () => {
    const bootRes = await reqApi('/api/auth/bootstrap', {
      method: 'POST',
      body: { orgName: 'Alpha Security Corp', name: 'Alice Admin', email: 'alice@alphasec.test', password: 'StrongPassword#2026' },
    });
    assert.equal(bootRes.status, 201);
    const bootJson = (await bootRes.json()) as { token: string; tenant: { id: string }; user: { role: string } };
    assert.ok(bootJson.token);
    assert.equal(bootJson.user.role, 'Administrator');
    tenantAToken = bootJson.token;
    tenantAId = bootJson.tenant.id;

    const secondBoot = await reqApi('/api/auth/bootstrap', {
      method: 'POST',
      body: { orgName: 'Hijack Corp', name: 'Mallory', email: 'mallory@evil.test', password: 'AnotherPassword#2026' },
    });
    assert.equal(secondBoot.status, 409);

    const signupRes = await reqApi('/api/auth/signup-tenant', {
      method: 'POST',
      body: { orgName: 'Beta Cloud Inc', name: 'Bob Admin', email: 'bob@betacloud.test', password: 'BetaPassword#2026' },
    });
    assert.equal(signupRes.status, 201);
    const signupJson = (await signupRes.json()) as { token: string; tenant: { id: string } };
    tenantBToken = signupJson.token;
    tenantBId = signupJson.tenant.id;
    assert.notEqual(tenantAId, tenantBId);
  });

  it('confines patch repository directories per tenant and serves verified artifacts safely', async () => {
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      if (db.credentialRefs.length === 0) {
        vaultMod.storeVaultSecret('vk-suite-seed-1', JSON.stringify({ password: 'SuiteVaultPassword!1' }), tenantAId);
        db.credentialRefs.push({
          id: 'cred-suite-seed-1',
          name: 'Suite Seed Credential',
          protocol: 'Domain User / Password',
          username: 'svc-suite',
          domain: 'CORP',
          scope: 'All Assets',
          vaultKeyId: 'vk-suite-seed-1',
          secretPresent: true,
          rotatedAt: new Date().toISOString(),
        });
        contextMod.persistDatabase();
      }
    });
    const tenantARepo = path.join(tmpRoot, 'tenant-a-repo');
    assert.equal((await reqApi('/api/patch-repo/config', { method: 'PUT', token: tenantAToken, body: { localPatchRepoPath: tenantARepo, requireStagedPackageChecksum: true } })).status, 200);

    // Block internal workspace dirs & enforce tenant confinement
    assert.throws(() => patchRepoMod.resolvePatchRepoDir(process.env.PATCHPILOT_DATA_DIR!));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('./.git'));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('./node_modules'));

    const tenantBDefault = patchRepoMod.resolvePatchRepoDir('./patch-repository', tenantBId);
    assert.equal(tenantBDefault, path.resolve(process.cwd(), 'patch-repository', tenantBId));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('/srv/shared', tenantBId));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir('../tenant-default', tenantBId));
    assert.throws(() => patchRepoMod.resolvePatchRepoDir(`./patch-repository/${tenantBId}`, tenantAId));

    const samplePayload = Buffer.from('verified-patch-binary-content-123456');
    const stageRes = await reqApi('/api/patch-repo/stage-file', {
      method: 'POST', token: tenantAToken,
      body: { filename: 'security-fix-1.0.deb', contentBase64: samplePayload.toString('base64') },
    });
    assert.equal(stageRes.status, 201);
    const stageJson = (await stageRes.json()) as { staged: { filename: string; sha256: string } };

    // Unauthenticated & cross-tenant download must fail; Tenant A download includes strict headers + SHA-256
    assert.equal((await reqApi('/api/patch-repo/files/security-fix-1.0.deb')).status, 401);
    assert.equal((await reqApi('/api/patch-repo/files/security-fix-1.0.deb', { token: tenantBToken })).status, 404);

    const okDownload = await reqApi('/api/patch-repo/files/security-fix-1.0.deb', { token: tenantAToken });
    assert.equal(okDownload.status, 200);
    assert.equal(okDownload.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(okDownload.headers.get('x-patch-sha256'), stageJson.staged.sha256);
    assert.match(okDownload.headers.get('content-disposition') || '', /^attachment; filename="/);
    assert.deepEqual(Buffer.from(await okDownload.arrayBuffer()), samplePayload);

    // Enable Local Shared Folder mode (auto-enables per-update folder organization)
    const sharedCfgRes = await reqApi('/api/patch-repo/config', {
      method: 'PUT', token: tenantAToken,
      body: { patchRepoMode: 'shared', sharedPatchFolderPath: '\\\\FILESERVER\\PatchShare', localPatchRepoPath: tenantARepo },
    });
    assert.equal(sharedCfgRes.status, 200);
    const sharedCfgJson = (await sharedCfgRes.json()) as { settings: { patchRepoMode: string; sharedPatchFolderPath: string; organizeByUpdateFolders: boolean } };
    assert.equal(sharedCfgJson.settings.patchRepoMode, 'shared');
    assert.equal(sharedCfgJson.settings.organizeByUpdateFolders, true);
    assert.equal(sharedCfgJson.settings.sharedPatchFolderPath, '\\\\FILESERVER\\PatchShare');

    const impRes = await reqApi('/api/updates/import', {
      method: 'POST', token: tenantAToken,
      body: { externalId: 'CVE-2026-SHARED', title: 'Shared Folder App Update', updateType: 'Application Update', vendor: 'VendorX', severity: 'Important' },
    });
    assert.equal(impRes.status, 201);
    const impJson = (await impRes.json()) as { update: { id: string } };

    const nestedPayload = Buffer.from('shared-folder-installer-bytes');
    const nestedStageRes = await reqApi('/api/patch-repo/stage-file', {
      method: 'POST', token: tenantAToken,
      body: { filename: 'vendorx-patch.msi', updateId: impJson.update.id, contentBase64: nestedPayload.toString('base64') },
    });
    assert.equal(nestedStageRes.status, 201);
    const nestedStageJson = (await nestedStageRes.json()) as { staged: { relativePath?: string; folderName?: string } };
    assert.equal(nestedStageJson.staged.folderName, 'Application_Updates/CVE-2026-SHARED');
    assert.equal(nestedStageJson.staged.relativePath, 'Application_Updates/CVE-2026-SHARED/vendorx-patch.msi');

    const nestedDownload = await reqApi('/api/patch-repo/files/Application_Updates/CVE-2026-SHARED/vendorx-patch.msi', { token: tenantAToken });
    assert.equal(nestedDownload.status, 200);
    assert.deepEqual(Buffer.from(await nestedDownload.arrayBuffer()), nestedPayload);
    assert.equal((await reqApi('/api/patch-repo/files/..%2F..%2Fetc%2Fpasswd', { token: tenantAToken })).status, 400);
  });

  it('uses dedicated derived HMAC key (not raw connector bearer token) for connector job results', async () => {
    const regRes = await reqApi('/api/connectors', { method: 'POST', token: tenantAToken, body: { name: 'Site A Collector', site: 'HQ' } });
    assert.equal(regRes.status, 201);
    const regJson = (await regRes.json()) as { connector: { id: string }; token: string; payloadSigningKey: string };
    assert.ok(regJson.token.startsWith('ppc_'));
    assert.match(regJson.payloadSigningKey, /^[a-f0-9]{64}$/);
    assert.notEqual(regJson.payloadSigningKey, regJson.token);

    const jobId = 'job-hmac-test-1';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      db.jobs.unshift(makeJob({ id: jobId, connectorId: regJson.connector.id, state: 'Queued', idempotencyKey: 'idem-hmac-1' }));
      contextMod.persistDatabase();
    });

    const completedAt = new Date().toISOString();
    const summary = 'Inventory check completed safely';
    const signPayload = (ts: string, key: string) =>
      crypto.createHmac('sha256', key).update(JSON.stringify({ jobId, connectorId: regJson.connector.id, status: 'Completed', completedAt: ts, summary })).digest('hex');
    const connHeaders = { 'X-Connector-Token': regJson.token, 'X-Connector-Id': regJson.connector.id };

    assert.equal((await reqApi(`/api/connector/jobs/${jobId}/result`, { method: 'POST', headers: connHeaders, body: { status: 'Completed', completedAt, summary, signature: signPayload(completedAt, regJson.token) } })).status, 401);
    const staleAt = new Date(Date.now() - 25 * 60 * 60_000).toISOString();
    assert.equal((await reqApi(`/api/connector/jobs/${jobId}/result`, { method: 'POST', headers: connHeaders, body: { status: 'Completed', completedAt: staleAt, summary, signature: signPayload(staleAt, regJson.payloadSigningKey) } })).status, 400);
    assert.equal((await reqApi(`/api/connector/jobs/${jobId}/result`, { method: 'POST', headers: connHeaders, body: { status: 'Completed', completedAt, summary, signature: signPayload(completedAt, regJson.payloadSigningKey) } })).status, 200);
  });

  it('enforces scoped route body size limits', async () => {
    assert.equal((await reqApi('/api/settings', { method: 'PUT', token: tenantAToken, rawBody: JSON.stringify({ orgName: 'x'.repeat(2_500_000) }) })).status, 413);
    assert.equal(
      (await reqApi('/api/patch-repo/stage-file', { method: 'POST', token: tenantAToken, body: { filename: 'chunked-test.bin', contentBase64: Buffer.alloc(2_200_000, 65).toString('base64') } })).status,
      201
    );
  });

  it('verifies vault encryption tenant isolation, async chunked SHA-256 caching, URL validation, and audit filtering', async () => {
    const pwHash = vaultMod.hashPassword('SecretPassphrase#99');
    assert.equal(vaultMod.verifyPassword('SecretPassphrase#99', pwHash), true);
    assert.equal(vaultMod.verifyPassword('wrong-password', pwHash), false);

    vaultMod.storeVaultSecret('vk-test-1', 'ad-bind-secret-value', tenantAId);
    assert.equal(vaultMod.getVaultSecret('vk-test-1', tenantAId), 'ad-bind-secret-value');
    assert.equal(vaultMod.getVaultSecret('vk-test-1', tenantBId), null);

    const bigFile = path.join(tmpRoot, 'multi-chunk-patch.bin');
    fs.writeFileSync(bigFile, crypto.randomBytes(150 * 1024));
    assert.equal(await patchRepoMod.computeFileSha256Async(bigFile), patchRepoMod.computeFileSha256(bigFile));

    for (const badUrl of [
      'http://example.com/patch.bin', 'https://user:pass@example.com/patch.bin',
      'https://169.254.169.254/latest/meta-data/', 'https://127.0.0.1/admin',
      'https://10.20.30.40/secret', 'https://[::1]/local', 'https://localhost/test',
    ]) {
      await assert.rejects(() => ssoMod.validateAndResolveSafeHttpsUrl(badUrl, 'Test URL'));
    }

    const filtered = workspaceMod.filterAuditEvents(
      [
        { id: 'ev-1', timestamp: '2026-06-10T10:00:00.000Z', actorUserId: 'u-1', actorName: 'Alice Admin', actorRole: 'Administrator', action: 'PATCH_REPO_SCANNED', targetType: 'PatchRepository', targetId: 'repo', targetLabel: 'Central Repo', previousValue: '', newValue: '2 files', reason: 'Routine check', correlationId: 'corr-111' },
        { id: 'ev-2', timestamp: '2026-06-01T10:00:00.000Z', actorUserId: 'u-2', actorName: 'Bob Operator', actorRole: 'Operator', action: 'DEPLOYMENT_CREATED', targetType: 'Deployment', targetId: 'dep-1', targetLabel: 'Rollout', previousValue: '', newValue: 'Queued', reason: 'Monthly cycle', correlationId: 'corr-222' },
      ],
      { action: 'PATCH_REPO_SCANNED', search: 'alice', dateFrom: '2026-06-05' }
    );
    assert.equal(filtered.length, 1);
    assert.equal(filtered[0].id, 'ev-1');

    const isoFiltered = workspaceMod.filterAuditEvents(
      [
        { id: 'ev-iso-1', timestamp: '2026-12-15T10:00:00.000Z', actorUserId: 'u-1', actorName: 'Alice', actorRole: 'Administrator', action: 'TEST', targetType: 'Asset', targetId: 'a-1', targetLabel: 'HOST-1', previousValue: '', newValue: '', reason: '', correlationId: 'c-1' },
        { id: 'ev-iso-2', timestamp: '2026-12-15T18:00:00.000Z', actorUserId: 'u-1', actorName: 'Alice', actorRole: 'Administrator', action: 'TEST', targetType: 'Asset', targetId: 'a-2', targetLabel: 'HOST-2', previousValue: '', newValue: '', reason: '', correlationId: 'c-2' },
      ],
      { dateFrom: '2026-12-15T00:00:00.000Z', dateTo: '2026-12-15T12:00:00.000Z' }
    );
    assert.deepEqual(isoFiltered.map((e) => e.id), ['ev-iso-1']);
  });

  it('allows direct POST /api/uninstalls without read-only lock, allows sole-admin immediate executeNow, and preserves dual-admin segregation', async () => {
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const existingOnline = db.connectors.find((c) => c.status === 'Online');
      const connId = existingOnline?.id || 'conn-uninst-1';
      if (!existingOnline) db.connectors.push(makeConnector({ id: connId, name: 'Uninstall Test Collector', hostname: 'conn-u1', capabilities: ['Uninstall'] }));
      db.assets.push(makeAsset({ id: 'asset-uninst-1', hostname: 'CRIT-HOST-01', ipAddresses: ['10.20.0.10'], assetType: 'Windows Server', model: 'PowerEdge', osOrFirmwareVersion: 'Windows Server 2022', criticality: 'Critical', connectorId: connId }));
      db.installedSoftware.push(makeSoftware({ id: 'sw-u-1', assetId: 'asset-uninst-1', name: '7-Zip', vendor: 'Igor Pavlov', version: '24.08', source: 'Registry', sourceCategory: 'Registry' }));
      contextMod.persistDatabase();
    });

    const uninstBody = { packageName: '7-Zip', targetAssetIds: ['asset-uninst-1'], sourceCategory: 'Registry', reason: 'Remove utility', executeNow: true };

    const soleRes = await reqApi('/api/uninstalls', { method: 'POST', token: tenantAToken, body: uninstBody });
    assert.equal(soleRes.status, 201);
    const soleJson = (await soleRes.json()) as { uninstallJob: { status: string; requiredApprovals: number; approvedByUserIds: string[] } };
    assert.equal(soleJson.uninstallJob.requiredApprovals, 1);
    assert.equal(soleJson.uninstallJob.approvedByUserIds.length, 1);
    assert.equal(soleJson.uninstallJob.status, 'Running');

    storageMod.runInTenantContext(tenantAId, () => {
      contextMod.getDatabase().users.push({ id: 'adm-second-1', name: 'Second Admin', email: 'second@alphasec.test', role: 'Administrator', department: 'SecOps', active: true });
      contextMod.persistDatabase();
    });

    const dualRes = await reqApi('/api/uninstalls', { method: 'POST', token: tenantAToken, body: uninstBody });
    assert.equal(dualRes.status, 201);
    const dualJson = (await dualRes.json()) as { uninstallJob: { status: string; requiredApprovals: number } };
    assert.equal(dualJson.uninstallJob.requiredApprovals, 2);
    assert.equal(dualJson.uninstallJob.status, 'Pending Approval');
  });

  it('manages multi-protocol vaulted credentials, blocks secret disclosure, probes endpoints safely, and unlinks on delete', async () => {
    const protoRes = await reqApi('/api/credentials/protocols', { token: tenantAToken });
    assert.equal(protoRes.status, 200);
    const protoJson = (await protoRes.json()) as { protocols: Array<{ protocol: string }> };
    assert.equal(protoJson.protocols.length, 8);
    assert.ok(protoJson.protocols.some((p) => p.protocol === 'Domain User / Password'));

    const secretPrivateKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nTOP_SECRET_SSH_KEY_MATERIAL_987\n-----END OPENSSH PRIVATE KEY-----';
    const secretSudoPass = 'TOP_SECRET_SUDO_PASS_654';

    const createSshRes = await reqApi('/api/credentials', {
      method: 'POST', token: tenantAToken,
      body: {
        name: 'Prod Linux Root Key', protocol: 'SSH Ed25519', username: 'patchpilot', port: 22,
        privilegeEscalation: 'sudo', scope: 'Production Linux Fleet', rotationIntervalDays: 90,
        secrets: { privateKeyPem: secretPrivateKey, escalationPassword: secretSudoPass },
      },
    });
    assert.equal(createSshRes.status, 201);
    const sshJson = (await createSshRes.json()) as {
      credentialRef: { id: string; fingerprint?: string; keyVersion?: number; secretPresent?: boolean; privilegeEscalation?: string };
    };
    const sshId = sshJson.credentialRef.id;
    assert.ok(sshJson.credentialRef.fingerprint?.startsWith('sha256:'));
    assert.equal(sshJson.credentialRef.secretPresent, true);
    assert.equal(sshJson.credentialRef.privilegeEscalation, 'sudo');

    assert.equal((await reqApi('/api/credentials', {
      method: 'POST', token: tenantAToken,
      body: { name: 'Core Switch SNMP', protocol: 'SNMPv3', username: 'snmp-ops', snmpConfig: { securityLevel: 'authPriv', authProtocol: 'SHA-256', privProtocol: 'AES-128' }, secrets: { authPassphrase: 'auth-only-missing-priv' } },
    })).status, 400);

    for (const ep of ['/api/credentials', '/api/workspace']) {
      const text = await (await reqApi(ep, { token: tenantAToken })).text();
      assert.equal(text.includes('TOP_SECRET_SSH_KEY_MATERIAL_987'), false);
      assert.equal(text.includes('TOP_SECRET_SUDO_PASS_654'), false);
    }

    const tcpServer = net.createServer((sock) => sock.end());
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', () => resolve()));
    const tcpAddr = tcpServer.address();
    assert.ok(tcpAddr && typeof tcpAddr === 'object');

    try {
      assert.equal((await reqApi(`/api/credentials/${sshId}/test`, { method: 'POST', token: tenantAToken, body: { targetHost: '169.254.169.254', port: 80 } })).status, 400);
      const liveProbe = await reqApi(`/api/credentials/${sshId}/test`, { method: 'POST', token: tenantAToken, body: { targetHost: '127.0.0.1', port: tcpAddr.port } });
      assert.equal(liveProbe.status, 200);
      const probeJson = (await liveProbe.json()) as { ok: boolean; transportProbe: { tested: boolean; reachable: boolean; port: number } };
      assert.equal(probeJson.ok, true);
      assert.equal(probeJson.transportProbe.tested, true);
      assert.equal(probeJson.transportProbe.reachable, true);
      assert.equal(probeJson.transportProbe.port, tcpAddr.port);
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
    }

    const rotateRes = await reqApi(`/api/credentials/${sshId}/rotate`, {
      method: 'POST', token: tenantAToken,
      body: { secrets: { privateKeyPem: '-----BEGIN OPENSSH PRIVATE KEY-----\nROTATED_KEY_V2\n-----END OPENSSH PRIVATE KEY-----' }, reason: 'Quarterly key rotation' },
    });
    assert.equal(rotateRes.status, 200);
    const rotateJson = (await rotateRes.json()) as { credentialRef: { keyVersion: number; fingerprint: string } };
    assert.equal(rotateJson.credentialRef.keyVersion, 2);
    assert.notEqual(rotateJson.credentialRef.fingerprint, sshJson.credentialRef.fingerprint);

    const assignRes = await reqApi(`/api/credentials/${sshId}/assign`, { method: 'POST', token: tenantAToken, body: { assetIds: ['asset-uninst-1'], mode: 'replace' } });
    assert.equal(assignRes.status, 200);
    assert.equal(((await assignRes.json()) as { totalBound: number }).totalBound, 1);

    assert.equal((await reqApi('/api/users', { method: 'POST', token: tenantAToken, body: { name: 'Ops User', email: 'ops@alphasec.test', role: 'Operator', department: 'IT Ops', password: 'OperatorPass#2026' } })).status, 201);
    const loginOpRes = await reqApi('/api/auth/login', { method: 'POST', body: { email: 'ops@alphasec.test', password: 'OperatorPass#2026' } });
    assert.equal(loginOpRes.status, 200);
    const { token: opToken } = (await loginOpRes.json()) as { token: string };
    assert.equal((await reqApi('/api/credentials', { method: 'POST', token: opToken, body: { name: 'Unauthorized Token', protocol: 'Vendor API Token', secrets: { apiToken: 'tok-123' } } })).status, 403);

    const delRes = await reqApi(`/api/credentials/${sshId}`, { method: 'DELETE', token: tenantAToken });
    assert.equal(delRes.status, 200);
    const delJson = (await delRes.json()) as { ok: boolean; clearedAssets: number };
    assert.equal(delJson.ok, true);
    assert.equal(delJson.clearedAssets, 1);

    storageMod.runInTenantContext(tenantAId, () => {
      assert.equal(contextMod.getDatabase().assets.find((a) => a.id === 'asset-uninst-1')?.credentialRefId, null);
    });
  });

  it('uses vaulted credentials for remote & AD scans while keeping basic CIDR scan uncredentialed', async () => {
    const validToken = 'ULTRA_SECRET_SCAN_TOKEN_555';
    const seenAuthHeaders: string[] = [];

    const apiServer = http.createServer((req, res) => {
      const auth = String(req.headers.authorization || '');
      seenAuthHeaders.push(auth);
      res.writeHead(auth === `Bearer ${validToken}` ? 200 : 401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(auth === `Bearer ${validToken}` ? { FirmwareVersion: 'FW 9.4.2-Enterprise' } : { error: 'Invalid token' }));
    });
    await new Promise<void>((resolve) => apiServer.listen(0, '127.0.0.1', () => resolve()));
    const apiAddr = apiServer.address();
    assert.ok(apiAddr && typeof apiAddr === 'object');

    let credId = '';
    let adCredId = '';
    let testAssetId = '';
    let profileId = '';

    try {
      const createCredRes = await reqApi('/api/credentials', {
        method: 'POST', token: tenantAToken,
        body: { name: 'Edge Firewall API Token', protocol: 'Vendor API Token', useTls: false, port: apiAddr.port, endpointUrl: `http://127.0.0.1:${apiAddr.port}/api/v2/status`, scope: 'Network Infrastructure', secrets: { apiToken: validToken } },
      });
      assert.equal(createCredRes.status, 201);
      credId = ((await createCredRes.json()) as { credentialRef: { id: string } }).credentialRef.id;

      const createAssetRes = await reqApi('/api/assets', {
        method: 'POST', token: tenantAToken,
        body: { hostname: `fw-edge-test:${apiAddr.port}`, ipAddresses: ['127.0.0.1'], assetType: 'Firewall', connectionMethod: 'Vendor REST API', site: 'HQ', department: 'NetOps', environment: 'Production', criticality: 'High', credentialRefId: credId },
      });
      assert.equal(createAssetRes.status, 201);
      testAssetId = ((await createAssetRes.json()) as { asset: { id: string } }).asset.id;

      const scanRes = await reqApi('/api/assets/discover', { method: 'POST', token: tenantAToken, body: { assetIds: [testAssetId] } });
      assert.equal(scanRes.status, 200);
      const scanJson = (await scanRes.json()) as { discoveredCount: number; credentialedCount: number; authFailedCount: number };
      assert.equal(scanJson.discoveredCount, 1);
      assert.equal(scanJson.credentialedCount, 1);
      assert.equal(scanJson.authFailedCount, 0);
      assert.equal(seenAuthHeaders[0], `Bearer ${validToken}`);

      storageMod.runInTenantContext(tenantAId, () => {
        const db = contextMod.getDatabase();
        const scannedAsset = db.assets.find((a) => a.id === testAssetId)!;
        assert.equal(scannedAsset.connectorHealth, 'Healthy');
        assert.equal(scannedAsset.osOrFirmwareVersion, 'FW 9.4.2-Enterprise');
        assert.equal(db.credentialRefs.find((c) => c.id === credId)!.lastVerifiedStatus, 'Verified');
      });

      await reqApi(`/api/credentials/${credId}/rotate`, { method: 'POST', token: tenantAToken, body: { secrets: { apiToken: 'WRONG_SECRET_999' } } });
      const badScanRes = await reqApi('/api/assets/discover', { method: 'POST', token: tenantAToken, body: { assetIds: [testAssetId] } });
      assert.equal(badScanRes.status, 200);
      const badScanJson = (await badScanRes.json()) as { discoveredCount: number; unreachableCount: number; authFailedCount: number };
      assert.equal(badScanJson.discoveredCount, 0);
      assert.equal(badScanJson.unreachableCount, 1);
      assert.equal(badScanJson.authFailedCount, 1);

      storageMod.runInTenantContext(tenantAId, () => {
        const db = contextMod.getDatabase();
        const failedAsset = db.assets.find((a) => a.id === testAssetId)!;
        assert.equal(failedAsset.connectorHealth, 'Unreachable');
        assert.match(failedAsset.discoveryError || '', /401/);
        assert.equal(failedAsset.discoveryError?.includes('WRONG_SECRET_999'), false);
        assert.equal(db.credentialRefs.find((c) => c.id === credId)!.lastVerifiedStatus, 'Failed');
      });

      assert.equal((await reqApi('/api/assets/domain-scan', { method: 'POST', token: tenantAToken, body: { mode: 'ad', domain: 'corp.example.com', adCredentialRefId: 'cred-does-not-exist' } })).status, 400);

      const createAdCredRes = await reqApi('/api/credentials', {
        method: 'POST', token: tenantAToken,
        body: { name: 'AD ReadOnly Bind', protocol: 'AD / LDAP Bind', username: 'CN=svc-ldap,DC=corp,DC=example,DC=com', domain: 'corp.example.com', useTls: true, port: 636, scope: 'AD Directory', secrets: { password: 'AD_SECRET_DO_NOT_LEAK_777' } },
      });
      assert.equal(createAdCredRes.status, 201);
      adCredId = ((await createAdCredRes.json()) as { credentialRef: { id: string } }).credentialRef.id;

      const profRes = await reqApi('/api/discovery-profiles', { method: 'POST', token: tenantAToken, body: { name: 'Corp AD Profile', request: { mode: 'ad', domain: 'corp.example.com', adCredentialRefId: adCredId } } });
      assert.equal(profRes.status, 201);
      const profJson = (await profRes.json()) as { profile: { id: string; request: { adCredentialRefId?: string } } };
      profileId = profJson.profile.id;
      assert.equal(profJson.profile.request.adCredentialRefId, adCredId);

      const cidrRes = await reqApi('/api/assets/domain-scan', { method: 'POST', token: tenantAToken, body: { mode: 'subnet', cidr: '127.0.0.1/32', ports: [apiAddr.port], timeoutMs: 250, adCredentialRefId: adCredId } });
      assert.equal(cidrRes.status, 200);
      const cidrJson = (await cidrRes.json()) as { mode: string; cidrScanned: string };
      assert.equal(cidrJson.mode, 'subnet');
      assert.equal(cidrJson.cidrScanned, '127.0.0.1/32');
    } finally {
      if (profileId) await reqApi(`/api/discovery-profiles/${profileId}`, { method: 'DELETE', token: tenantAToken });
      if (credId) await reqApi(`/api/credentials/${credId}`, { method: 'DELETE', token: tenantAToken });
      if (adCredId) await reqApi(`/api/credentials/${adCredId}`, { method: 'DELETE', token: tenantAToken });
      await new Promise<void>((resolve) => apiServer.close(() => resolve()));
    }
  });

  it('supports laptops, VMs, mobile endpoints, department/criticality grouping rules, and auto-discovery sweeps', async () => {
    assert.equal((await reqApi('/api/auto-group-rules', { method: 'POST', token: tenantAToken, body: { name: 'Lab Separation Rule', field: 'environment', op: 'equals', pattern: 'Lab', targetGroup: 'Test & Lab Machines', addTag: 'non-prod', runNow: true } })).status, 201);
    assert.equal((await reqApi('/api/auto-group-rules', { method: 'POST', token: tenantAToken, body: { name: 'Invalid Field', field: 'unsupportedField', op: 'equals', pattern: 'x', targetGroup: 'Y' } })).status, 400);

    const createdLaptopRes = await reqApi('/api/assets', {
      method: 'POST', token: tenantAToken,
      body: { hostname: 'macbook-qa-01', ipAddresses: ['10.99.1.44'], assetType: 'macOS Laptop', osOrFirmwareVersion: 'macOS 15.2 Sequoia', department: 'QA Engineering', environment: 'Lab', criticality: 'Low' },
    });
    assert.equal(createdLaptopRes.status, 201);
    const createdLaptopJson = (await createdLaptopRes.json()) as { asset: { assetType: string; groupTag?: string } };
    assert.equal(createdLaptopJson.asset.assetType, 'macOS Laptop');
    assert.equal(createdLaptopJson.asset.groupTag, 'Test & Lab Machines');

    const settingsRes = await reqApi('/api/settings', {
      method: 'PUT', token: tenantAToken,
      body: { autoDiscoveryIntervalHours: 12, autoDiscoveryCidrs: '127.0.0.1/32', autoImportDiscoveredHosts: false, lastAutoDiscoveryAt: '1999-01-01T00:00:00.000Z' },
    });
    assert.equal(settingsRes.status, 200);
    const settingsJson = (await settingsRes.json()) as { settings: { autoDiscoveryIntervalHours?: number; autoDiscoveryCidrs?: string; lastAutoDiscoveryAt?: string | null } };
    assert.equal(settingsJson.settings.autoDiscoveryIntervalHours, 12);
    assert.equal(settingsJson.settings.autoDiscoveryCidrs, '127.0.0.1/32');
    assert.notEqual(settingsJson.settings.lastAutoDiscoveryAt, '1999-01-01T00:00:00.000Z');

    const sweepRes = await reqApi('/api/assets/auto-discovery/run', { method: 'POST', token: tenantAToken, body: { cidrOverride: '127.0.0.1/32', autoEnroll: false } });
    assert.equal(sweepRes.status, 200);
    const sweepJson = (await sweepRes.json()) as { result: { cidrsScanned: string[]; totalFound: number; summary: string }; settings: { lastAutoDiscoveryAt: string | null } };
    assert.deepEqual(sweepJson.result.cidrsScanned, ['127.0.0.1/32']);
    assert.equal(typeof sweepJson.result.totalFound, 'number');
    assert.match(sweepJson.result.summary, /Scanned 127\.0\.0\.1\/32:/);
    assert.ok(sweepJson.settings.lastAutoDiscoveryAt);
  });

  it('persists Active Directory sub-groups while skipping AD OU paths, security groups, and manufacturer on domain-import', async () => {
    const importRes = await reqApi('/api/assets/domain-import', {
      method: 'POST', token: tenantAToken,
      body: {
        hosts: [makeDomainHost({
          id: 'ad-host-1', hostname: 'FIN-PC-101', fqdn: 'fin-pc-101.corp.local', ip: '10.40.1.101',
          osHint: 'Windows 11 Enterprise', osVersion: '10.0 (22631)', suggestedAssetType: 'Windows Desktop',
          ouGroup: 'Workstations', subGroup: 'Finance', ouPath: 'Workstations / Finance',
          distinguishedName: 'CN=FIN-PC-101,OU=Finance,OU=Workstations,DC=corp,DC=local',
          adSite: 'HQ-Floor3', adDepartment: 'Finance', adDescription: 'Accounting Workstation',
          adManagedBy: 'CFO IT Lead', adGroups: ['Win11-Workstations', 'Finance-Dept'],
          lastLogon: '2026-10-01T10:00:00.000Z', openPorts: [445, 5985], reachable: true,
        })],
      },
    });
    assert.equal(importRes.status, 201);
    assert.equal(((await importRes.json()) as { createdCount: number }).createdCount, 1);

    const listRes = await reqApi('/api/assets?search=FIN-PC-101', { token: tenantAToken });
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as {
      items: Array<{ id: string; hostname: string; groupTag?: string; subGroupTag?: string; site: string; department: string; owner: string; manufacturer?: string; adMetadata?: { ouPath?: string | null; securityGroups?: string[] } | null }>;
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

    const patchRes = await reqApi(`/api/assets/${imported.id}`, { method: 'PATCH', token: tenantAToken, body: { subGroupTag: 'Finance / Win11-Pilot' } });
    assert.equal(patchRes.status, 200);
    assert.equal(((await patchRes.json()) as { asset: { subGroupTag?: string } }).asset.subGroupTag, 'Finance / Win11-Pilot');

    assert.equal((await reqApi('/api/assets/bulk-update', { method: 'POST', token: tenantAToken, body: { assetIds: [imported.id], subGroupTag: 'Finance / Broad' } })).status, 200);
    const listAfterJson = (await (await reqApi('/api/assets?search=FIN-PC-101', { token: tenantAToken })).json()) as { items: Array<{ id: string; subGroupTag?: string }> };
    assert.equal(listAfterJson.items.find((a) => a.id === imported.id)?.subGroupTag, 'Finance / Broad');
  });

  it('POST /api/assets/discover validates inline domain credentials and never persists or logs secrets', async () => {
    const assetsRes = await reqApi('/api/assets?search=FIN-PC-101', { token: tenantAToken });
    assert.equal(assetsRes.status, 200);
    const targetAsset = ((await assetsRes.json()) as { items: Array<{ id: string }> }).items[0];
    assert.ok(targetAsset);

    const noSelectionOmitted = await reqApi('/api/assets/discover', { method: 'POST', token: tenantAToken, body: {} });
    assert.equal(noSelectionOmitted.status, 400);
    assert.equal(((await noSelectionOmitted.json()) as { code?: string }).code, 'NO_ASSETS_SELECTED');

    const noSelectionEmpty = await reqApi('/api/assets/discover', { method: 'POST', token: tenantAToken, body: { assetIds: [] } });
    assert.equal(noSelectionEmpty.status, 400);
    const noSelJson = (await noSelectionEmpty.json()) as { code?: string; error?: string };
    assert.equal(noSelJson.code, 'NO_ASSETS_SELECTED');
    assert.match(noSelJson.error || '', /No devices selected/i);

    assert.equal((await reqApi('/api/assets/discover', { method: 'POST', token: tenantAToken, body: { assetIds: [targetAsset.id], domainUsername: 'CORP\\svc-scan' } })).status, 400);
    assert.equal((await reqApi('/api/assets/discover', { method: 'POST', token: tenantAToken, body: { assetIds: [targetAsset.id], domainUsername: 'CORP\\admin;whoami', domainPassword: 'SuperSecretValue!99' } })).status, 400);

    const sentinelSecret = 'EphemeralTestSecret!42';
    const okRes = await reqApi('/api/assets/discover', { method: 'POST', token: tenantAToken, body: { assetIds: [targetAsset.id], domainUsername: 'CORP\\svc-scan', domainPassword: sentinelSecret } });
    assert.equal(okRes.status, 200);
    assert.equal(((await okRes.json()) as { credentialedCount?: number }).credentialedCount, 1);

    const wsText = await (await reqApi('/api/workspace', { token: tenantAToken })).text();
    assert.ok(!wsText.includes(sentinelSecret), 'Plaintext domain password leaked into workspace');
    assert.ok(!wsText.includes('ephemeral-domain'), 'Ephemeral credential ID persisted into workspace');
  });

  it('POST /api/uninstalls validates inline domain credentials and never leaks secrets', async () => {
    const targetAsset = ((await (await reqApi('/api/assets?search=FIN-PC-101', { token: tenantAToken })).json()) as { items: Array<{ id: string }> }).items[0];
    assert.ok(targetAsset);

    const baseBody = { packageName: 'Action1 Agent', targetAssetIds: [targetAsset.id], reason: 'Remove duplicate agent', executeNow: true };
    assert.equal((await reqApi('/api/uninstalls', { method: 'POST', token: tenantAToken, body: { ...baseBody, domainUsername: 'CORP\\svc-uninst' } })).status, 400);
    assert.equal((await reqApi('/api/uninstalls', { method: 'POST', token: tenantAToken, body: { ...baseBody, domainUsername: 'CORP\\admin;whoami', domainPassword: 'SecretValue!99' } })).status, 400);

    const sentinelSecret = 'UninstallEphemeralSecret!88';
    const asyncRes = await reqApi('/api/uninstalls', { method: 'POST', token: tenantAToken, body: { ...baseBody, asyncExecution: true, domainUsername: 'CORP\\svc-uninst', domainPassword: sentinelSecret } });
    assert.equal(asyncRes.status, 201);
    const asyncJson = (await asyncRes.json()) as { uninstallJob: { id: string } };
    assert.ok(asyncJson.uninstallJob?.id);

    const pollRes = await reqApi(`/api/uninstalls/${asyncJson.uninstallJob.id}`, { token: tenantAToken });
    assert.equal(pollRes.status, 200);
    const pollJson = (await pollRes.json()) as { uninstallJob: { id: string } };
    assert.equal(pollJson.uninstallJob.id, asyncJson.uninstallJob.id);
    assert.equal((await reqApi('/api/uninstalls/nonexistent-uninstall-id', { token: tenantAToken })).status, 404);

    const wsText = await (await reqApi('/api/workspace', { token: tenantAToken })).text();
    assert.ok(!wsText.includes(sentinelSecret), 'Plaintext domain password leaked into workspace');
    assert.ok(!wsText.includes('ephemeral-domain'), 'Ephemeral credential ID persisted into workspace');
  });

  it('does not import manufacturer via CSV import or manual asset create, and exposes activity stop endpoints', async () => {
    assert.equal(
      (await reqApi('/api/assets/import-csv', { method: 'POST', token: tenantAToken, body: { rows: [{ hostname: 'CSV-NO-MFG-01', ip: '10.90.1.50', assetType: 'Windows Desktop', manufacturer: 'ShouldNotImport' }] } })).status,
      201
    );

    const listRes = await reqApi('/api/assets?search=CSV-NO-MFG-01', { token: tenantAToken });
    assert.equal(listRes.status, 200);
    const row = ((await listRes.json()) as { items: Array<{ hostname: string; manufacturer: string }> }).items.find((a) => a.hostname === 'CSV-NO-MFG-01');
    assert.ok(row);
    assert.equal(row.manufacturer, '');

    assert.equal((await reqApi('/api/activity/nonexistent-id/stop', { method: 'POST', token: tenantAToken })).status, 404);
    const stopAll = await reqApi('/api/activity/stop-all', { method: 'POST', token: tenantAToken });
    assert.equal(stopAll.status, 200);
    assert.equal(((await stopAll.json()) as { ok: boolean }).ok, true);
  });

  it('installs MSI with SentinelOne site token and additional args while masking secrets', async () => {
    let testAssetId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      testAssetId = db.assets.find((a) => a.hostname === 'CSV-NO-MFG-01')?.id || '';
      if (!db.credentialRefs.some((c) => vaultMod.hasVaultSecret(c.vaultKeyId, tenantAId))) {
        vaultMod.storeVaultSecret('vk-msi-seed-1', JSON.stringify({ password: 'MsiVaultPassword!1' }), tenantAId);
        db.credentialRefs.push({
          id: 'cred-msi-seed-1',
          name: 'MSI Seed Credential',
          protocol: 'Domain User / Password',
          username: 'svc-msi',
          domain: 'CORP',
          scope: 'All Assets',
          vaultKeyId: 'vk-msi-seed-1',
          secretPresent: true,
          rotatedAt: new Date().toISOString(),
        });
        contextMod.persistDatabase();
      }
    });
    assert.ok(testAssetId, 'Expected CSV-NO-MFG-01 to exist');

    assert.equal((await reqApi(`/api/assets/${testAssetId}/install-msi`, { method: 'POST', token: tenantAToken, body: { filename: 'not-an-msi.exe', contentBase64: 'abc' } })).status, 400);
    assert.equal((await reqApi(`/api/assets/${testAssetId}/install-msi`, { method: 'POST', token: tenantAToken, body: { filename: 'installer.msi' } })).status, 400);

    const rawSecretToken = 'eyJ1cmwiOiAiaHR0cHM6Ly91c2VhMS0wMDMuc2VudGluZWxvbmUubmV0IiwgInNpdGVfa2V5IjogIjEyMzQ1NiJ9';
    const installRes = await reqApi(`/api/assets/${testAssetId}/install-msi`, {
      method: 'POST', token: tenantAToken,
      body: {
        filename: 'SentinelAgent_Windows_v23_1.msi', contentBase64: Buffer.from('mock-sentinel-binary').toString('base64'),
        packageName: 'SentinelOne Agent', siteToken: `SITE_TOKEN="${rawSecretToken}"`, additionalArgs: 'ALLUSERS=1 REBOOT=ReallySuppress',
      },
    });
    assert.equal(installRes.status, 201);
    const installJson = (await installRes.json()) as { ok: boolean; verified: boolean; status: string; message: string; commandExecuted: string; logs: string[] };
    assert.equal(installJson.ok, true);
    assert.equal(installJson.verified, false, 'Should NOT claim verified/success until confirmed');
    assert.ok(installJson.status === 'dispatched' || installJson.status === 'pending_verification', `Expected dispatched or pending_verification, got ${installJson.status}`);
    assert.ok(installJson.message.includes('Site Token applied'));
    assert.equal(installJson.message.includes('Successfully installed'), false, 'Must not say Successfully installed until confirmed');

    assert.ok(installJson.commandExecuted.includes('SITE_TOKEN="eyJ1cm...NiJ9"'));
    assert.equal(installJson.commandExecuted.includes(rawSecretToken), false);
    assert.ok(installJson.commandExecuted.includes('ALLUSERS=1'));
    assert.ok(installJson.commandExecuted.includes('/qn'));
    assert.ok(installJson.commandExecuted.includes('/norestart'));

    storageMod.runInTenantContext(tenantAId, () => {
      const audit = contextMod.getDatabase().auditLog.find((ev) => ev.action === 'MSI_INSTALLED_ON_ASSET' && ev.targetId === testAssetId);
      assert.ok(audit, 'Audit entry should be recorded');
      assert.ok(audit.newValue.includes('Token Provided'));
      assert.ok(audit.newValue.includes('Awaiting Verification'));
      assert.equal(audit.newValue.includes(rawSecretToken), false);
    });

    const unverifiedCheck = await reqApi(`/api/assets/${testAssetId}/verify-software`, { method: 'POST', token: tenantAToken, body: { search: 'Sentinel' } });
    assert.equal(unverifiedCheck.status, 200);
    assert.equal(((await unverifiedCheck.json()) as { verified: boolean }).verified, false);

    const confirmRes = await reqApi(`/api/assets/${testAssetId}/confirm-software`, { method: 'POST', token: tenantAToken, body: { name: 'Sentinel Agent', version: '26.2.3.158', vendor: 'SentinelOne, Inc.' } });
    assert.equal(confirmRes.status, 200);
    const confirmJson = (await confirmRes.json()) as { verified: boolean; message: string };
    assert.equal(confirmJson.verified, true);
    assert.ok(confirmJson.message.includes('Installation confirmed'));

    const verifiedCheck = await reqApi(`/api/assets/${testAssetId}/verify-software`, { method: 'POST', token: tenantAToken, body: { search: 'Sentinel' } });
    assert.equal(verifiedCheck.status, 200);
    const verifiedJson = (await verifiedCheck.json()) as { verified: boolean; message: string };
    assert.equal(verifiedJson.verified, true);
    assert.ok(verifiedJson.message.includes('Installation confirmed'));
  });

  it('runs end-to-end flow: auto-binds default credential on manual asset create and exposes live pendingUpdates in patch-repo status', async () => {
    // 1. Create a vaulted credential in tenant A
    const credRes = await reqApi('/api/credentials', {
      method: 'POST',
      token: tenantAToken,
      body: {
        name: 'E2E Default WinRM Cred',
        protocol: 'Domain User / Password',
        username: 'svc-e2e',
        scope: 'All Managed Endpoints',
        secrets: { password: 'E2eVaultPassword!99' },
      },
    });
    assert.equal(credRes.status, 201);
    const defaultCredId = ((await credRes.json()) as { credentialRef: { id: string } }).credentialRef.id;

    // 2. Manual asset with omitted credentialRefId should auto-bind to the tenant default credential
    const manualRes = await reqApi('/api/assets', {
      method: 'POST',
      token: tenantAToken,
      body: { hostname: 'E2E-AUTO-CRED-01', ipAddresses: ['10.200.1.15'], assetType: 'Windows Desktop' },
    });
    assert.equal(manualRes.status, 201);
    const createdAuto = ((await manualRes.json()) as { asset: { id: string; credentialRefId: string | null } }).asset;
    assert.ok(createdAuto.credentialRefId, 'Expected manual asset to auto-bind a vaulted credential');

    // Explicit null opts out cleanly
    const optOutRes = await reqApi('/api/assets', {
      method: 'POST',
      token: tenantAToken,
      body: { hostname: 'E2E-NO-CRED-01', ipAddresses: ['10.200.1.16'], assetType: 'Windows Desktop', credentialRefId: null },
    });
    assert.equal(optOutRes.status, 201);
    const createdOptOut = ((await optOutRes.json()) as { asset: { id: string; credentialRefId: string | null } }).asset;
    assert.equal(createdOptOut.credentialRefId, null);

    // 3. Seed live Windows Update finding on the asset & verify /api/patch-repo/status auto-promotes it
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const target = db.assets.find((a) => a.id === createdAuto.id);
      assert.ok(target);
      target.pendingUpdatesScannedAt = new Date().toISOString();
      target.pendingUpdates = [
        {
          id: 'pu-e2e-kb',
          category: 'OS Patch',
          title: '2026-12 Cumulative Update for Windows (KB5099999)',
          kbId: 'KB5099999',
          source: 'Windows Update',
          rebootRequired: true,
        },
      ];
      contextMod.persistDatabase();
    });

    const repoStatusRes = await reqApi('/api/patch-repo/status', { token: tenantAToken });
    assert.equal(repoStatusRes.status, 200);
    const repoStatus = (await repoStatusRes.json()) as {
      requiredPatchManifest: Array<{ externalId: string; updateId: string; affectedAssets: number }>;
    };
    assert.ok(
      repoStatus.requiredPatchManifest.some((m) => m.externalId === 'KB5099999' && m.affectedAssets >= 1),
      'Expected GET /api/patch-repo/status to include promoted live Windows Update KB'
    );

    const wsRes = await reqApi('/api/workspace', { token: tenantAToken });
    assert.equal(wsRes.status, 200);
    const ws = (await wsRes.json()) as {
      updates: Array<{ id: string; externalId: string }>;
      assetUpdates: Array<{ assetId: string; updateId: string; status: string }>;
    };
    const kbUpd = ws.updates.find((u) => u.externalId === 'KB5099999');
    assert.ok(kbUpd);
    const kbAu = ws.assetUpdates.find((au) => au.assetId === createdAuto.id && au.updateId === kbUpd.id);
    assert.equal(kbAu?.status, 'Pending');
    assert.ok(defaultCredId);
  });

  it('disables auth bypass in NODE_ENV=production, sanitizes MSI filenames, and enforces deployment governance controls', async () => {
    const prevNodeEnv = process.env.NODE_ENV;
    const prevReqAuth = process.env.PATCHPILOT_REQUIRE_AUTH;
    try {
      process.env.NODE_ENV = 'production';
      delete process.env.PATCHPILOT_REQUIRE_AUTH;
      assert.equal(middlewareMod.isAuthBypassed(), false, 'Production must always enforce authentication');

      process.env.PATCHPILOT_REQUIRE_AUTH = 'false';
      assert.equal(middlewareMod.isAuthBypassed(), false, 'Production must ignore PATCHPILOT_REQUIRE_AUTH=false');
    } finally {
      process.env.NODE_ENV = prevNodeEnv;
      if (prevReqAuth === undefined) delete process.env.PATCHPILOT_REQUIRE_AUTH;
      else process.env.PATCHPILOT_REQUIRE_AUTH = prevReqAuth;
    }

    let targetAssetId = '';
    let targetUpdateId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const asset = db.assets[0];
      assert.ok(asset);
      asset.criticality = 'Critical';
      asset.environment = 'Production';
      targetAssetId = asset.id;

      const nonFwUpdate = db.updates.find((u) => u.updateType !== 'Firmware') || db.updates[0];
      assert.ok(nonFwUpdate);
      nonFwUpdate.severity = 'Critical';
      nonFwUpdate.knownExploited = true;
      targetUpdateId = nonFwUpdate.id;

      db.settings.requireCentralRepoOnly = false;
      contextMod.persistDatabase();
    });
    assert.ok(targetAssetId && targetUpdateId);

    const traversalRes = await reqApi(`/api/assets/${targetAssetId}/install-msi`, {
      method: 'POST',
      token: tenantAToken,
      body: {
        filename: '../../../etc/cron.d/AgentInstall.msi',
        contentBase64: Buffer.from('mock-msi').toString('base64'),
      },
    });
    assert.equal(traversalRes.status, 201);
    const traversalJson = (await traversalRes.json()) as { commandExecuted: string };
    assert.equal(traversalJson.commandExecuted.includes('..'), false, 'MSI command must strip path traversal');
    assert.ok(traversalJson.commandExecuted.includes('AgentInstall.msi'));

    const missingReasonRes = await reqApi('/api/deployments', {
      method: 'POST',
      token: tenantAToken,
      body: {
        name: 'Override Without Justification',
        updateId: targetUpdateId,
        targetAssetIds: [targetAssetId],
        outsideWindowOverride: true,
        overrideReason: 'no',
      },
    });
    assert.equal(missingReasonRes.status, 400);

    // Ensure 2 active Administrator users exist in tenantA so Critical Production enforces dual control
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      if (!db.users.some((u) => u.id === 'usr-second-admin')) {
        db.users.push({
          id: 'usr-second-admin',
          tenantId: tenantAId,
          name: 'Second Approver',
          email: 'approver2@tenanta.local',
          role: 'Administrator',
          department: 'Security',
          active: true,
          passwordSet: true,
        });
        contextMod.persistDatabase();
      }
    });

    const critDeployRes = await reqApi('/api/deployments', {
      method: 'POST',
      token: tenantAToken,
      body: {
        name: 'Critical Prod Dual Control Rollout',
        updateId: targetUpdateId,
        targetAssetIds: [targetAssetId],
        outsideWindowOverride: true,
        overrideReason: 'Emergency out-of-band security mitigation',
      },
    });
    assert.equal(critDeployRes.status, 201);
    const critJson = (await critDeployRes.json()) as {
      deployment: { id: string; status: string };
      approval: { requiredApprovals: number; status: string; decisions: unknown[] };
    };
    assert.equal(critJson.deployment.status, 'Paused');
    assert.equal(critJson.approval.requiredApprovals, 2);
    assert.equal(critJson.approval.status, 'Pending');
    assert.equal(critJson.approval.decisions.length, 0);
  });

  it('rejects invalid install-msi inputs cleanly and forwards async errors to JSON error handler', async () => {
    let targetAssetId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      targetAssetId = contextMod.getDatabase().assets[0]?.id || '';
    });
    assert.ok(targetAssetId);

    const badCredRes = await reqApi(`/api/assets/${targetAssetId}/install-msi`, {
      method: 'POST',
      token: tenantAToken,
      body: {
        filename: 'AgentSetup.msi',
        contentBase64: Buffer.from('mock-msi').toString('base64'),
        credentialRefId: 'cred-does-not-exist',
      },
    });
    assert.equal(badCredRes.status, 400);
    const badCredJson = (await badCredRes.json()) as { error?: string };
    assert.match(badCredJson.error || '', /Credential/i);

    const emptyPayloadRes = await reqApi(`/api/assets/${targetAssetId}/install-msi`, {
      method: 'POST',
      token: tenantAToken,
      body: {
        filename: 'AgentSetup.msi',
        contentBase64: '====',
      },
    });
    assert.equal(emptyPayloadRes.status, 400);
    const emptyPayloadJson = (await emptyPayloadRes.json()) as { error?: string };
    assert.match(emptyPayloadJson.error || '', /0 bytes|empty/i);

    // Malformed JSON hits Express error handler inside createApiApp and returns JSON rather than HTML
    const badJsonRes = await reqApi('/api/settings', {
      method: 'PUT',
      token: tenantAToken,
      rawBody: '{"brokenJson": ',
    });
    assert.equal(badJsonRes.status, 400);
    assert.match(badJsonRes.headers.get('content-type') || '', /application\/json/i);
    const badJsonBody = (await badJsonRes.json()) as { error?: string };
    assert.ok(badJsonBody.error);

    // asyncHandler forwards rejected promises from async handlers directly to Express next(err)
    let forwardedErr: unknown = null;
    const wrapped = middlewareMod.asyncHandler(async () => {
      throw new Error('async-boom');
    });
    wrapped(
      {} as Parameters<typeof wrapped>[0],
      {} as Parameters<typeof wrapped>[1],
      (err?: unknown) => {
        forwardedErr = err;
      }
    );
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(forwardedErr instanceof Error);
    assert.equal((forwardedErr as Error).message, 'async-boom');
  });

  it('validates deployment execute credentials and never leaks inline domain secrets to workspace or audit logs', async () => {
    let depId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const dep = db.deployments[0];
      assert.ok(dep);
      dep.status = 'Queued';
      dep.outsideWindowOverride = true;
      dep.overrideReason = 'Test execution credential validation';
      const appr = db.approvals.find((a) => a.deploymentId === dep.id);
      if (appr) appr.status = 'Approved';
      depId = dep.id;
      contextMod.persistDatabase();
    });
    assert.ok(depId);

    const badCredRes = await reqApi(`/api/deployments/${depId}/execute`, {
      method: 'POST',
      token: tenantAToken,
      body: { credentialRefId: 'cred-nonexistent' },
    });
    assert.equal(badCredRes.status, 400);
    assert.match(((await badCredRes.json()) as { error?: string }).error || '', /credential/i);

    const halfDomainRes = await reqApi(`/api/deployments/${depId}/execute`, {
      method: 'POST',
      token: tenantAToken,
      body: { domainUsername: 'CORP\\deployadmin' },
    });
    assert.equal(halfDomainRes.status, 400);
    assert.match(((await halfDomainRes.json()) as { error?: string }).error || '', /both a domain username and password/i);

    const unsafeUserRes = await reqApi(`/api/deployments/${depId}/execute`, {
      method: 'POST',
      token: tenantAToken,
      body: { domainUsername: 'admin;calc.exe', domainPassword: 'ValidPassword#1' },
    });
    assert.equal(unsafeUserRes.status, 400);
    assert.match(((await unsafeUserRes.json()) as { error?: string }).error || '', /Invalid domain username/i);

    const execSecret = 'EphemeralDeploySecret#9988';
    const validExecRes = await reqApi(`/api/deployments/${depId}/execute`, {
      method: 'POST',
      token: tenantAToken,
      body: { domainUsername: 'CORP\\deployadmin', domainPassword: execSecret },
    });
    // In Linux container test, target execution proceeds past credential validation (either dispatches/succeeds or reports target/connector status, never 400 on cred validation)
    const validExecText = await validExecRes.text();
    assert.doesNotMatch(validExecText, /Provide both a domain username and password|Invalid domain username|Selected credential profile was not found/i);
    assert.equal(validExecText.includes(execSecret), false, 'Execution response must never echo ephemeral password');

    const wsText = await (await reqApi('/api/workspace', { token: tenantAToken })).text();
    assert.equal(wsText.includes(execSecret), false, 'Workspace payload must never contain ephemeral password');
    assert.equal(wsText.includes('ephemeral-domain'), false, 'Workspace must never persist synthetic ephemeral credential ids');
  });

  it('blocks all scanning and task endpoints with HTTP 400 CREDENTIALS_REQUIRED when credentials are empty', async () => {
    let emptyAssetId = '';
    storageMod.runInTenantContext(tenantBId, () => {
      const db = contextMod.getDatabase();
      db.credentialRefs = [];
      const existing = db.assets[0];
      if (existing) {
        emptyAssetId = existing.id;
      } else {
        emptyAssetId = 'ast-empty-cred-1';
        db.assets.push(makeAsset({ id: emptyAssetId, hostname: 'EMPTY-CRED-HOST', ipAddresses: ['10.90.0.10'] }));
      }
      contextMod.persistDatabase();
    });

    const checks: Array<[string, string, unknown]> = [
      ['POST', '/api/assets/discover-local', {}],
      ['POST', '/api/assets/discover', { assetIds: [emptyAssetId] }],
      ['POST', '/api/assets/domain-scan', { mode: 'subnet', cidr: '127.0.0.1/32' }],
      ['POST', '/api/assets/domain-scan/jobs', { mode: 'subnet', cidr: '127.0.0.1/32' }],
      ['POST', '/api/assets/auto-discovery/run', { cidrOverride: '127.0.0.1/32' }],
      ['POST', '/api/patch-repo/scan', {}],
      ['POST', '/api/patch-repo/collect', {}],
      ['POST', '/api/patch-repo/stage-file', { filename: 'x.msu', contentBase64: Buffer.from('abc').toString('base64') }],
      ['POST', '/api/patch-repo/collect-url', { url: 'https://example.com/p.msu' }],
      ['POST', '/api/backups/capture', { assetIds: [emptyAssetId] }],
      ['POST', '/api/uninstalls', { packageName: '7-Zip', targetAssetIds: [emptyAssetId], reason: 'test' }],
      ['POST', '/api/deployments/dep-any/execute', {}],
      ['POST', '/api/deployments/dep-any/reboot-verify', {}],
      ['POST', '/api/deployments/dep-any/rollback', {}],
      ['POST', `/api/assets/${emptyAssetId}/install-msi`, { filename: 'test.msi', contentBase64: Buffer.from('abc').toString('base64') }],
      ['POST', `/api/assets/${emptyAssetId}/verify-software`, { search: 'Sentinel' }],
    ];

    for (const [method, url, body] of checks) {
      const res = await reqApi(url, { method, token: tenantBToken, body });
      assert.equal(res.status, 400, `${method} ${url} should return 400 when credentials are empty`);
      const json = (await res.json()) as { code?: string; error?: string };
      assert.equal(json.code, 'CREDENTIALS_REQUIRED', `${method} ${url} should return CREDENTIALS_REQUIRED`);
      assert.match(json.error || '', /No credentials are configured/i);
    }

    // Threat Check feed sync must work without endpoint credentials (Fix #14).
    const syncRes = await reqApi('/api/updates/sync-feeds', { method: 'POST', token: tenantBToken, body: {} });
    assert.equal(syncRes.status, 200, 'POST /api/updates/sync-feeds should succeed without vault credentials');

    // Credentialed scan scopes still require credentials when vault is empty
    for (const scope of ['all', 'hardware', 'software', 'pending_updates']) {
      const gatedRes = await reqApi('/api/assets/discover', {
        method: 'POST',
        token: tenantBToken,
        body: { assetIds: [emptyAssetId], scanScope: scope },
      });
      assert.equal(gatedRes.status, 400, `scanScope=${scope} should require credentials`);
      const gatedJson = (await gatedRes.json()) as { code?: string };
      assert.equal(gatedJson.code, 'CREDENTIALS_REQUIRED');
    }

    // Credential-free scan scopes (compliance, reachability) succeed without credentials
    const compRes = await reqApi('/api/assets/discover', {
      method: 'POST',
      token: tenantBToken,
      body: { assetIds: [emptyAssetId], scanScope: 'compliance' },
    });
    assert.equal(compRes.status, 200);
    const compJson = (await compRes.json()) as { discoveredCount: number; unreachableCount: number; matchedPairs: number };
    assert.equal(compJson.discoveredCount, 1);
    assert.equal(compJson.unreachableCount, 0);
    assert.equal(typeof compJson.matchedPairs, 'number');

    const reachRes = await reqApi('/api/assets/discover', {
      method: 'POST',
      token: tenantBToken,
      body: { assetIds: [emptyAssetId], scanScope: 'reachability' },
    });
    assert.equal(reachRes.status, 200);
    const reachJson = (await reachRes.json()) as { discoveredCount: number; unreachableCount: number; stopped: boolean };
    assert.equal(reachJson.stopped, false);
    assert.equal(reachJson.discoveredCount + reachJson.unreachableCount, 1);

    // Adding a credential remains allowed while vault is empty
    const addCred = await reqApi('/api/credentials', {
      method: 'POST',
      token: tenantBToken,
      body: { name: 'Unlock Cred', protocol: 'Domain User / Password', username: 'svc', domain: 'CORP', secrets: { password: 'UnlockPassword!1' } },
    });
    assert.equal(addCred.status, 201);
  });

  it('blocks self-signup by default in production, validates asset enums, and caps CSV import batches', async () => {
    const prevNodeEnv = process.env.NODE_ENV;
    const prevAllowSignup = process.env.PATCHPILOT_ALLOW_SIGNUP;
    try {
      process.env.NODE_ENV = 'production';
      delete process.env.PATCHPILOT_ALLOW_SIGNUP;
      const signupRes = await reqApi('/api/auth/signup-tenant', {
        method: 'POST',
        body: {
          companyName: 'Blocked Prod Org',
          adminName: 'Attacker',
          adminEmail: 'blocked@prod.example',
          password: 'StrongPassword!123',
        },
      });
      assert.equal(signupRes.status, 403, 'Production self-signup must be disabled by default');
    } finally {
      process.env.NODE_ENV = prevNodeEnv;
      if (prevAllowSignup === undefined) delete process.env.PATCHPILOT_ALLOW_SIGNUP;
      else process.env.PATCHPILOT_ALLOW_SIGNUP = prevAllowSignup;
    }

    // Invalid assetType, environment, and criticality rejected with 400
    assert.equal(
      (await reqApi('/api/assets', {
        method: 'POST',
        token: tenantAToken,
        body: { hostname: 'BAD-ENUM-1', ipAddresses: ['10.50.0.1'], assetType: 'Quantum Toaster' },
      })).status,
      400
    );
    assert.equal(
      (await reqApi('/api/assets', {
        method: 'POST',
        token: tenantAToken,
        body: { hostname: 'BAD-ENUM-2', ipAddresses: ['10.50.0.2'], assetType: 'Windows Desktop', environment: 'Mars' },
      })).status,
      400
    );
    assert.equal(
      (await reqApi('/api/assets', {
        method: 'POST',
        token: tenantAToken,
        body: { hostname: 'BAD-ENUM-3', ipAddresses: ['10.50.0.3'], assetType: 'Windows Desktop', criticality: 'Extreme' },
      })).status,
      400
    );

    // Oversized CSV import batch (> 5000 rows) rejected with 400
    const oversizedRows = Array.from({ length: 5001 }, (_, i) => ({
      hostname: `HOST-${i}`,
      ip: `10.99.${Math.floor(i / 250)}.${(i % 250) + 1}`,
      assetType: 'Windows Desktop',
    }));
    const csvRes = await reqApi('/api/assets/import-csv', {
      method: 'POST',
      token: tenantAToken,
      body: { rows: oversizedRows },
    });
    assert.equal(csvRes.status, 400);
    assert.match(((await csvRes.json()) as { error?: string }).error || '', /5,000/);

    // Verify backup preview rate limiter caps brute-force attempts at 20 per window
    const rateKey = `backup-preview-test-${Date.now()}`;
    let allowed = 0;
    for (let i = 0; i < 25; i++) {
      if (middlewareMod.checkAuthRateLimit(rateKey, 20, 15 * 60_000)) allowed++;
    }
    assert.equal(allowed, 20, 'Backup preview rate limiter must block attempts past 20');
  });

  it('validates UI theme presets, localStorage persistence, legacy netwatch-* migration, safe fallbacks, and accessible ink contrast', () => {
    const createMemoryStorage = (initial: Record<string, string> = {}): StorageLike & { data: Record<string, string> } => {
      const data: Record<string, string> = { ...initial };
      return {
        data,
        getItem: (key) => (Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null),
        setItem: (key, value) => { data[key] = value; },
      };
    };

    assert.deepEqual(
      THEME_PRESETS.map((p) => p.id),
      [
        'tactical-amber',
        'nordic-daylight',
        'prism-pulse',
        'aurora-glass',
        'high-contrast',
        'twilight-slate',
        'obsidian-emerald',
        'spatial-glass',
        'swiss-editorial',
      ]
    );
    assert.deepEqual(LAYOUT_OPTIONS.map((l) => l.id), ['sidebar', 'rail-dock', 'top-ribbon', 'floating-dock']);
    assert.equal(ACCENT_PRESETS.length, 8);
    assert.equal(ACCENT_PRESETS[0].id, 'theme-default');

    const storage = createMemoryStorage();
    saveThemeState({ presetId: 'tactical-amber', layout: 'floating-dock', accent: '#f43f5e', density: 'compact', radius: 'soft' }, storage);
    assert.equal(storage.data[THEME_STORAGE_KEYS.preset], 'tactical-amber');
    assert.equal(storage.data[THEME_STORAGE_KEYS.colorMode], 'dark');
    assert.deepEqual(loadThemeState(storage), { presetId: 'tactical-amber', layout: 'floating-dock', accent: '#f43f5e', density: 'compact', radius: 'soft' });

    saveThemeState({ presetId: 'aurora-glass', layout: 'floating-dock', accent: 'theme-default', density: 'balanced', radius: 'soft' }, storage);
    assert.equal(storage.data[THEME_STORAGE_KEYS.preset], 'aurora-glass');
    assert.equal(storage.data[THEME_STORAGE_KEYS.colorMode], 'light');
    assert.deepEqual(loadThemeState(storage), { presetId: 'aurora-glass', layout: 'floating-dock', accent: 'theme-default', density: 'balanced', radius: 'soft' });

    const legacyStorage = createMemoryStorage({
      [LEGACY_THEME_STORAGE_KEYS.preset]: 'tactical-amber',
      [LEGACY_THEME_STORAGE_KEYS.layout]: 'rail-dock',
      [LEGACY_THEME_STORAGE_KEYS.accent]: '#f59e0b',
      [LEGACY_THEME_STORAGE_KEYS.density]: 'spacious',
      [LEGACY_THEME_STORAGE_KEYS.radius]: 'sharp',
    });
    assert.deepEqual(loadThemeState(legacyStorage), { presetId: 'tactical-amber', layout: 'rail-dock', accent: '#f59e0b', density: 'spacious', radius: 'sharp' });
    assert.equal(legacyStorage.data[THEME_STORAGE_KEYS.preset], 'tactical-amber');

    const malformed = createMemoryStorage({
      [THEME_STORAGE_KEYS.preset]: 'unknown-preset',
      [THEME_STORAGE_KEYS.layout]: 'invalid-layout',
      [THEME_STORAGE_KEYS.accent]: 'not-a-color',
      [THEME_STORAGE_KEYS.density]: 'huge',
      [THEME_STORAGE_KEYS.radius]: 'bubble',
    });
    assert.deepEqual(loadThemeState(malformed), DEFAULT_THEME_STATE);

    assert.equal(getThemePreset('aurora-glass').designStyle, 'frosted-glass');
    assert.equal(getThemePreset('high-contrast').designStyle, 'high-contrast');
    assert.equal(getThemePreset('twilight-slate').designStyle, 'layered-slate');
    assert.equal(getThemePreset('obsidian-emerald').designStyle, 'workbench');
    assert.equal(getThemePreset('swiss-editorial').designStyle, 'editorial');

    // Verify applyThemeToDocument toggles dark class and writes data-design-style attribute
    const attrs: Record<string, string> = {};
    const props: Record<string, string> = {};
    let isDarkClass = false;
    const mockDoc = {
      documentElement: {
        classList: { toggle: (_name: string, force?: boolean) => { isDarkClass = Boolean(force); return isDarkClass; } },
        setAttribute: (k: string, v: string) => { attrs[k] = v; },
        style: { setProperty: (k: string, v: string) => { props[k] = v; } },
      },
    } as unknown as Document;

    applyThemeToDocument({ presetId: 'aurora-glass', layout: 'floating-dock', accent: 'theme-default', density: 'balanced', radius: 'soft' }, mockDoc);
    assert.equal(isDarkClass, false);
    assert.equal(attrs['data-ui-theme'], 'aurora-glass');
    assert.equal(attrs['data-design-style'], 'frosted-glass');
    assert.equal(props['--nw-accent'], '#0369a1');
    assert.equal(props['--nw-accent-fg'], '#ffffff');

    applyThemeToDocument({ presetId: 'obsidian-emerald', layout: 'rail-dock', accent: 'theme-default', density: 'compact', radius: 'sharp' }, mockDoc);
    assert.equal(isDarkClass, true);
    assert.equal(attrs['data-ui-theme'], 'obsidian-emerald');
    assert.equal(attrs['data-design-style'], 'workbench');
    assert.equal(props['--nw-accent'], '#10b981');
    assert.equal(props['--nw-accent-fg'], '#061114');

    assert.equal(resolveAccentHex({ presetId: 'tactical-amber', accent: 'theme-default' }), '#f59e0b');
    assert.equal(resolveAccentHex({ presetId: 'nordic-daylight', accent: 'theme-default' }), '#2563eb');
    assert.equal(resolveAccentHex({ presetId: 'prism-pulse', accent: '#ef4444' }), '#ef4444');
    assert.equal(resolveAccentHex({ presetId: 'aurora-glass', accent: 'theme-default' }), '#0369a1');
    assert.equal(resolveAccentHex({ presetId: 'high-contrast', accent: 'theme-default' }), '#1d4ed8');
    assert.equal(resolveAccentHex({ presetId: 'twilight-slate', accent: 'theme-default' }), '#38bdf8');
    assert.equal(resolveAccentHex({ presetId: 'obsidian-emerald', accent: 'theme-default' }), '#10b981');
    assert.equal(resolveAccentHex({ presetId: 'spatial-glass', accent: 'theme-default' }), '#38bdf8');
    assert.equal(resolveAccentHex({ presetId: 'swiss-editorial', accent: 'theme-default' }), '#2563eb');
    assert.equal(getAccessibleAccentFg('#14f1d9'), '#061114');
    assert.equal(getAccessibleAccentFg('#f59e0b'), '#061114');
    assert.equal(getAccessibleAccentFg('#10b981'), '#061114');
    assert.equal(getAccessibleAccentFg('#38bdf8'), '#061114');
    assert.equal(getAccessibleAccentFg('#22d3ee'), '#061114');
    assert.equal(getAccessibleAccentFg('#0369a1'), '#ffffff');
    assert.equal(getAccessibleAccentFg('#1d4ed8'), '#ffffff');
    assert.equal(getAccessibleAccentFg('#18181b'), '#ffffff');
    assert.equal(getAccessibleAccentFg('#2563eb'), '#ffffff');
    assert.equal(getAccessibleAccentFg('#7c3aed'), '#ffffff');
  });

  it('blocks cloud metadata SSRF, IPv6 SSRF variants, prototype pollution, invalid update enums, quarantine route mismatch, and login password spraying', async () => {
    // 1. Quarantine deletion routes properly to DELETE /api/patch-repo/quarantine/:id
    let qId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      const repoDir = patchRepoMod.ensurePatchRepoDir(db.settings.localPatchRepoPath, tenantAId);
      const qSrc = path.join(repoDir, 'corrupt-audit-patch.msu');
      fs.writeFileSync(qSrc, Buffer.from('bad-bytes'));
      const entry = patchRepoMod.quarantinePatchFile(db, repoDir, qSrc, {
        updateId: null,
        externalId: 'KB-AUDIT-Q1',
        filename: 'corrupt-audit-patch.msu',
        expectedSha256: '0'.repeat(64),
        actualSha256: '1'.repeat(64),
        reason: 'Audit route verification',
        attempts: 1,
        terminalFailure: true,
      });
      qId = entry.id;
      contextMod.persistDatabase();
    });
    assert.ok(qId);
    const delQuarRes = await reqApi(`/api/patch-repo/quarantine/${encodeURIComponent(qId)}`, {
      method: 'DELETE',
      token: tenantAToken,
    });
    assert.equal(delQuarRes.status, 200);
    assert.equal(((await delQuarRes.json()) as { ok: boolean }).ok, true);

    // 2. Metadata SSRF blocked across asset create, CSV import, credential test (by assetId), and NetworkProbeAdapter.captureBackup
    for (const badHost of ['169.254.169.254', 'metadata.google.internal', 'fd00:ec2::254', '[::ffff:169.254.169.254]']) {
      assert.equal(
        (await reqApi('/api/assets', {
          method: 'POST',
          token: tenantAToken,
          body: { hostname: `ssrf-test`, ipAddresses: [badHost], assetType: 'Firewall' },
        })).status,
        400,
        `POST /api/assets must block ${badHost}`
      );
      assert.equal(
        (await reqApi('/api/assets/import-csv', {
          method: 'POST',
          token: tenantAToken,
          body: { rows: [{ hostname: badHost, ip: '10.1.2.3', assetType: 'Firewall' }] },
        })).status,
        400,
        `POST /api/assets/import-csv must block ${badHost}`
      );
    }

    let ssrfCredId = '';
    storageMod.runInTenantContext(tenantAId, () => {
      const db = contextMod.getDatabase();
      ssrfCredId = db.credentialRefs[0]?.id || '';
      db.assets.push(
        makeAsset({
          id: 'ast-ssrf-meta-1',
          hostname: 'legacy-meta',
          ipAddresses: ['169.254.169.254'],
          connectionMethod: 'Vendor REST API',
        })
      );
      contextMod.persistDatabase();
    });
    assert.ok(ssrfCredId);
    assert.equal(
      (await reqApi(`/api/credentials/${encodeURIComponent(ssrfCredId)}/test`, {
        method: 'POST',
        token: tenantAToken,
        body: { assetId: 'ast-ssrf-meta-1', port: 80 },
      })).status,
      400
    );

    const { NetworkProbeAdapter } = await import('../server/adapters/networkProbe.ts');
    const netAdapter = new NetworkProbeAdapter();
    // Even if a mock asset points at metadata.google.internal, captureBackup fails host check cleanly
    const capRes = await netAdapter.captureBackup(
      makeAsset({ id: 'ast-cap-meta', hostname: 'metadata.google.internal', ipAddresses: ['169.254.169.254'], connectionMethod: 'Vendor REST API' }),
      'audit'
    );
    assert.equal(capRes.success, false);

    // 3. Expanded IPv6 SSRF variants rejected by validateAndResolveSafeHttpsUrl
    for (const badV6 of [
      'https://[::ffff:a9fe:a9fe]/latest/meta-data/',
      'https://[::ffff:7f00:1]/admin',
      'https://[fe90::1]/',
      'https://[2001:db8::1]/',
      'https://[100::1]/',
      'https://[64:ff9b::169.254.169.254]/',
    ]) {
      await assert.rejects(() => ssoMod.validateAndResolveSafeHttpsUrl(badV6, 'IPv6 SSRF Test'), badV6);
    }

    // 4. Saved filters ignore prototype keys; update import rejects invalid enums/numbers
    const protoFilterRes = await reqApi('/api/saved-filters', {
      method: 'POST',
      token: tenantAToken,
      rawBody: JSON.stringify({
        view: 'assets',
        name: 'Safe Filter',
        criteria: JSON.parse('{"__proto__":"evil","constructor":"evil","prototype":"evil","site":"HQ"}'),
      }),
    });
    assert.equal(protoFilterRes.status, 201);
    const protoJson = (await protoFilterRes.json()) as { savedFilter: { criteria: Record<string, string> } };
    assert.deepEqual(Object.keys(protoJson.savedFilter.criteria), ['site']);

    assert.equal(
      (await reqApi('/api/updates/import', {
        method: 'POST',
        token: tenantAToken,
        body: { externalId: 'CVE-2026-BADTYPE', title: 'Bad Type', updateType: 'InvalidType' },
      })).status,
      400
    );
    assert.equal(
      (await reqApi('/api/updates/import', {
        method: 'POST',
        token: tenantAToken,
        body: { externalId: 'CVE-2026-BADSEV', title: 'Bad Sev', updateType: 'OS Patch', severity: 'Mega' },
      })).status,
      400
    );
    assert.equal(
      (await reqApi('/api/updates/import', {
        method: 'POST',
        token: tenantAToken,
        body: { externalId: 'CVE-2026-BADCVSS', title: 'Bad CVSS', updateType: 'OS Patch', cvssScore: 'NaN' },
      })).status,
      400
    );

    // 5. Login per-IP password-spray throttle blocks >50 attempts across distinct emails
    let blockedAt51 = false;
    for (let i = 0; i < 55; i++) {
      const loginRes = await reqApi('/api/auth/login', {
        method: 'POST',
        body: { email: `spray-${i}@alphasec.test`, password: 'WrongPassword#1' },
      });
      if (loginRes.status === 429) {
        blockedAt51 = true;
        break;
      }
    }
    assert.equal(blockedAt51, true, 'Per-IP login spray rate limiter must trigger HTTP 429');
  });
});
