import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { makeAsset, makeUser } from './helpers/testFixtures.ts';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'seefpatchpulse-audit-test-'));
const savedEnv = {
  PATCHPILOT_DATA_DIR: process.env.PATCHPILOT_DATA_DIR,
  PATCHPILOT_KEYS_FILE: process.env.PATCHPILOT_KEYS_FILE,
  PATCHPILOT_REQUIRE_AUTH: process.env.PATCHPILOT_REQUIRE_AUTH,
  PATCHPILOT_ALLOW_SIGNUP: process.env.PATCHPILOT_ALLOW_SIGNUP,
  NODE_ENV: process.env.NODE_ENV,
};

process.env.PATCHPILOT_DATA_DIR = path.join(tmpRoot, 'data');
process.env.PATCHPILOT_KEYS_FILE = path.join(tmpRoot, 'keys', '.patchpilot-keys.json');
process.env.PATCHPILOT_REQUIRE_AUTH = 'true';
process.env.PATCHPILOT_ALLOW_SIGNUP = 'true';
process.env.NODE_ENV = 'test';

let server: http.Server;
let baseUrl = '';
let adminToken = '';
let tenantId = '';
let loggingMod: typeof import('../server/logging-audit/index.ts');
let middlewareMod: typeof import('../server/security/middleware.ts');

async function reqApi(
  urlPath: string,
  opts: { method?: string; token?: string; body?: unknown } = {}
) {
  const headers: Record<string, string> = {};
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  return fetch(`${baseUrl}${urlPath}`, {
    method: opts.method || 'GET',
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
}

before(async () => {
  [loggingMod, middlewareMod] = await Promise.all([
    import('../server/logging-audit/index.ts'),
    import('../server/security/middleware.ts'),
  ]);
  const chainFile = path.resolve(process.cwd(), 'patch-repository', 'logs', '_audit', 'audit-chain.jsonl');
  if (fs.existsSync(chainFile)) fs.rmSync(chainFile, { force: true });

  const { createApiApp } = await import('../server.ts');
  const app = createApiApp();
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  baseUrl = `http://127.0.0.1:${addr.port}`;

  const bootRes = await reqApi('/api/auth/bootstrap', {
    method: 'POST',
    body: {
      orgName: 'Audit Sec Corp',
      name: 'Ada Auditor',
      email: 'ada@auditsec.test',
      password: 'AuditPassword#2026',
    },
  });
  assert.equal(bootRes.status, 201);
  const bootJson = (await bootRes.json()) as { token: string; tenant: { id: string } };
  adminToken = bootJson.token;
  tenantId = bootJson.tenant.id;
});

after(async () => {
  if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
  if (tenantId) {
    fs.rmSync(path.resolve(process.cwd(), 'patch-repository', tenantId), {
      recursive: true,
      force: true,
    });
  }
  fs.rmSync(tmpRoot, { recursive: true, force: true });
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

describe('Unified Logs & Auditing Module', () => {
  it('redacts sensitive secrets from commands, URLs, and log payloads', () => {
    const raw =
      'powershell ConvertTo-SecureString "SuperSecret!99" -AsPlainText -Force; Authorization: Bearer tok_live_abc123; domainPassword="P@ssw0rd1"; https://user:TopSecretPass@host.local/feed';
    const scrubbed = loggingMod.redactSecrets(raw);
    assert.ok(!scrubbed.includes('SuperSecret!99'));
    assert.ok(!scrubbed.includes('tok_live_abc123'));
    assert.ok(!scrubbed.includes('P@ssw0rd1'));
    assert.ok(!scrubbed.includes('TopSecretPass'));
    assert.ok(scrubbed.includes('[REDACTED]'));

    const cmd = loggingMod.sanitizeActivityCommand(
      'winrm invoke -Password="MySecretPassword"'
    );
    assert.ok(cmd);
    assert.ok(!cmd.includes('MySecretPassword'));
    assert.ok(cmd.includes('[REDACTED]'));
  });

  it('builds a SHA-256 hash-chained audit ledger and detects payload or ledger tampering', () => {
    const isoRepoDir = fs.mkdtempSync(path.join(tmpRoot, 'iso-chain-'));
    const db = createLiveDatabase();
    db.settings.localPatchRepoPath = isoRepoDir;
    const actor = makeUser();

    const ev1 = loggingMod.appendAudit(
      db,
      actor,
      'ASSET_CREATED',
      'Asset',
      'a-1',
      'FIN-PC-01',
      'None',
      'Windows 11',
      'Manual onboarding'
    );
    const ev2 = loggingMod.appendAudit(
      db,
      actor,
      'SETTINGS_UPDATED',
      'GovernanceSettings',
      'settings',
      'Governance Policy',
      'maxTargets=10',
      'maxTargets=25',
      'Approved window size increase'
    );

    assert.ok(ev1.integrityHash && ev1.integrityHash.length === 64);
    assert.equal(ev2.prevHash, ev1.integrityHash);

    const cleanReport = loggingMod.verifyAuditLogIntegrity(db, 'tenant-default');
    assert.equal(cleanReport.intact, true);
    assert.equal(cleanReport.verifiedCount, 2);
    assert.equal(cleanReport.tamperedCount, 0);

    // Mutate DB record in place -> integrity check must detect mismatch
    const originalReason = db.auditLog[0].reason;
    db.auditLog[0].reason = 'Tampered reason';
    const dbTamperReport = loggingMod.verifyAuditLogIntegrity(db, 'tenant-default');
    assert.equal(dbTamperReport.intact, false);
    assert.ok(dbTamperReport.tamperedCount >= 1);

    db.auditLog[0].reason = originalReason;
    assert.equal(loggingMod.verifyAuditLogIntegrity(db, 'tenant-default').intact, true);
  });

  it('logs activityTracker lifecycle and persists remote PC transcripts while blocking traversal', () => {
    const isoRepoDir = fs.mkdtempSync(path.join(tmpRoot, 'iso-remote-'));
    const db = createLiveDatabase();
    db.settings.localPatchRepoPath = isoRepoDir;
    const asset = makeAsset({ id: 'a-rem-1', hostname: 'CLINIC-WS-01', ipAddresses: ['10.20.1.42'] });
    db.assets.push(asset);

    loggingMod.clearSystemLogsForTests('tenant-default');
    const taskId = loggingMod.startActivity('tenant-default', {
      kind: 'manual-scan',
      title: 'Test Device Scan',
      targetLabel: 'CLINIC-WS-01',
      currentStep: 'Initializing scan',
    });
    loggingMod.addActivityStep('tenant-default', taskId, {
      label: 'Query inventory',
      status: 'running',
      command: 'winrm -Password=SecretCmd',
    });
    loggingMod.finishActivity('tenant-default', taskId, 'completed', 'Scan finished cleanly');
    const actLogs = loggingMod.querySystemLogs('tenant-default', { source: 'activity' });
    assert.ok(actLogs.some((entry) => entry.title.includes('Test Device Scan')));

    const logPath = loggingMod.appendRemotePcLog({
      db,
      tenantId: 'tenant-default',
      asset,
      category: 'scan',
      status: 'INFO',
      summary: 'Collected 14 packages and 2 KBs',
      command: 'Get-HotFix -Password=HiddenToken',
      details: ['KB5039211 installed'],
    });
    assert.ok(logPath && fs.existsSync(logPath));

    const folders = loggingMod.listRemotePcLogs(db, 'tenant-default');
    assert.equal(folders.length, 1);
    assert.equal(folders[0].folderName, 'CLINIC-WS-01');
    assert.equal(folders[0].files.length, 1);

    const fileRead = loggingMod.readRemotePcLogFile(
      db,
      folders[0].folderName,
      folders[0].files[0].filename,
      'tenant-default'
    );
    assert.ok(!fileRead.content.includes('HiddenToken'));
    assert.ok(fileRead.content.includes('[REDACTED]'));
    assert.ok(fileRead.content.includes('KB5039211 installed'));

    assert.throws(
      () => loggingMod.readRemotePcLogFile(db, '_system', '2026-12-26.jsonl', 'tenant-default'),
      /Invalid remote PC log/
    );
    assert.throws(
      () => loggingMod.readRemotePcLogFile(db, '../outside', 'test.log', 'tenant-default'),
      /Invalid remote PC log/
    );
    assert.throws(
      () => loggingMod.readRemotePcLogFile(db, 'CLINIC-WS-01', 'secret.txt', 'tenant-default'),
      /Invalid remote PC log/
    );
  });

  it('captures every HTTP mutation, security denial, and exports sanitized CSVs via /api/logs-audit/*', async () => {
    assert.equal(middlewareMod.isAuthBypassed(), false);

    // 1. Trigger a 401 security denial
    const deniedRes = await reqApi('/api/logs-audit/events');
    assert.equal(deniedRes.status, 401);

    // 2. Trigger an authenticated mutation that does NOT manually call appendAudit -> middleware auto-audits it
    const stopAllRes = await reqApi('/api/activity/stop-all', {
      method: 'POST',
      token: adminToken,
    });
    assert.equal(stopAllRes.status, 200);

    // 3. Trigger an explicit appendAudit route with formula-looking hostname -> no duplicate event + CSV safe
    const createRes = await reqApi('/api/assets', {
      method: 'POST',
      token: adminToken,
      body: {
        hostname: '=cmd|calc!z',
        ipAddresses: ['10.44.1.9'],
        assetType: 'Windows Desktop',
      },
    });
    assert.equal(createRes.status, 201);

    // Query audit events & verify SHA-256 chain
    const eventsRes = await reqApi('/api/logs-audit/events?page=1&pageSize=50', {
      token: adminToken,
    });
    assert.equal(eventsRes.status, 200);
    const eventsJson = (await eventsRes.json()) as {
      items: Array<{ action: string; targetLabel: string; category?: string }>;
      integrity: { intact: boolean; verifiedCount: number };
    };
    assert.equal(eventsJson.integrity.intact, true);
    assert.ok(eventsJson.integrity.verifiedCount >= 2);

    const stopEvents = eventsJson.items.filter((e) => e.action === 'ACTIVITY_STOP_ALL_REQUESTED');
    assert.equal(stopEvents.length, 1);

    const assetEvents = eventsJson.items.filter(
      (e) => e.targetLabel === '=cmd|calc!z' && e.action === 'ASSET_CREATED'
    );
    assert.equal(assetEvents.length, 1);
    // Should not create an extra fallback event for the explicit POST /api/assets call
    const fallbackAssetEvents = eventsJson.items.filter((e) => e.action === 'API_POST_ASSETS');
    assert.equal(fallbackAssetEvents.length, 0);

    // Query integrity verification endpoint with record=1
    const verifyRes = await reqApi('/api/logs-audit/verify?record=1', { token: adminToken });
    assert.equal(verifyRes.status, 200);
    const verifyJson = (await verifyRes.json()) as { intact: boolean };
    assert.equal(verifyJson.intact, true);

    // Query system activity logs
    const sysRes = await reqApi('/api/logs-audit/system-logs?page=1&pageSize=100', {
      token: adminToken,
    });
    assert.equal(sysRes.status, 200);
    const sysJson = (await sysRes.json()) as {
      items: Array<{ source: string; statusCode?: number; action: string }>;
    };
    assert.ok(sysJson.items.some((s) => s.action === 'ACTIVITY_STOP_ALL_REQUESTED'));
    assert.ok(sysJson.items.some((s) => s.source === 'security' && s.statusCode === 401));

    // Export system logs CSV and check formula neutralization
    const csvRes = await reqApi('/api/logs-audit/system-logs/export-csv', {
      token: adminToken,
    });
    assert.equal(csvRes.status, 200);
    const csvText = await csvRes.text();
    assert.ok(csvText.includes("'=cmd|calc!z"));
    assert.ok(!csvText.includes(',=cmd|calc!z,'));

    // Query remote PC log list
    const remoteRes = await reqApi('/api/logs-audit/remote-pc', { token: adminToken });
    assert.equal(remoteRes.status, 200);
    const remoteJson = (await remoteRes.json()) as { folders: unknown[] };
    assert.ok(Array.isArray(remoteJson.folders));
  });
});
