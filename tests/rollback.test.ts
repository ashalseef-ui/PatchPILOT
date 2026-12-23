import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  applyConnectorJobResult,
  executeDeploymentRollback,
  rollbackDeployment,
} from '../server/engine.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  makeAsset,
  makeAssetUpdate,
  makeDeployment,
  makeDeploymentTarget,
  makeUpdate,
} from './testFixtures.ts';

const adminActor = { id: 'usr-admin', name: 'Alice Admin', role: 'Administrator' as const };

describe('Enterprise Rollback Engine (server/engine/rollback.ts)', () => {
  it('enqueues a real Rollback job with rollbackPayload and unique idempotency key for an Online On-Premises Connector, then finalizes on HMAC-verified completion', async () => {
    const now = new Date().toISOString();
    const db = createLiveDatabase();
    db.connectors = [
      {
        id: 'conn-branch',
        name: 'Branch Connector',
        site: 'Branch-A',
        hostname: 'conn-branch.local',
        version: '1.0.0',
        status: 'Online',
        authMode: 'Short-Lived Signed Token',
        tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
        lastHeartbeatAt: now,
        capabilities: ['Uninstall', 'Rollback'],
        managedAssetCount: 1,
      },
    ];
    const asset = makeAsset({
      id: 'ast-win-1',
      hostname: 'WIN-BR-01',
      assetType: 'Windows Server',
      site: 'Branch-A',
      connectorId: 'conn-branch',
    });
    const update = makeUpdate({
      id: 'upd-kb',
      externalId: 'KB5034441',
      title: '2024-01 Security Update (KB5034441)',
      bulletinId: 'KB5034441',
      affectedProducts: ['Windows Server 2022'],
    });
    db.assets = [asset];
    db.updates = [update];
    db.installedSoftware = [
      {
        id: 'sw-kb',
        assetId: asset.id,
        name: 'Security Update for Windows (KB5034441)',
        vendor: 'Microsoft',
        version: 'KB5034441',
        installDate: now.slice(0, 10),
        source: 'Windows QFE',
        sourceCategory: 'On-Device',
      },
    ];
    db.assetUpdates = [
      makeAssetUpdate({
        id: 'au-1',
        assetId: asset.id,
        updateId: update.id,
        status: 'Compliant',
        detectedVersion: '10.0.20348.2227',
        verifiedAt: now,
      }),
    ];
    db.configurationBackups = [
      {
        id: 'bkp-001',
        assetId: asset.id,
        createdAt: now,
        sizeKb: 1024,
        checksumSha256: 'abc123def456abc123def456abc123def456abc123def456abc123def4560000',
        configSummary: 'Pre-patch snapshot',
        triggeredBy: 'Alice Admin',
        status: 'Verified',
      },
    ];
    db.deployments = [
      makeDeployment({
        id: 'dep-conn-rb',
        name: 'Branch KB5034441 Rollout',
        updateId: update.id,
        status: 'Completed',
        successCount: 1,
        rollbackPlan: 'Uninstall KB5034441 via wusa',
      }),
    ];
    db.deploymentTargets = [
      makeDeploymentTarget({
        id: 'dt-1',
        deploymentId: 'dep-conn-rb',
        assetId: asset.id,
        status: 'Succeeded',
        progressPercent: 100,
        preBackupId: 'bkp-001',
        verifiedByScanAt: now,
      }),
    ];

    const res = await executeDeploymentRollback(db, 'dep-conn-rb', adminActor, 'Regression detected', {
      skipPersist: true,
      tenantId: 'default',
    });

    assert.equal(res.queuedCount, 1);
    assert.equal(res.rolledBackCount, 0);
    assert.equal(res.deployment.status, 'Running');
    assert.equal(res.rollbackSummary.mode, 'queued');
    assert.equal(res.rollbackSummary.overallStatus, 'Running');

    const connJob = db.jobs.find(
      (j) => j.jobType === 'Rollback' && j.connectorId === 'conn-branch' && j.state === 'Queued'
    );
    assert.ok(connJob, 'Expected a queued Rollback job for the online connector');
    assert.equal(connJob.rollbackPayload?.kbId, 'KB5034441');
    assert.equal(connJob.rollbackPayload?.preBackupId, 'bkp-001');
    assert.ok(connJob.rollbackPayload?.preBackupChecksumSha256?.startsWith('abc123'));
    assert.ok(connJob.idempotencyKey.startsWith('idem-rollback-dep-conn-rb-'));

    // Now simulate connector returning a signed Completed rollback result
    applyConnectorJobResult(
      db,
      connJob,
      'Completed',
      'wusa.exe /uninstall /kb:5034441 /quiet /norestart: reverted KB5034441 and verified absence on WIN-BR-01.'
    );

    assert.equal(res.deployment.status, 'Rolled Back');
    assert.equal(res.deployment.rollbackSummary?.overallStatus, 'Completed');
    assert.equal(res.deployment.rollbackSummary?.revertedCount, 1);
    assert.equal(res.deployment.rollbackSummary?.queuedCount, 0);
    assert.equal(db.deploymentTargets[0].status, 'Rolled Back');
    assert.equal(db.deploymentTargets[0].lastError, null);
    assert.equal(db.deploymentTargets[0].verifiedByScanAt, null);
    assert.equal(db.assetUpdates[0].status, 'Rolled back');
    assert.equal(db.assetUpdates[0].verifiedAt, null);
    assert.equal(
      db.installedSoftware.some((s) => s.id === 'sw-kb'),
      false,
      'Expected reverted KB to be removed from installedSoftware'
    );
  });

  it('honestly marks rollback Failed when the assigned On-Premises Connector is Offline and handles reboot-required results properly', async () => {
    const now = new Date().toISOString();
    const db = createLiveDatabase();
    db.connectors = [
      {
        id: 'conn-off',
        name: 'Offline Site Connector',
        site: 'Branch-B',
        hostname: 'conn-off.local',
        version: '1.0.0',
        status: 'Offline',
        authMode: 'Short-Lived Signed Token',
        tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
        lastHeartbeatAt: now,
        capabilities: ['Uninstall', 'Rollback'],
        managedAssetCount: 1,
      },
    ];
    const asset = makeAsset({
      id: 'ast-off',
      hostname: 'WIN-OFF-01',
      assetType: 'Windows Server',
      connectorId: 'conn-off',
    });
    const update = makeUpdate({ id: 'upd-1', externalId: 'KB5034442', title: 'KB5034442' });
    db.assets = [asset];
    db.updates = [update];
    db.deployments = [makeDeployment({ id: 'dep-off', updateId: update.id, status: 'Completed', successCount: 1 })];
    db.deploymentTargets = [makeDeploymentTarget({ id: 'dt-off', deploymentId: 'dep-off', assetId: asset.id, status: 'Succeeded', progressPercent: 100 })];

    const res = await executeDeploymentRollback(db, 'dep-off', adminActor, 'Undo update', {
      skipPersist: true,
      tenantId: 'default',
    });

    assert.equal(res.failedCount, 1);
    assert.equal(res.rolledBackCount, 0);
    assert.equal(res.deployment.status, 'Failed');
    assert.match(db.deploymentTargets[0].lastError || '', /Offline/i);

    // Online connector returning "reboot required" sets Reboot Required status instead of falsely claiming completed
    db.connectors[0].status = 'Online';
    const retryRes = await executeDeploymentRollback(db, 'dep-off', adminActor, 'Retry after online', {
      skipPersist: true,
      tenantId: 'default',
    });
    const queuedJob = db.jobs.find((j) => j.jobType === 'Rollback' && j.state === 'Queued');
    assert.ok(queuedJob);
    assert.equal(retryRes.queuedCount, 1);

    applyConnectorJobResult(
      db,
      queuedJob,
      'Completed',
      'wusa.exe /uninstall /kb:5034442: reverted KB5034442 (reboot required to finalize removal).'
    );
    assert.equal(db.deploymentTargets[0].status, 'Reboot Required');
    assert.equal(retryRes.deployment.status, 'Partially Completed');
    assert.equal(retryRes.deployment.rollbackSummary?.rebootRequiredCount, 1);
    assert.equal(retryRes.deployment.rollbackSummary?.targets[0]?.verifiedReverted, false);
  });

  it('supports selective per-device rollback while leaving healthy devices untouched and generates unique idempotency keys on repeated runs', () => {
    const db = createLiveDatabase();
    const a1 = makeAsset({ id: 'ast-1', hostname: 'APP-01' });
    const a2 = makeAsset({ id: 'ast-2', hostname: 'APP-02' });
    const update = makeUpdate({ id: 'upd-app', externalId: 'CVE-2026-1001', title: 'nginx security update' });
    db.assets = [a1, a2];
    db.updates = [update];
    db.assetUpdates = [
      makeAssetUpdate({ id: 'au-1', assetId: a1.id, updateId: update.id, status: 'Compliant', detectedVersion: '1.26.2' }),
      makeAssetUpdate({ id: 'au-2', assetId: a2.id, updateId: update.id, status: 'Compliant', detectedVersion: '1.26.2' }),
    ];
    db.deployments = [makeDeployment({ id: 'dep-sel', updateId: update.id, status: 'Completed', successCount: 2 })];
    db.deploymentTargets = [
      makeDeploymentTarget({ id: 'dt-1', deploymentId: 'dep-sel', assetId: a1.id, status: 'Succeeded', progressPercent: 100 }),
      makeDeploymentTarget({ id: 'dt-2', deploymentId: 'dep-sel', assetId: a2.id, status: 'Succeeded', progressPercent: 100 }),
    ];

    const first = rollbackDeployment(db, 'dep-sel', adminActor, 'Roll back APP-01 only', {
      targetAssetIds: [a1.id],
      skipPersist: true,
    });
    assert.equal(first.rolledBackCount, 1);
    assert.equal(first.deployment.status, 'Partially Completed');
    assert.equal(db.deploymentTargets[0].status, 'Rolled Back');
    assert.equal(db.deploymentTargets[1].status, 'Succeeded');
    assert.equal(db.assetUpdates[0].status, 'Rolled back');
    assert.equal(db.assetUpdates[1].status, 'Compliant');

    const second = rollbackDeployment(db, 'dep-sel', adminActor, 'Roll back APP-02 too', {
      targetAssetIds: [a2.id],
      skipPersist: true,
    });
    assert.equal(second.deployment.status, 'Rolled Back');
    assert.equal(db.deploymentTargets[1].status, 'Rolled Back');

    const rbJobs = db.jobs.filter((j) => j.jobType === 'Rollback');
    assert.equal(rbJobs.length, 2);
    assert.notEqual(rbJobs[0].idempotencyKey, rbJobs[1].idempotencyKey);
  });

  it('blocks protected core OS packages during live rollback', async () => {
    const db = createLiveDatabase();
    const asset = makeAsset({ id: 'ast-prot', hostname: 'LIN-CORE-01', assetType: 'Linux Server', connectorId: 'direct-probe' });
    const update = makeUpdate({
      id: 'upd-kern',
      externalId: 'systemd',
      title: 'systemd critical update',
      affectedProducts: ['systemd'],
    });
    db.assets = [asset];
    db.updates = [update];
    db.deployments = [makeDeployment({ id: 'dep-prot', updateId: update.id, status: 'Completed', successCount: 1 })];
    db.deploymentTargets = [makeDeploymentTarget({ id: 'dt-prot', deploymentId: 'dep-prot', assetId: asset.id, status: 'Succeeded', progressPercent: 100 })];

    const res = await executeDeploymentRollback(db, 'dep-prot', adminActor, 'Attempt core removal', {
      skipPersist: true,
      tenantId: 'default',
    });

    assert.equal(res.failedCount, 1);
    assert.equal(res.rolledBackCount, 0);
    assert.equal(res.rollbackSummary.targets[0].adapterUsed, 'Safety Guard');
    assert.equal(res.rollbackSummary.targets[0].commandExecuted, 'Blocked before execution');
  });

  it('rejects invalid credentials and targetAssetIds in POST /api/deployments/:id/rollback and handles recordOnly requests cleanly', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-rb-api-'));
    const prevDataDir = process.env.PATCHPILOT_DATA_DIR;
    const prevSqlite = process.env.PATCHPILOT_SQLITE_FILE;
    process.env.PATCHPILOT_DATA_DIR = tmpDir;
    process.env.PATCHPILOT_SQLITE_FILE = path.join(tmpDir, 'test.sqlite');

    const { createApiApp } = await import('../server.ts');
    const { getDatabase } = await import('../server/engine.ts');
    const app = createApiApp();
    const server = app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve, reject) => {
      server.once('listening', () => resolve());
      server.once('error', reject);
    });
    const address = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${address.port}`;

    try {
      const db = getDatabase();
      const depId = `dep-api-${crypto.randomUUID().slice(0, 6)}`;
      const upd = makeUpdate({ id: 'upd-api-rb', externalId: 'KB5099999', title: 'KB5099999' });
      const ast = makeAsset({ id: 'ast-api-rb', hostname: 'REM-HOST-01', connectorId: 'direct-probe' });
      db.updates.push(upd);
      db.assets.push(ast);
      db.deployments.push(makeDeployment({ id: depId, updateId: upd.id, status: 'Completed', successCount: 1 }));
      db.deploymentTargets.push(makeDeploymentTarget({ id: `dt-${depId}`, deploymentId: depId, assetId: ast.id, status: 'Succeeded', progressPercent: 100 }));

      // Invalid credentialRefId
      const badCredRes = await fetch(`${baseUrl}/api/deployments/${depId}/rollback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ credentialRefId: 'cred-does-not-exist' }),
      });
      assert.equal(badCredRes.status, 400);

      // Invalid targetAssetIds
      const badTargetsRes = await fetch(`${baseUrl}/api/deployments/${depId}/rollback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetAssetIds: [] }),
      });
      assert.equal(badTargetsRes.status, 400);

      // Valid recordOnly rollback
      const okRes = await fetch(`${baseUrl}/api/deployments/${depId}/rollback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Manual revert confirmed', recordOnly: true }),
      });
      assert.equal(okRes.status, 200);
      const body = (await okRes.json()) as {
        deployment: { status: string };
        rolledBackCount: number;
        rollbackSummary: { mode: string; overallStatus: string };
      };
      assert.equal(body.deployment.status, 'Rolled Back');
      assert.equal(body.rolledBackCount, 1);
      assert.equal(body.rollbackSummary.mode, 'record-only');
      assert.equal(body.rollbackSummary.overallStatus, 'Completed');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (prevDataDir === undefined) delete process.env.PATCHPILOT_DATA_DIR;
      else process.env.PATCHPILOT_DATA_DIR = prevDataDir;
      if (prevSqlite === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqlite;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
