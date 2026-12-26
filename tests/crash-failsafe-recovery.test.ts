import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import type https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { after, describe, it } from 'node:test';
import {
  cancelDeferredInstallRetries,
  createUninstallJob,
  executeUninstallJob,
  rearmDeferredRetriesForTenant,
  reconcileTenantInterruptedWork,
  runDeploymentExecution,
} from '../server/engine/index.ts';
import { markDeploymentEphemeralCredentials } from '../server/engine/deployments/stateAndRetry.ts';
import {
  clearActivityForTests,
  getActivitySnapshot,
} from '../server/logging-audit/index.ts';
import {
  cleanupOrphanedPartFiles,
  collectRequiredPatchesToRepo,
} from '../server/patch-repo/index.ts';
import { streamHttpsDownloadToDisk } from '../server/patch-repo/windowsDownloader.ts';
import {
  getActivityOutcomeLabel,
  getActivityProgressPct,
  getActivityTargetNav,
} from '../src/utils/activityProgress.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  closeSqlite,
  createAutoSqliteSnapshot,
  inspectSqliteBackupFile,
  saveTenantToSqlite,
} from '../server/storage/sqlite/db.ts';
import {
  makeApproval,
  makeAsset,
  makeAssetUpdate,
  makeConnector,
  makeDeployment,
  makeDeploymentTarget,
  makeSoftware,
  makeUpdate,
} from './helpers/testFixtures.ts';

const tmpDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tmpDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      /* ignore cleanup error */
    }
  }
});

interface MockHttpsPlan {
  statusCode: number;
  headers: Record<string, string>;
  chunks: Array<{ data?: Buffer; errorAfter?: Error }>;
  capturedHeaders?: Record<string, string>;
}

function createMockHttpsRequest(plans: MockHttpsPlan[]): typeof https.request {
  let idx = 0;
  const mockReq = ((
    options: https.RequestOptions,
    callback?: (res: EventEmitter) => void
  ) => {
    const plan = plans[Math.min(idx, plans.length - 1)];
    idx++;
    if (options.headers && !Array.isArray(options.headers)) {
      const normalized: Record<string, string> = {};
      for (const [k, v] of Object.entries(options.headers)) {
        if (typeof v === 'string') normalized[k] = v;
      }
      plan.capturedHeaders = normalized;
    }

    const req = new EventEmitter() as EventEmitter & {
      setTimeout: (_ms: number, _cb?: () => void) => void;
      destroy: () => void;
      end: () => void;
    };
    req.setTimeout = () => {};
    req.destroy = () => {};
    req.end = () => {
      const res = new PassThrough() as PassThrough & {
        statusCode?: number;
        headers: Record<string, string>;
      };
      res.statusCode = plan.statusCode;
      res.headers = plan.headers;
      callback?.(res);
      queueMicrotask(() => {
        for (const step of plan.chunks) {
          if (step.data) res.write(step.data);
          if (step.errorAfter) {
            res.destroy(step.errorAfter);
            return;
          }
        }
        res.end();
      });
    };
    return req as unknown as ReturnType<typeof https.request>;
  }) as unknown as typeof https.request;

  return mockReq;
}

describe('Crash Recovery & Failsafe Guarantees', () => {
  it('checkpoints per target during deployments, uninstalls, and patch batch downloads', async () => {
    const repoDir = makeTempDir('pp-ckpt-repo-');
    const nowIso = new Date().toISOString();
    const db = createLiveDatabase();
    db.settings.localPatchRepoPath = repoDir;
    db.settings.requireCentralRepoOnly = false;

    const admin = { id: 'u-adm', name: 'Admin', role: 'Administrator' as const };
    const a1 = makeAsset({ id: 'a-ck-1', hostname: 'PC-CK-01', connectorId: 'direct-probe', lastCheckInAt: nowIso });
    const a2 = makeAsset({ id: 'a-ck-2', hostname: 'PC-CK-02', connectorId: 'direct-probe', lastCheckInAt: nowIso });
    const upd1 = makeUpdate({
      id: 'u-ck-1',
      externalId: 'KB5049101',
      bulletinId: 'KB5049101',
      downloadUrl: 'https://93.184.216.34/msu/kb5049101.msu',
      releaseDate: nowIso,
    });
    const upd2 = makeUpdate({
      id: 'u-ck-2',
      externalId: 'KB5049102',
      bulletinId: 'KB5049102',
      downloadUrl: 'https://93.184.216.34/msu/kb5049102.msu',
      releaseDate: nowIso,
    });

    db.assets = [a1, a2];
    db.updates = [upd1, upd2];
    db.assetUpdates = [
      makeAssetUpdate({ id: 'au-ck-1', assetId: a1.id, updateId: upd1.id, status: 'Pending' }),
      makeAssetUpdate({ id: 'au-ck-2', assetId: a2.id, updateId: upd1.id, status: 'Pending' }),
      makeAssetUpdate({ id: 'au-ck-3', assetId: a1.id, updateId: upd2.id, status: 'Pending' }),
    ];

    // 1. Patch batch collection checkpoints once per downloaded package
    let downloadCheckpoints = 0;
    const collectRes = await collectRequiredPatchesToRepo(db, [upd1.id, upd2.id], undefined, {
      onCheckpoint: () => {
        downloadCheckpoints++;
      },
      urlDownloader: async (rawUrl, dir) => {
        const name = path.basename(rawUrl);
        const fp = path.join(dir, name);
        fs.writeFileSync(fp, rawUrl);
        return {
          finalUrl: rawUrl,
          filename: name,
          filePath: fp,
          sizeBytes: Buffer.byteLength(rawUrl),
          sha256: crypto.createHash('sha256').update(rawUrl).digest('hex'),
          contentType: 'application/octet-stream',
        };
      },
    });
    assert.equal(collectRes.downloadedCount, 2);
    assert.equal(downloadCheckpoints, 2);

    // 2. Multi-target deployment checkpoints when entering Running + after each device
    db.deployments = [
      makeDeployment({
        id: 'dep-ck-1',
        updateId: upd1.id,
        outsideWindowOverride: true,
        requirePreBackup: false,
        createdAt: nowIso,
      }),
    ];
    db.approvals = [makeApproval({ deploymentId: 'dep-ck-1', updateId: upd1.id, targetCount: 2, status: 'Approved' })];
    db.deploymentTargets = [
      makeDeploymentTarget({ id: 'dt-ck-1', deploymentId: 'dep-ck-1', assetId: a1.id, status: 'Queued' }),
      makeDeploymentTarget({ id: 'dt-ck-2', deploymentId: 'dep-ck-1', assetId: a2.id, status: 'Queued' }),
    ];

    let deployCheckpoints = 0;
    await runDeploymentExecution(db, 'dep-ck-1', admin, {
      skipPersist: true,
      skipPreInstallCheck: true,
      onCheckpoint: () => {
        deployCheckpoints++;
      },
      deployExecutor: async () => ({
        deployRes: {
          success: true,
          adapterName: 'TestAdapter',
          commandExecuted: 'wusa.exe',
          logs: [],
          rebootTriggered: false,
          verifiedInstalled: true,
        },
        verifyRes: {
          verified: true,
          adapterName: 'TestAdapter',
          detectedVersion: 'installed',
          evidence: 'Verified KB',
        },
        adapterName: 'TestAdapter',
      }),
    });
    // 1 initial Running checkpoint + 2 target checkpoints
    assert.equal(deployCheckpoints, 3);

    // 3. Uninstall execution checkpoints on Running + after each target
    db.installedSoftware = [
      makeSoftware({ id: 'sw-1', assetId: a1.id, name: 'DemoApp', sourceCategory: 'Registry' }),
      makeSoftware({ id: 'sw-2', assetId: a2.id, name: 'DemoApp', sourceCategory: 'Registry' }),
    ];
    const unJob = createUninstallJob(
      db,
      { packageName: 'DemoApp', targetAssetIds: [a1.id, a2.id], outsideWindowOverride: true, reason: 'Cleanup' },
      admin
    );
    unJob.status = 'Queued';
    let uninstallCheckpoints = 0;
    await executeUninstallJob(db, unJob.id, admin, {
      skipPersist: true,
      onCheckpoint: () => {
        uninstallCheckpoints++;
      },
    });
    assert.equal(uninstallCheckpoints, 3);
  });

  it('reconciles interrupted Running deployments, uninstalls, domain scans, and leaves remote connector jobs intact', () => {
    const nowIso = new Date().toISOString();
    const db = createLiveDatabase();
    const aDone = makeAsset({ id: 'a-done', hostname: 'PC-DONE' });
    const aCrash = makeAsset({ id: 'a-crash', hostname: 'PC-CRASH' });
    const aConn = makeAsset({ id: 'a-conn', hostname: 'PC-CONN', connectorId: 'conn-remote' });
    const upd = makeUpdate({ id: 'u-rec', externalId: 'KB5049200', bulletinId: 'KB5049200', releaseDate: nowIso });

    db.assets = [aDone, aCrash, aConn];
    db.connectors = [makeConnector({ id: 'conn-remote', status: 'Online', lastHeartbeatAt: nowIso })];
    db.updates = [upd];

    // Local deployment interrupted mid-run after PC-DONE succeeded and PC-CRASH was Installing
    const localDep = makeDeployment({
      id: 'dep-local-crash',
      name: 'Mid-Run Crash Rollout',
      updateId: upd.id,
      status: 'Running',
      startedAt: nowIso,
    });
    // Connector-dispatched deployment still awaiting connector agent callback (should stay Running)
    const remoteDep = makeDeployment({
      id: 'dep-conn-live',
      name: 'Connector Rollout',
      updateId: upd.id,
      status: 'Running',
      startedAt: nowIso,
    });

    db.deployments = [localDep, remoteDep];
    db.deploymentTargets = [
      makeDeploymentTarget({ id: 'dt-done', deploymentId: localDep.id, assetId: aDone.id, status: 'Succeeded', progressPercent: 100 }),
      makeDeploymentTarget({ id: 'dt-crash', deploymentId: localDep.id, assetId: aCrash.id, status: 'Installing', progressPercent: 50 }),
      makeDeploymentTarget({ id: 'dt-conn', deploymentId: remoteDep.id, assetId: aConn.id, status: 'Queued', progressPercent: 0 }),
    ];
    db.jobs = [
      {
        id: 'job-local-run',
        deploymentId: localDep.id,
        connectorId: 'local-host',
        jobType: 'Deployment',
        state: 'Running',
        idempotencyKey: 'idem-local',
        attempts: 1,
        maxRetries: 3,
        timeoutSeconds: 300,
        targetAssetIds: [aDone.id, aCrash.id],
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      {
        id: 'job-remote-run',
        deploymentId: remoteDep.id,
        connectorId: 'conn-remote',
        jobType: 'Deployment',
        state: 'Queued',
        idempotencyKey: 'idem-remote',
        attempts: 1,
        maxRetries: 3,
        timeoutSeconds: 300,
        targetAssetIds: [aConn.id],
        createdAt: nowIso,
        updatedAt: nowIso,
      },
    ];

    db.uninstallJobs = [
      {
        id: 'un-crash',
        packageName: 'OldViewer',
        normalizedPackageName: 'oldviewer',
        vendor: 'Vendor',
        sourceCategory: 'Registry',
        targetAssetIds: [aDone.id, aCrash.id],
        maintenanceWindowId: null,
        outsideWindowOverride: true,
        overrideReason: 'Emergency',
        reason: 'Test',
        status: 'Running',
        requiresApproval: false,
        requiredApprovals: 1,
        requestedByUserId: 'u-1',
        requestedByName: 'Admin',
        approvedByUserIds: ['u-1'],
        approvedByNames: ['Admin'],
        createdAt: nowIso,
        startedAt: nowIso,
        completedAt: null,
        successCount: 1,
        failureCount: 0,
        skippedCount: 0,
        targets: [
          { assetId: aDone.id, hostname: 'PC-DONE', installedVersion: '1.0', sourceCategory: 'Registry', status: 'Succeeded', adapterUsed: 'Local', commandPreview: 'cmd', verifiedRemoved: true, error: null, completedAt: nowIso },
          { assetId: aCrash.id, hostname: 'PC-CRASH', installedVersion: '1.0', sourceCategory: 'Registry', status: 'Running', adapterUsed: 'WinRM', commandPreview: 'cmd', verifiedRemoved: false, error: null, completedAt: null },
        ],
      },
    ];

    db.domainScanJobs = [
      {
        id: 'scan-crash',
        status: 'Running',
        startedAt: nowIso,
        completedAt: null,
        label: '10.0.0.0/24',
        request: { mode: 'subnet', cidr: '10.0.0.0/24' },
        totalFound: 0,
        reachableCount: 0,
        newCount: 0,
        existingCount: 0,
        durationMs: 0,
        warnings: [],
        result: null,
      },
    ];

    clearActivityForTests('tenant-default');
    const { report, changed } = reconcileTenantInterruptedWork(db, 'tenant-default', {
      skipPartCleanup: true,
      skipDeferredRearm: true,
    });

    assert.equal(changed, true);
    assert.equal(report.recoveredDeployments, 1);
    assert.equal(report.recoveredUninstallJobs, 1);
    assert.equal(report.recoveredDomainScans, 1);

    // Succeeded target preserved; Installing target paused & resumable; remote connector deployment untouched
    assert.equal(localDep.status, 'Paused');
    assert.equal(localDep.successCount, 1);
    assert.match(localDep.pausedReason || '', /1 succeeded preserved/);
    assert.equal(db.deploymentTargets.find((t) => t.id === 'dt-done')?.status, 'Succeeded');
    assert.equal(db.deploymentTargets.find((t) => t.id === 'dt-crash')?.status, 'Paused');
    assert.equal(db.jobs.find((j) => j.id === 'job-local-run')?.state, 'Paused');
    assert.equal(remoteDep.status, 'Running');
    assert.equal(db.jobs.find((j) => j.id === 'job-remote-run')?.state, 'Queued');

    // Uninstall & domain scan reconciled cleanly
    assert.equal(db.uninstallJobs[0].status, 'Queued');
    assert.equal(db.uninstallJobs[0].targets[0].status, 'Succeeded');
    assert.equal(db.uninstallJobs[0].targets[1].status, 'Pending');
    assert.equal(db.domainScanJobs[0].status, 'Failed');
    assert.match(db.domainScanJobs[0].error || '', /server restart/i);

    // Startup Crash Recovery emits a persistent activity card for the live strip
    const snap = getActivitySnapshot('tenant-default');
    const recTask = snap.recent.find((t) => t.kind === 'recovery');
    assert.ok(recTask);
    assert.equal(recTask.status, 'warning');
    assert.equal(recTask.targetView, 'deployments');
    assert.equal(recTask.steps.length, 3);
    assert.equal(getActivityOutcomeLabel(recTask, '1s'), 'Crash Recovery Summary');
    assert.deepEqual(getActivityTargetNav(recTask), { view: 'deployments', label: 'Review & Resume' });
    assert.equal(
      getActivityProgressPct({ status: 'completed', completedCount: 0, totalCount: 3 }),
      100
    );
    clearActivityForTests('tenant-default');
  });

  it('re-arms persisted deferred retries on boot and safely skips auto-retry when one-time credentials expired', async () => {
    const nowIso = new Date().toISOString();
    const futureRetryIso = new Date(Date.now() + 250).toISOString();
    const db = createLiveDatabase();
    const aVaulted = makeAsset({ id: 'a-vlt', hostname: 'PC-VAULT' });
    const aEphemeral = makeAsset({ id: 'a-eph', hostname: 'PC-EPHEM' });
    const upd = makeUpdate({ id: 'u-def', externalId: 'KB5049300', bulletinId: 'KB5049300', releaseDate: nowIso });
    db.assets = [aVaulted, aEphemeral];
    db.updates = [upd];

    const depVaulted = makeDeployment({
      id: 'dep-def-vlt',
      updateId: upd.id,
      status: 'Paused',
      executionSummary: {
        jobId: 'job-vlt',
        initiatedByUserId: 'u-1',
        initiatedByName: 'Admin',
        initiatedAt: nowIso,
        completedAt: null,
        timeoutPerDeviceMs: 5000,
        deferredRetryDelayMs: 500,
        overallStatus: 'Deferred',
        succeededCount: 0,
        rebootRequiredCount: 0,
        deferredCount: 1,
        skippedCount: 0,
        failedCount: 0,
        queuedCount: 0,
        retriedCount: 0,
        targets: [
          {
            assetId: aVaulted.id,
            hostname: aVaulted.hostname,
            status: 'Deferred',
            adapterUsed: 'Safety Check',
            attemptsMade: 0,
            retriedTransientError: false,
            deferredRetryScheduledAt: futureRetryIso,
            deferredRetryAttempted: false,
            safetyCheck: null,
            verifiedInstalled: false,
            durationMs: 10,
            error: 'Busy',
            completedAt: null,
          },
        ],
      },
    });

    const depEphemeral = makeDeployment({
      id: 'dep-def-eph',
      updateId: upd.id,
      status: 'Paused',
      requiresCredentialReentry: true,
      executionSummary: {
        jobId: 'job-eph',
        initiatedByUserId: 'u-1',
        initiatedByName: 'Admin',
        initiatedAt: nowIso,
        completedAt: null,
        timeoutPerDeviceMs: 5000,
        deferredRetryDelayMs: 500,
        overallStatus: 'Deferred',
        succeededCount: 0,
        rebootRequiredCount: 0,
        deferredCount: 1,
        skippedCount: 0,
        failedCount: 0,
        queuedCount: 0,
        retriedCount: 0,
        targets: [
          {
            assetId: aEphemeral.id,
            hostname: aEphemeral.hostname,
            status: 'Deferred',
            adapterUsed: 'Safety Check',
            attemptsMade: 0,
            retriedTransientError: false,
            deferredRetryScheduledAt: futureRetryIso,
            deferredRetryAttempted: false,
            safetyCheck: null,
            verifiedInstalled: false,
            durationMs: 10,
            error: 'Busy',
            completedAt: null,
          },
        ],
      },
    });
    markDeploymentEphemeralCredentials('other-deployment-id');

    db.deployments = [depVaulted, depEphemeral];
    db.deploymentTargets = [
      makeDeploymentTarget({ id: 'dt-def-1', deploymentId: depVaulted.id, assetId: aVaulted.id, status: 'Paused' }),
      makeDeploymentTarget({ id: 'dt-def-2', deploymentId: depEphemeral.id, assetId: aEphemeral.id, status: 'Paused' }),
    ];

    const executedPasses: Array<{ deploymentId: string; assetIds?: string[]; isDeferredRetryPass?: boolean }> = [];
    const res = rearmDeferredRetriesForTenant(db, '', {
      directDbForTest: db,
      skipPersist: true,
      executePass: async (_d, deploymentId, _actor, opts) => {
        executedPasses.push({
          deploymentId,
          assetIds: opts.targetAssetIds,
          isDeferredRetryPass: opts.isDeferredRetryPass,
        });
      },
    });

    assert.equal(res.rearmedCount, 1);
    assert.equal(res.skippedReentryCount, 1);
    assert.match(
      db.deploymentTargets.find((t) => t.id === 'dt-def-2')?.lastError || '',
      /re-enter one-time login credentials/i
    );

    // Wait just past the 2_000ms floor so the re-armed timer fires cleanly, then clean up
    await new Promise((r) => setTimeout(r, 2_150));
    cancelDeferredInstallRetries(depVaulted.id);
    assert.equal(executedPasses.length, 1);
    assert.deepEqual(executedPasses[0], {
      deploymentId: depVaulted.id,
      assetIds: [aVaulted.id],
      isDeferredRetryPass: true,
    });
  });

  it('cleans orphaned .part temp files and resumes interrupted downloads with HTTP 206 Range + full SHA-256 verification', async () => {
    const destDir = makeTempDir('pp-resume-dl-');
    const url = 'https://93.184.216.34/msu/windows11-kb5049999.msu';
    const part1 = Buffer.from('PART_ONE_HEADER_BYTES_');
    const part2 = Buffer.from('PART_TWO_TAIL_PAYLOAD');
    const fullPayload = Buffer.concat([part1, part2]);
    const fullSha = crypto.createHash('sha256').update(fullPayload).digest('hex');

    // Attempt 1 disconnects mid-stream after sending ETag and first half -> preserves .part + .part.meta.json
    // Attempt 2 sends Range + If-Range -> receives 206 Partial Content with second half -> full SHA-256 succeeds
    const plans: MockHttpsPlan[] = [
      {
        statusCode: 200,
        headers: {
          'content-type': 'application/octet-stream',
          'content-length': String(fullPayload.byteLength),
          'accept-ranges': 'bytes',
          etag: '"v1-kb5049999"',
        },
        chunks: [
          { data: part1 },
          { errorAfter: new Error('ECONNRESET simulated network drop') },
        ],
      },
      {
        statusCode: 206,
        headers: {
          'content-type': 'application/octet-stream',
          'content-length': String(part2.byteLength),
          'content-range': `bytes ${part1.byteLength}-${fullPayload.byteLength - 1}/${fullPayload.byteLength}`,
          etag: '"v1-kb5049999"',
        },
        chunks: [{ data: part2 }],
      },
    ];
    const httpsReq = createMockHttpsRequest(plans);

    await assert.rejects(
      () => streamHttpsDownloadToDisk(url, destDir, { expectedSha256: fullSha, httpsRequestFn: httpsReq }),
      /ECONNRESET/
    );

    // Partial temp & metadata files were safely preserved on transient error
    const entriesAfterDrop = fs.readdirSync(destDir);
    assert.equal(entriesAfterDrop.some((n) => n.endsWith('.part')), true);
    assert.equal(entriesAfterDrop.some((n) => n.endsWith('.part.meta.json')), true);

    const resumed = await streamHttpsDownloadToDisk(url, destDir, {
      expectedSha256: fullSha,
      httpsRequestFn: httpsReq,
    });
    assert.equal(plans[1].capturedHeaders?.Range, `bytes=${part1.byteLength}-`);
    assert.equal(plans[1].capturedHeaders?.['If-Range'], '"v1-kb5049999"');
    assert.equal(resumed.resumedFromBytes, part1.byteLength);
    assert.equal(resumed.sizeBytes, fullPayload.byteLength);
    assert.equal(resumed.sha256, fullSha);
    assert.deepEqual(fs.readFileSync(resumed.filePath), fullPayload);
    // Temp .part and .meta.json removed after final verification & rename
    assert.equal(fs.readdirSync(destDir).some((n) => n.startsWith('.download-')), false);

    // Orphan cleanup sweeps stale .download-<hex>.part fragments while leaving fresh ones untouched if maxAgeMs > 0
    const stalePart = path.join(destDir, '.download-deadbeef1234.part');
    const freshPart = path.join(destDir, '.download-cafe567890ab.part');
    fs.writeFileSync(stalePart, 'stale');
    fs.writeFileSync(freshPart, 'fresh');
    const oldTime = new Date(Date.now() - 3600_000);
    fs.utimesSync(stalePart, oldTime, oldTime);

    const cleanedAged = cleanupOrphanedPartFiles(destDir, 60_000);
    assert.equal(cleanedAged, 1);
    assert.equal(fs.existsSync(stalePart), false);
    assert.equal(fs.existsSync(freshPart), true);

    const cleanedAllBoot = cleanupOrphanedPartFiles(destDir, 0);
    assert.equal(cleanedAllBoot, 1);
    assert.equal(fs.existsSync(freshPart), false);

    // Server repeatedly returning HTTP 206 without valid range fails fast rather than looping infinitely
    const bad206Req = createMockHttpsRequest([
      {
        statusCode: 206,
        headers: { 'content-type': 'application/octet-stream', 'content-range': 'bytes 99-120/200' },
        chunks: [{ data: Buffer.from('bad') }],
      },
    ]);
    await assert.rejects(
      () =>
        streamHttpsDownloadToDisk('https://93.184.216.34/msu/bad206.msu', destDir, {
          httpsRequestFn: bad206Req,
        }),
      /206/
    );
  });

  it('creates rotating WAL-safe pre-change SQLite auto-snapshots capped at max retention', () => {
    const dataDir = makeTempDir('pp-autosnap-');
    try {
      const db = createLiveDatabase();
      saveTenantToSqlite(dataDir, 'tenant-default', db);

      for (let i = 1; i <= 7; i++) {
        const res = createAutoSqliteSnapshot(dataDir, {
          reason: `deploy-batch-${i}`,
          maxSnapshots: 5,
          minIntervalMs: 0,
        });
        assert.equal(res.created, true);
      }

      const autoDir = path.join(dataDir, 'backups', 'auto');
      const kept = fs.readdirSync(autoDir).filter((f) => f.endsWith('.sqlite')).sort();
      assert.equal(kept.length, 5);
      // Verify the newest snapshot passes SQLite integrity quick_check
      const check = inspectSqliteBackupFile(path.join(autoDir, kept[kept.length - 1]));
      assert.equal(check.integrityOk, true);
    } finally {
      closeSqlite();
    }
  });
});
