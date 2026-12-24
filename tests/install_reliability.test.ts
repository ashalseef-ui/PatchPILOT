import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import {
  cancelDeferredInstallRetries,
  runDeploymentExecution,
} from '../server/engine.ts';
import {
  isTransientInstallError,
  withTimeoutAbort,
} from '../server/engine/preInstallChecks.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  makeAsset,
  makeAssetUpdate,
  makeDeployment,
  makeDeploymentTarget,
  makeUpdate,
} from './testFixtures.ts';

const adminActor = { id: 'usr-admin', name: 'Alice Admin', role: 'Administrator' as const };

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function makeBaseDeploymentDb(assetCount = 1) {
  const db = createLiveDatabase();
  db.connectors = [];
  db.maintenanceWindows = [];
  const update = makeUpdate({
    id: 'upd-rel',
    externalId: 'KB5040442',
    title: 'Cumulative Security Update (KB5040442)',
    targetVersion: '10.0.20348.2582',
    downloadSizeMb: 120,
    affectedProducts: ['Windows Server 2022'],
  });
  db.updates = [update];
  db.assets = [];
  db.assetUpdates = [];
  db.deploymentTargets = [];
  for (let i = 1; i <= assetCount; i++) {
    const asset = makeAsset({
      id: `ast-rel-${i}`,
      hostname: `SRV-REL-0${i}`,
      assetType: 'Windows Server',
      connectorId: 'direct-probe',
      connectorHealth: 'Healthy',
      osOrFirmwareVersion: '10.0.20348.2227',
    });
    db.assets.push(asset);
    db.assetUpdates.push(
      makeAssetUpdate({
        id: `au-rel-${i}`,
        assetId: asset.id,
        updateId: update.id,
        status: 'Pending',
      })
    );
    db.deploymentTargets.push(
      makeDeploymentTarget({
        id: `dt-rel-${i}`,
        deploymentId: 'dep-rel',
        assetId: asset.id,
        status: 'Queued',
      })
    );
  }
  const deployment = makeDeployment({
    id: 'dep-rel',
    name: 'Reliability Test Rollout',
    updateId: update.id,
    status: 'Queued',
    maintenanceWindowId: null,
    outsideWindowOverride: true,
    overrideReason: 'Automated reliability test',
  });
  db.deployments = [deployment];
  db.approvals = [];
  return { db, deployment, update };
}

describe('Robust Install Engine (pre-checks, deferred 3m retry, 5m timeout, transient retry, selective targets)', () => {
  it('detects transient errors accurately and ignores permanent or user-stopped errors', () => {
    assert.equal(isTransientInstallError('Error 1618: Another installation is already in progress'), true);
    assert.equal(isTransientInstallError('ECONNRESET while talking to WinRM'), true);
    assert.equal(isTransientInstallError('dpkg frontend lock held by another process'), true);
    assert.equal(isTransientInstallError('Timed out after 5 minute(s) waiting for KB5040442'), true);
    assert.equal(isTransientInstallError('Stopped by user.'), false);
    assert.equal(isTransientInstallError('SHA-256 verification failed: corrupt package'), false);
    assert.equal(isTransientInstallError('Access denied (0x80070005)'), false);
  });

  it('hard-aborts a hung install via withTimeoutAbort and reports a clear timeout error', async () => {
    let signalWasAborted = false;
    await assert.rejects(
      () =>
        withTimeoutAbort(
          async (signal) => {
            signal.addEventListener('abort', () => {
              signalWasAborted = true;
            });
            await wait(500);
            return 'never';
          },
          40,
          undefined,
          'KB5040442 on SRV-REL-01'
        ),
      /Timed out after .* KB5040442 on SRV-REL-01; hung process aborted/i
    );
    assert.equal(signalWasAborted, true);
  });

  it('defers install when shutdown/reboot/lock is active, retries in background, and installs once device clears', async () => {
    const { db, deployment } = makeBaseDeploymentDb(1);
    let checkCount = 0;
    let installCount = 0;

    const first = await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      tenantId: 'test-defer-clear',
      deferredRetryDelayMs: 50,
      safetyChecker: async () => {
        checkCount++;
        if (checkCount === 1) {
          return {
            safe: false,
            deferrable: true,
            pendingShutdown: true,
            pendingReboot: false,
            installerLockActive: true,
            lockDetails: 'msiexec.exe',
            diskOk: true,
            diskReason: null,
            checkedAt: new Date().toISOString(),
            reason: 'Pending shutdown process (shutdown.exe) detected; Active installer lock: msiexec.exe',
          };
        }
        return {
          safe: true,
          deferrable: false,
          pendingShutdown: false,
          pendingReboot: false,
          installerLockActive: false,
          lockDetails: null,
          diskOk: true,
          diskReason: null,
          checkedAt: new Date().toISOString(),
          reason: null,
        };
      },
      deployExecutor: async () => {
        installCount++;
        return {
          adapterName: 'Mock Windows Adapter',
          deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock Windows Adapter', logs: [] },
          verifyRes: { verified: true, adapterName: 'Mock Windows Adapter', detectedVersion: '10.0.20348.2582', evidence: 'Verified KB5040442 installed' },
        };
      },
    });

    assert.equal(first.deployment.status, 'Paused');
    assert.equal(first.deployment.executionSummary?.deferredCount, 1);
    assert.equal(first.deployment.executionSummary?.targets[0].status, 'Deferred');
    assert.equal(installCount, 0);

    await wait(160);
    assert.equal(checkCount, 2);
    assert.equal(installCount, 1);
    assert.equal(deployment.status, 'Completed');
    assert.equal(deployment.successCount, 1);
    assert.equal(deployment.executionSummary?.targets[0].status, 'Succeeded');
    assert.equal(deployment.executionSummary?.targets[0].verifiedInstalled, true);
  });

  it('skips cleanly after the single background retry if the device is still blocked (no infinite loops)', async () => {
    const { db, deployment } = makeBaseDeploymentDb(1);
    let checkCount = 0;

    await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      tenantId: 'test-defer-skip',
      deferredRetryDelayMs: 45,
      safetyChecker: async () => {
        checkCount++;
        return {
          safe: false,
          deferrable: true,
          pendingShutdown: false,
          pendingReboot: true,
          installerLockActive: false,
          lockDetails: null,
          diskOk: true,
          diskReason: null,
          checkedAt: new Date().toISOString(),
          reason: 'Windows Update reboot required',
        };
      },
    });

    assert.equal(deployment.executionSummary?.deferredCount, 1);
    await wait(200);
    assert.equal(checkCount, 2, 'must retry exactly once and stop');
    const target = db.deploymentTargets[0];
    assert.equal(target.status, 'Skipped');
    assert.equal(deployment.executionSummary?.targets[0].status, 'Skipped');
    assert.equal(deployment.executionSummary?.targets[0].deferredRetryAttempted, true);
    assert.equal(deployment.executionSummary?.deferredCount, 0);
  });

  it('cancels pending deferred retry timers via cancelDeferredInstallRetries', async () => {
    const { db, deployment } = makeBaseDeploymentDb(1);
    let checkCount = 0;

    await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      tenantId: 'test-defer-cancel',
      deferredRetryDelayMs: 80,
      safetyChecker: async () => {
        checkCount++;
        return {
          safe: false,
          deferrable: true,
          pendingShutdown: true,
          pendingReboot: false,
          installerLockActive: false,
          lockDetails: null,
          diskOk: true,
          diskReason: null,
          checkedAt: new Date().toISOString(),
          reason: 'Pending shutdown process',
        };
      },
    });

    const cleared = cancelDeferredInstallRetries(deployment.id);
    assert.equal(cleared, 1);
    await wait(140);
    assert.equal(checkCount, 1, 'cancelled timer must not fire');
  });

  it('fails cleanly on insufficient disk space without attempting install', async () => {
    const { db, deployment } = makeBaseDeploymentDb(1);
    let installCalled = false;

    const res = await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      tenantId: 'test-low-disk',
      safetyChecker: async () => ({
        safe: false,
        deferrable: false,
        pendingShutdown: false,
        pendingReboot: false,
        installerLockActive: false,
        lockDetails: null,
        diskOk: false,
        diskReason: 'Volume C: has 0.10 GB free, below 256 MB required.',
        checkedAt: new Date().toISOString(),
        reason: 'Volume C: has 0.10 GB free, below 256 MB required.',
      }),
      deployExecutor: async () => {
        installCalled = true;
        return {
          adapterName: 'Mock',
          deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock', logs: [] },
          verifyRes: { verified: true, adapterName: 'Mock', detectedVersion: '1', evidence: 'ok' },
        };
      },
    });

    assert.equal(installCalled, false);
    assert.equal(res.pausedDueToThreshold, true);
    assert.equal(deployment.status, 'Paused');
    assert.equal(db.deploymentTargets[0].status, 'Failed');
    assert.equal(deployment.failureCount, 1);
    assert.match(db.deploymentTargets[0].lastError || '', /0\.10 GB free/i);
  });

  it('retries once automatically on transient error (1618 / ECONNRESET) and succeeds on second attempt', async () => {
    const { db, deployment } = makeBaseDeploymentDb(1);
    let attempts = 0;

    await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      skipPreInstallCheck: true,
      tenantId: 'test-transient-retry',
      perDeviceTimeoutMs: 2_000,
      deployExecutor: async () => {
        attempts++;
        if (attempts === 1) {
          return {
            adapterName: 'Mock WinRM',
            deployRes: {
              success: false,
              rebootTriggered: false,
              verifiedInstalled: false,
              adapterName: 'Mock WinRM',
              error: 'Error 1618: Another installation is already in progress',
              logs: [],
            },
            verifyRes: null,
          };
        }
        return {
          adapterName: 'Mock WinRM',
          deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock WinRM', logs: [] },
          verifyRes: { verified: true, adapterName: 'Mock WinRM', detectedVersion: '10.0.20348.2582', evidence: 'Verified on retry' },
        };
      },
    });

    assert.equal(attempts, 2);
    assert.equal(deployment.status, 'Completed');
    assert.equal(deployment.executionSummary?.retriedCount, 1);
    assert.equal(deployment.executionSummary?.targets[0].retriedTransientError, true);
    assert.equal(deployment.executionSummary?.targets[0].attemptsMade, 2);
  });

  it('does NOT auto-retry on permanent error', async () => {
    const { db, deployment } = makeBaseDeploymentDb(1);
    let attempts = 0;

    const res = await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      skipPreInstallCheck: true,
      tenantId: 'test-perm-err',
      deployExecutor: async () => {
        attempts++;
        return {
          adapterName: 'Mock WinRM',
          deployRes: {
            success: false,
            rebootTriggered: false,
            verifiedInstalled: false,
            adapterName: 'Mock WinRM',
            error: 'SHA-256 checksum mismatch on installer',
            logs: [],
          },
          verifyRes: null,
        };
      },
    });

    assert.equal(attempts, 1);
    assert.equal(res.pausedDueToThreshold, true);
    assert.equal(deployment.status, 'Paused');
    assert.equal(db.deploymentTargets[0].status, 'Failed');
    assert.equal(deployment.executionSummary?.retriedCount, 0);
  });

  it('supports selective targetAssetIds install and preserves status/reports for untouched devices', async () => {
    const { db, deployment } = makeBaseDeploymentDb(2);
    const seenAssets: string[] = [];

    await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      skipPreInstallCheck: true,
      tenantId: 'test-selective',
      targetAssetIds: ['ast-rel-2'],
      deployExecutor: async ({ asset }) => {
        seenAssets.push(asset.id);
        return {
          adapterName: 'Mock',
          deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock', logs: [] },
          verifyRes: { verified: true, adapterName: 'Mock', detectedVersion: '10.0.20348.2582', evidence: 'ok' },
        };
      },
    });

    assert.deepEqual(seenAssets, ['ast-rel-2']);
    assert.equal(db.deploymentTargets.find((t) => t.assetId === 'ast-rel-1')?.status, 'Queued');
    assert.equal(db.deploymentTargets.find((t) => t.assetId === 'ast-rel-2')?.status, 'Succeeded');
    assert.equal(deployment.status, 'Partially Completed');

    // Now install remaining device selectively; deployment should complete cleanly with both in report.
    await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      skipPreInstallCheck: true,
      tenantId: 'test-selective',
      targetAssetIds: ['ast-rel-1'],
      deployExecutor: async ({ asset }) => {
        seenAssets.push(asset.id);
        return {
          adapterName: 'Mock',
          deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock', logs: [] },
          verifyRes: { verified: true, adapterName: 'Mock', detectedVersion: '10.0.20348.2582', evidence: 'ok' },
        };
      },
    });

    assert.equal(deployment.status, 'Completed');
    assert.equal(deployment.successCount, 2);
    assert.equal(deployment.executionSummary?.targets.length, 2);
  });

  it('rejects malformed targetAssetIds on POST /api/deployments/:id/execute with HTTP 400', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-inst-api-'));
    const prevDataDir = process.env.PATCHPILOT_DATA_DIR;
    const prevRequireAuth = process.env.PATCHPILOT_REQUIRE_AUTH;
    const prevSessionSecret = process.env.PATCHPILOT_SESSION_SECRET;
    process.env.PATCHPILOT_DATA_DIR = tmpDir;
    process.env.PATCHPILOT_REQUIRE_AUTH = '0';
    process.env.PATCHPILOT_SESSION_SECRET = crypto.randomBytes(24).toString('hex');

    const { createDeploymentsRouter } = await import('../server/routes/deployments.ts');
    const app = express();
    app.use(express.json());
    app.use('/api', createDeploymentsRouter());

    const server = app.listen(0);
    try {
      await new Promise<void>((resolve) => server.once('listening', () => resolve()));
      const addr = server.address();
      assert.ok(addr && typeof addr === 'object');
      const res = await fetch(`http://127.0.0.1:${addr.port}/api/deployments/dep-nonexistent/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetAssetIds: [] }),
      });
      assert.equal(res.status, 400);
      const body = (await res.json()) as { error?: string };
      assert.match(body.error || '', /Select at least one target device/i);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      if (prevDataDir === undefined) delete process.env.PATCHPILOT_DATA_DIR;
      else process.env.PATCHPILOT_DATA_DIR = prevDataDir;
      if (prevRequireAuth === undefined) delete process.env.PATCHPILOT_REQUIRE_AUTH;
      else process.env.PATCHPILOT_REQUIRE_AUTH = prevRequireAuth;
      if (prevSessionSecret === undefined) delete process.env.PATCHPILOT_SESSION_SECRET;
      else process.env.PATCHPILOT_SESSION_SECRET = prevSessionSecret;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('hardens Windows deploy and verify PowerShell scripts against spaces, IPv4 Kerberos, and hung processes', async () => {
    const {
      buildRemoteWindowsDeployPsScript,
      buildRemoteWindowsVerifyPsScript,
    } = await import('../server/remoteScan/windowsDeploy.ts');
    const deployPs = buildRemoteWindowsDeployPsScript();
    const verifyPs = buildRemoteWindowsVerifyPsScript();

    assert.match(deployPs, /function Invoke-ProcBounded/);
    assert.match(deployPs, /WaitForExit\(\$timeoutMs\)/);
    assert.match(deployPs, /New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 300000/);
    assert.match(deployPs, /if\(\$am -eq 'Kerberos' -and \$isIp\)\{continue\}/);
    assert.match(deployPs, /Join-Path \$env:SystemRoot 'Temp'/);
    assert.match(deployPs, /try\{return \(\$rawTxt\|ConvertFrom-Json\)\}catch\{\}/);

    assert.match(verifyPs, /New-PSSessionOption -OpenTimeout 12000 -OperationTimeout 60000/);
    assert.match(verifyPs, /if\(\$am -eq 'Kerberos' -and \$isIp\)\{continue\}/);
    assert.match(deployPs, /Get-AuthenticodeSignature/);
    assert.match(deployPs, /HashMismatch/);
    assert.match(deployPs, /NotTrusted/);
    assert.match(deployPs, /reqAuthSig/);
  });

  it('automatically rolls back earlier succeeded targets when threshold triggers and autoRollbackOnFailure is enabled', async () => {
    const { db, deployment } = makeBaseDeploymentDb(6);
    db.settings.defaultFailureThresholdPercent = 30;
    db.maintenanceWindows = [
      {
        id: 'mw-rolling-rb',
        name: 'Rolling Safety Window',
        assetGroup: 'All Windows',
        recurrence: 'Weekly',
        dayOfWeek: 'Sunday',
        startTime: '00:00',
        endTime: '23:59',
        nextRunAt: new Date(Date.now() + 3600_000).toISOString(),
        timezone: 'UTC',
        blackoutDates: [],
        maxConcurrentJobs: 3,
        preHealthChecks: ['Disk space check'],
        postHealthChecks: [],
        failureThresholdPercent: 30,
        rebootCoordination: 'Staggered',
        sequencingStrategy: 'Rolling',
        active: true,
      },
    ];
    deployment.maintenanceWindowId = 'mw-rolling-rb';
    deployment.outsideWindowOverride = true;

    const executed: string[] = [];
    const res = await runDeploymentExecution(db, deployment.id, adminActor, {
      skipPersist: true,
      skipPreInstallCheck: true,
      tenantId: 'test-threshold-autorollback',
      sequencingStrategy: 'Rolling',
      autoRollbackOnFailure: true,
      deployExecutor: async ({ asset }) => {
        executed.push(asset.id);
        if (asset.id === 'ast-rel-1') {
          return {
            adapterName: 'Mock WinRM',
            deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock WinRM', logs: [] },
            verifyRes: { verified: true, adapterName: 'Mock WinRM', detectedVersion: '10.0.20348.2582', evidence: 'ok' },
          };
        }
        return {
          adapterName: 'Mock WinRM',
          deployRes: {
            success: false,
            rebootTriggered: false,
            verifiedInstalled: false,
            adapterName: 'Mock WinRM',
            error: 'Windows Installer exit code 1603: fatal error during installation',
            logs: [],
          },
          verifyRes: null,
        };
      },
    });

    assert.equal(executed.length, 3, 'Wave 1 of maxConcurrentJobs=3 runs before Wave 2 pauses');
    assert.equal(res.pausedDueToThreshold, true);
    assert.equal(deployment.executionSummary?.autoRollbackTriggered, true);
    assert.equal(deployment.status, 'Paused');
    assert.match(deployment.executionSummary?.rootCauseSummary || '', /1603/);
    assert.equal(db.deploymentTargets.find((t) => t.assetId === 'ast-rel-1')?.status, 'Rolled Back');
    assert.equal(db.deploymentTargets.find((t) => t.assetId === 'ast-rel-4')?.status, 'Paused');
    assert.ok(deployment.rollbackSummary);
  });

  it('translates Windows Installer/DISM/Authenticode errors and aggregates dominant rollout root cause', async () => {
    const { analyzeRolloutFailures, translateErrorMessage } = await import('../shared/errorHints.ts');

    const sigHint = translateErrorMessage('Install blocked: Authenticode status HashMismatch');
    assert.equal(sigHint.matched, true);
    assert.match(sigHint.summary, /signature verification failed/i);

    const dismHint = translateErrorMessage('DISM failed with 0x800f081f source files not found');
    assert.equal(dismHint.matched, true);
    assert.match(dismHint.suggestion, /RestoreHealth/i);

    const naHint = translateErrorMessage('WUSA exited 2359302 (0x80240017)');
    assert.equal(naHint.matched, true);
    assert.match(naHint.summary, /not applicable/i);

    const analysis = analyzeRolloutFailures([
      { hostname: 'SRV-01', status: 'Failed', lastError: 'Authenticode check failed: NotTrusted' },
      { hostname: 'SRV-02', status: 'Failed', lastError: 'SHA-256 verification failed on package' },
      { hostname: 'SRV-03', status: 'Failed', lastError: 'Timed out connecting to WinRM' },
      { hostname: 'SRV-04', status: 'Succeeded', lastError: null },
    ]);
    assert.ok(analysis);
    assert.equal(analysis.category, 'Integrity');
    assert.equal(analysis.count, 2);
    assert.match(analysis.summary, /2\/3 failed target/);
  });
});

