import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { WORKFLOW_LIMITS } from '../shared/workflowLimits.ts';
import {
  approveExclusionRequest,
  createExclusionRequest,
  rejectExclusionRequest,
  sweepExpiredExclusions,
} from '../server/engine/exclusions.ts';
import {
  isDeploymentCredentialReentryRequired,
  markDeploymentEphemeralCredentials,
  retrySaveDeployment,
  runDeploymentExecution,
} from '../server/engine/deployments.ts';
import { isRemoteLoginAuthError } from '../server/engine/preInstallChecks.ts';
import { computeAlerts } from '../server/engine/reporting.ts';
import {
  deleteQuarantinedPatchFile,
  quarantinePatchFile,
} from '../server/patchRepo/manifest.ts';
import { walkRepoFiles } from '../server/patchRepo/paths.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  closeSqlite,
  createSqliteBackupFile,
  loadTenantFromSqlite,
  savePlatformToSqlite,
  saveTenantToSqlite,
} from '../server/storage/sqliteDb.ts';
import {
  makeAsset,
  makeAssetUpdate,
  makeDeployment,
  makeDeploymentTarget,
  makeUpdate,
  makeUser,
} from './testFixtures.ts';

function makeDeploymentScenario(assetOverrides: Partial<Parameters<typeof makeAsset>[0]> = {}) {
  const db = createLiveDatabase();
  db.connectors = [];
  db.maintenanceWindows = [];
  const update = makeUpdate({
    id: 'upd-wf-1',
    externalId: 'KB5049999',
    title: 'Workflow Test Update',
    targetVersion: '10.0.20348.3000',
    affectedProducts: ['Windows Server 2022'],
  });
  const asset = makeAsset({
    id: 'ast-wf-1',
    hostname: 'WF-HOST-01',
    assetType: 'Windows Server',
    connectorId: 'direct-probe',
    connectorHealth: 'Healthy',
    osOrFirmwareVersion: '10.0.20348.2000',
    ...assetOverrides,
  });
  const deployment = makeDeployment({
    id: 'dep-wf-1',
    name: 'Workflow Test Deployment',
    updateId: update.id,
    status: 'Queued',
    maintenanceWindowId: null,
    outsideWindowOverride: true,
    overrideReason: 'Workflow verification test',
  });
  db.updates = [update];
  db.assets = [asset];
  db.assetUpdates = [
    makeAssetUpdate({
      id: 'au-wf-1',
      assetId: asset.id,
      updateId: update.id,
      status: 'Pending',
    }),
  ];
  db.deployments = [deployment];
  db.deploymentTargets = [
    makeDeploymentTarget({
      id: 'dt-wf-1',
      deploymentId: deployment.id,
      assetId: asset.id,
      status: 'Queued',
    }),
  ];
  db.approvals = [];
  return { db, asset, update, deployment };
}

const adminA = { id: 'usr-admin-a', name: 'Alice Admin', role: 'Administrator' as const };
const adminB = { id: 'usr-admin-b', name: 'Bob Approver', role: 'Approver' as const };

describe('Revised 4-page workflow fixes (#1-#28)', () => {
  it('enforces confirmed operational retry limits and WoL timeout constants', () => {
    assert.equal(WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES, 3);
    assert.equal(WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET, 2);
    assert.equal(WORKFLOW_LIMITS.WOL_WAIT_TIMEOUT_MS, 180_000);
    assert.equal(WORKFLOW_LIMITS.WOL_POLL_INTERVAL_MS, 10_000);
  });

  it('classifies remote authentication errors distinctly from transient errors', () => {
    assert.equal(isRemoteLoginAuthError('WinRM access denied (0x80070005)'), true);
    assert.equal(isRemoteLoginAuthError('SSH Permission denied (publickey,password)'), true);
    assert.equal(isRemoteLoginAuthError('Logon failure: unknown user name or bad password'), true);
    assert.equal(isRemoteLoginAuthError('Error 1618: Another installation is already in progress'), false);
    assert.equal(isRemoteLoginAuthError(null), false);
  });

  it('enforces dual approval, sole-admin auto-approve, rejection, and expiry sweep on exclusions', () => {
    // Sole active admin -> auto-approve
    const soleDb = createLiveDatabase();
    const asset = makeAsset({ id: 'ast-ex-1', hostname: 'EX-01' });
    const upd = makeUpdate({ id: 'upd-ex-1', externalId: 'CVE-2026-9001' });
    soleDb.assets = [asset];
    soleDb.updates = [upd];
    soleDb.assetUpdates = [
      makeAssetUpdate({ id: 'au-ex-1', assetId: asset.id, updateId: upd.id, status: 'Pending' }),
    ];
    soleDb.users = [makeUser({ id: adminA.id, name: adminA.name, email: 'a@corp.local', role: 'Administrator', active: true })];

    const futureIso = new Date(Date.now() + 7 * 86_400_000).toISOString();
    const soleRes = createExclusionRequest(soleDb, adminA, {
      assetId: asset.id,
      updateId: upd.id,
      reason: 'Vendor maintenance hold',
      owner: 'Alice',
      expiresAt: futureIso,
    });
    assert.equal(soleRes.autoApproved, true);
    assert.equal(soleRes.exclusion.status, 'Active');
    assert.equal(soleRes.exclusion.soleAdminAutoApproved, true);
    assert.equal(soleDb.assetUpdates[0].status, 'Excluded');

    // Multiple eligible approvers -> pending dual approval, blocks self-approve
    const dualDb = createLiveDatabase();
    dualDb.assets = [asset];
    dualDb.updates = [upd];
    dualDb.assetUpdates = [
      makeAssetUpdate({ id: 'au-ex-2', assetId: asset.id, updateId: upd.id, status: 'Pending' }),
    ];
    dualDb.users = [
      makeUser({ id: adminA.id, name: adminA.name, email: 'a@corp.local', role: 'Administrator', active: true }),
      makeUser({ id: adminB.id, name: adminB.name, email: 'b@corp.local', role: 'Approver', active: true }),
    ];
    const reqRes = createExclusionRequest(dualDb, adminA, {
      assetId: asset.id,
      updateId: upd.id,
      reason: 'Application compatibility testing',
      owner: 'Alice',
      expiresAt: futureIso,
    });
    assert.equal(reqRes.autoApproved, false);
    assert.equal(reqRes.exclusion.status, 'Pending Approval');
    assert.equal(dualDb.assetUpdates[0].status, 'Pending');

    const selfApprove = approveExclusionRequest(dualDb, reqRes.exclusion.id, adminA);
    assert.equal(selfApprove.ok, false);
    assert.equal(selfApprove.ok ? 0 : selfApprove.status, 403);

    const peerApprove = approveExclusionRequest(dualDb, reqRes.exclusion.id, adminB);
    assert.equal(peerApprove.ok, true);
    assert.equal(dualDb.assetUpdates[0].status, 'Excluded');

    // Expiry sweep reverts Active exclusion to Expired and asset update back to Pending
    reqRes.exclusion.expiresAt = new Date(Date.now() - 60_000).toISOString();
    const expiredCount = sweepExpiredExclusions(dualDb);
    assert.equal(expiredCount, 1);
    assert.equal(reqRes.exclusion.status, 'Expired');
    assert.equal(reqRes.exclusion.active, false);
    assert.equal(dualDb.assetUpdates[0].status, 'Pending');
    assert.equal(dualDb.assetUpdates[0].exclusionId, null);

    // Rejection flow
    const req2 = createExclusionRequest(dualDb, adminA, {
      assetId: asset.id,
      updateId: upd.id,
      reason: 'Temporary defer',
      owner: 'Alice',
      expiresAt: futureIso,
    });
    const rej = rejectExclusionRequest(dualDb, req2.exclusion.id, adminB, 'Insufficient justification');
    assert.equal(rej.ok, true);
    assert.equal(req2.exclusion.status, 'Rejected');
    assert.equal(req2.exclusion.rejectedReason, 'Insufficient justification');
  });

  it('quarantines mismatched patch files outside active repo walk and safely deletes them', () => {
    const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-quarantine-'));
    try {
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpRepo;
      const badFile = path.join(tmpRepo, 'bad-update.msu');
      fs.writeFileSync(badFile, 'corrupted-bytes');

      const entry = quarantinePatchFile(db, tmpRepo, badFile, {
        updateId: 'upd-q-1',
        externalId: 'KB5040001',
        filename: 'bad-update.msu',
        expectedSha256: 'aaaa',
        actualSha256: 'bbbb',
        reason: 'SHA-256 mismatch',
        attempts: 3,
        terminalFailure: true,
      });

      assert.equal(fs.existsSync(badFile), false);
      assert.ok(entry.quarantinePath.startsWith('quarantine/'));
      assert.equal(walkRepoFiles(tmpRepo).length, 0, 'quarantine directory must be excluded from active repo scan');

      const deleted = deleteQuarantinedPatchFile(db, entry.id);
      assert.ok(deleted);
      assert.equal((db.quarantinedPatches ?? []).length, 0);
      assert.equal(fs.existsSync(path.join(tmpRepo, entry.quarantinePath)), false);
    } finally {
      fs.rmSync(tmpRepo, { recursive: true, force: true });
    }
  });

  it('marks unsupported transport targets as Not executed and never Compliant', async () => {
    const { db, deployment } = makeDeploymentScenario({
      connectionMethod: 'Manual / CSV',
      connectorId: '',
      ipAddresses: ['10.20.30.40'],
    });
    let executorCalled = false;

    await runDeploymentExecution(db, deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      enforceTransportSupport: true,
      deployExecutor: async () => {
        executorCalled = true;
        throw new Error('Should not execute on unsupported transport');
      },
    });

    assert.equal(executorCalled, false);
    assert.equal(db.deploymentTargets[0].status, 'Not executed');
    assert.equal(db.assetUpdates[0].status, 'Not executed');
    assert.notEqual(db.assetUpdates[0].status, 'Compliant');
    assert.equal(deployment.executionSummary?.notExecutedCount, 1);
  });

  it('waits on Wake-on-LAN and marks target Failed when reachability times out', async () => {
    const { db, deployment } = makeDeploymentScenario();
    let wolCalls = 0;

    await runDeploymentExecution(db, deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      wolTimeoutMs: 40,
      wolPollIntervalMs: 10,
      reachabilityProbe: async () => false,
      wolSender: async (mac) => {
        wolCalls++;
        return { mac, success: true };
      },
      deployExecutor: async () => {
        throw new Error('Must not install while offline');
      },
    });

    assert.equal(wolCalls, 1);
    assert.equal(db.deploymentTargets[0].status, 'Failed');
    assert.match(db.deploymentTargets[0].lastError || '', /Wake timeout/i);
  });

  it('stops retrying remote login after 2 attempts to protect AD accounts from lockout', async () => {
    const { db, deployment } = makeDeploymentScenario();
    let attempts = 0;

    await runDeploymentExecution(db, deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => {
        attempts++;
        return {
          adapterName: 'Mock WinRM',
          deployRes: {
            success: false,
            rebootTriggered: false,
            verifiedInstalled: false,
            adapterName: 'Mock WinRM',
            error: 'Logon failure: unknown user name or bad password (0x8007052e)',
            logs: [],
          },
          verifyRes: null,
        };
      },
    });

    assert.equal(attempts, 1);
    assert.equal(db.deploymentTargets[0].status, 'Failed');
    assert.equal(db.deploymentTargets[0].loginAttempts, 1);

    // Second manual retry hits the 2-attempt AD lockout cap.
    await runDeploymentExecution(db, deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => {
        attempts++;
        return {
          adapterName: 'Mock WinRM',
          deployRes: {
            success: false,
            rebootTriggered: false,
            verifiedInstalled: false,
            adapterName: 'Mock WinRM',
            error: 'Logon failure: unknown user name or bad password (0x8007052e)',
            logs: [],
          },
          verifyRes: null,
        };
      },
    });

    assert.equal(attempts, WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET);
    assert.equal(db.deploymentTargets[0].loginAttempts, 2);
    assert.match(db.deploymentTargets[0].lastError || '', /account lockout/i);
  });

  it('marks target Unverified when verification rescan is inconclusive', async () => {
    const { db, deployment } = makeDeploymentScenario();

    await runDeploymentExecution(db, deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => ({
        adapterName: 'Mock WinRM',
        deployRes: {
          success: true,
          rebootTriggered: false,
          verifiedInstalled: false,
          adapterName: 'Mock WinRM',
          logs: [],
        },
        verifyRes: {
          verified: false,
          adapterName: 'Mock WinRM',
          detectedVersion: 'unknown',
          evidence: 'Rescan timed out before confirming installed KB',
        },
      }),
    });

    assert.equal(db.deploymentTargets[0].status, 'Unverified');
    assert.equal(db.assetUpdates[0].status, 'Unverified');
    assert.equal(deployment.executionSummary?.unverifiedCount, 1);
  });

  it('requires ephemeral credential re-entry when flagged without active session cache', () => {
    const dep = makeDeployment({ id: 'dep-reentry-1', requiresCredentialReentry: true });
    assert.equal(isDeploymentCredentialReentryRequired(dep), true);
    markDeploymentEphemeralCredentials(dep.id);
    assert.equal(isDeploymentCredentialReentryRequired(dep), false);
  });

  it('holds job as Unsaved when save fails and retries save only without re-running executor', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-unsaved-'));
    const prevDataDir = process.env.PATCHPILOT_DATA_DIR;
    process.env.PATCHPILOT_DATA_DIR = tmpDir;
    try {
      const storage = await import('../server/storage/store.ts');
      const tenantId = 'tenant-default';
      const db = storage.getTenantDatabase(tenantId);
      const { asset, update, deployment } = makeDeploymentScenario();
      db.assets = [asset];
      db.updates = [update];
      db.assetUpdates = [
        makeAssetUpdate({ id: 'au-wf-1', assetId: asset.id, updateId: update.id, status: 'Pending' }),
      ];
      db.deployments = [deployment];
      db.deploymentTargets = [
        makeDeploymentTarget({ id: 'dt-wf-1', deploymentId: deployment.id, assetId: asset.id, status: 'Queued' }),
      ];
      db.approvals = [];

      let executorRuns = 0;
      await runDeploymentExecution(db, deployment.id, adminA, {
        skipPreInstallCheck: true,
        tenantId,
        persistFn: () => {
          throw new Error('SQLITE_BUSY: database is locked');
        },
        deployExecutor: async () => {
          executorRuns++;
          return {
            adapterName: 'Mock WinRM',
            deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock WinRM', logs: [] },
            verifyRes: { verified: true, adapterName: 'Mock WinRM', detectedVersion: '10.0.20348.3000', evidence: 'Verified' },
          };
        },
      });

      assert.equal(executorRuns, 1);
      assert.equal(deployment.status, 'Unsaved');
      assert.match(deployment.unsavedError || '', /SQLITE_BUSY/i);

      // Now retry save only — executor must NOT run again.
      const saved = retrySaveDeployment(tenantId, deployment.id, adminA, () => {
        /* simulated successful write */
      });
      assert.equal(saved.ok, true);
      assert.equal(executorRuns, 1);
      assert.equal(deployment.status, 'Completed');
      assert.equal(deployment.unsavedError, null);
    } finally {
      closeSqlite();
      if (prevDataDir === undefined) delete process.env.PATCHPILOT_DATA_DIR;
      else process.env.PATCHPILOT_DATA_DIR = prevDataDir;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('persists Setup Wizard progress per tenant and creates a WAL-safe SQLite backup file', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-sqlite-wf-'));
    try {
      const now = new Date().toISOString();
      savePlatformToSqlite(tmpDir, {
        schemaVersion: 3,
        bootstrapClaimed: true,
        tenants: [
          {
            id: 't-wf',
            name: 'Workflow Corp',
            slug: 'workflow-corp',
            subscriptionStatus: 'Active',
            billingEmail: 'admin@workflow.local',
            createdAt: now,
            updatedAt: now,
            ssoConfig: {
              enabled: false,
              provider: 'OIDC',
              issuerUrl: '',
              clientId: '',
              domainHint: '',
              enforceSso: false,
              defaultRole: 'Read-only user',
              hasClientSecret: false,
            },
          },
        ],
        userCredentials: {},
        emailIndex: {},
        revokedSessionJtis: {},
        connectorRegistry: {},
      });

      const db = createLiveDatabase();
      db.wizardProgress = {
        lastStepId: 'discover',
        skippedStepIds: ['credentials'],
        completedAt: null,
        savedAt: now,
      };
      saveTenantToSqlite(tmpDir, 't-wf', db);

      const reloaded = loadTenantFromSqlite(tmpDir, 't-wf');
      assert.ok(reloaded);
      assert.deepEqual(reloaded.wizardProgress, db.wizardProgress);

      const backup = createSqliteBackupFile(tmpDir);
      assert.ok(backup.sizeBytes > 0);
      assert.ok(backup.filename.endsWith('.sqlite'));
      const backupPath = path.resolve(tmpDir, 'backups', backup.filename);
      assert.equal(fs.existsSync(backupPath), true);
    } finally {
      closeSqlite();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('emits alerts for Unsaved deployments, stale threat feeds, and quarantined patches', () => {
    const db = createLiveDatabase();
    db.settings.feedStale = true;
    db.settings.lastGoodFeedSyncAt = '2026-12-20T00:00:00.000Z';
    db.settings.lastFeedSyncError = 'Upstream CISA timeout';
    db.deployments = [
      makeDeployment({
        id: 'dep-unsaved-alert',
        name: 'Locked Rollout',
        status: 'Unsaved',
        unsavedError: 'disk full',
      }),
    ];
    db.quarantinedPatches = [
      {
        id: 'quar-1',
        updateId: 'upd-1',
        externalId: 'KB5049999',
        filename: 'kb5049999.msu',
        quarantinePath: 'quarantine/kb5049999.msu',
        expectedSha256: 'aaa',
        actualSha256: 'bbb',
        reason: 'Hash mismatch',
        attempts: 3,
        maxAttempts: 3,
        terminalFailure: true,
        quarantinedAt: new Date().toISOString(),
      },
    ];

    const alerts = computeAlerts(db);
    assert.ok(alerts.some((a) => a.title.includes('Locked Rollout') && a.title.includes('Unsaved')));
    assert.ok(alerts.some((a) => a.category === 'Vulnerability' && /stale/i.test(a.title)));
    assert.ok(alerts.some((a) => a.category === 'Storage' && /Patch Download Failed/i.test(a.title)));
  });

  it('separates Auth Failed, Safety Failed, Exec Failed, and Wake Timeout in target results, summaries, and alerts', async () => {
    // 1) Wake Timeout
    const wake = makeDeploymentScenario();
    await runDeploymentExecution(wake.db, wake.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      wolTimeoutMs: 30,
      wolPollIntervalMs: 10,
      reachabilityProbe: async () => false,
      wolSender: async (mac) => ({ mac, success: true }),
      deployExecutor: async () => {
        throw new Error('Should not run while offline');
      },
    });
    assert.equal(wake.db.deploymentTargets[0].failureType, 'Wake Timeout');
    assert.equal(wake.deployment.executionSummary?.wakeTimeoutCount, 1);
    assert.equal(wake.deployment.executionSummary?.execFailedCount ?? 0, 0);
    assert.ok(computeAlerts(wake.db).some((a) => /Wake timeout/i.test(a.detail)));

    // 2) Safety Failed (non-deferrable low disk) — no auto-retry
    const safety = makeDeploymentScenario();
    let safetyExecRuns = 0;
    await runDeploymentExecution(safety.db, safety.deployment.id, adminA, {
      skipPersist: true,
      safetyChecker: async () => ({
        safe: false,
        deferrable: false,
        pendingShutdown: false,
        pendingReboot: false,
        installerLockActive: false,
        lockDetails: null,
        diskOk: false,
        diskReason: 'Insufficient disk space (1.0 GB free, 2.0 GB required)',
        reason: 'Insufficient disk space (1.0 GB free, 2.0 GB required)',
        checkedAt: new Date().toISOString(),
      }),
      deployExecutor: async () => {
        safetyExecRuns++;
        throw new Error('Must not execute when disk safety check fails');
      },
    });
    assert.equal(safetyExecRuns, 0);
    assert.equal(safety.db.deploymentTargets[0].status, 'Failed');
    assert.equal(safety.db.deploymentTargets[0].failureType, 'Safety Failed');
    assert.equal(safety.deployment.executionSummary?.safetyFailedCount, 1);
    assert.ok(computeAlerts(safety.db).some((a) => /Safety Failed/i.test(a.detail)));

    // 3) Auth Failed when 2-attempt login limit reached — no auto-retry
    const auth = makeDeploymentScenario();
    for (let run = 0; run < 2; run++) {
      await runDeploymentExecution(auth.db, auth.deployment.id, adminA, {
        skipPersist: true,
        skipPreInstallCheck: true,
        deployExecutor: async () => ({
          adapterName: 'Mock WinRM',
          deployRes: {
            success: false,
            rebootTriggered: false,
            verifiedInstalled: false,
            adapterName: 'Mock WinRM',
            error: 'Logon failure: unknown user name or bad password (0x8007052e)',
            logs: [],
          },
          verifyRes: null,
        }),
      });
    }
    assert.equal(auth.db.deploymentTargets[0].failureType, 'Auth Failed');
    assert.equal(auth.deployment.executionSummary?.authFailedCount, 1);
    assert.equal(auth.deployment.executionSummary?.execFailedCount ?? 0, 0);
    assert.ok(computeAlerts(auth.db).some((a) => /Auth Failed/i.test(a.detail)));

    // 4) Exec Failed on install failure
    const exec = makeDeploymentScenario();
    await runDeploymentExecution(exec.db, exec.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => ({
        adapterName: 'Mock WinRM',
        deployRes: {
          success: false,
          rebootTriggered: false,
          verifiedInstalled: false,
          adapterName: 'Mock WinRM',
          error: 'Exit code 1603: Fatal error during installation',
          logs: [],
        },
        verifyRes: null,
      }),
    });
    assert.equal(exec.db.deploymentTargets[0].failureType, 'Exec Failed');
    assert.equal(exec.deployment.executionSummary?.execFailedCount, 1);
    assert.ok(computeAlerts(exec.db).some((a) => /Exec Failed/i.test(a.detail)));
  });

  it('re-checks approved unexpired exclusions before execution, audits skips, and runs expired ones', async () => {
    // Active approved unexpired exclusion -> skipped & audited
    const active = makeDeploymentScenario();
    active.db.users = [makeUser({ id: adminA.id, name: adminA.name, email: 'a@corp.local', role: 'Administrator', active: true })];
    const exRes = createExclusionRequest(active.db, adminA, {
      assetId: active.asset.id,
      updateId: active.update.id,
      reason: 'Change freeze hold',
      owner: 'Alice',
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    });
    assert.equal(exRes.exclusion.status, 'Active');
    let activeExecRuns = 0;

    await runDeploymentExecution(active.db, active.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => {
        activeExecRuns++;
        throw new Error('Excluded target must never execute');
      },
    });
    assert.equal(activeExecRuns, 0);
    assert.equal(active.db.deploymentTargets[0].status, 'Skipped');
    assert.equal(active.db.deploymentTargets[0].skippedExcluded, true);
    assert.equal(active.deployment.executionSummary?.skippedExcludedCount, 1);
    assert.ok(
      active.db.auditLog.some((e) => e.action === 'DEPLOYMENT_TARGET_SKIPPED_EXCLUDED')
    );

    // Expired exclusion -> reverts to Pending and executes normally
    const expired = makeDeploymentScenario();
    expired.db.users = [makeUser({ id: adminA.id, name: adminA.name, email: 'a@corp.local', role: 'Administrator', active: true })];
    const exExpired = createExclusionRequest(expired.db, adminA, {
      assetId: expired.asset.id,
      updateId: expired.update.id,
      reason: 'Past maintenance hold',
      owner: 'Alice',
      expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
    });
    exExpired.exclusion.expiresAt = new Date(Date.now() - 60_000).toISOString();
    let expiredExecRuns = 0;

    await runDeploymentExecution(expired.db, expired.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => {
        expiredExecRuns++;
        return {
          adapterName: 'Mock WinRM',
          deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock WinRM', logs: [] },
          verifyRes: { verified: true, adapterName: 'Mock WinRM', detectedVersion: '10.0.20348.3000', evidence: 'Installed' },
        };
      },
    });
    assert.equal(expiredExecRuns, 1);
    assert.equal(exExpired.exclusion.status, 'Expired');
    assert.equal(expired.db.deploymentTargets[0].status, 'Succeeded');
  });

  it('persists credentialsPending flag inside Setup Wizard progress', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-cred-pending-'));
    try {
      const now = new Date().toISOString();
      savePlatformToSqlite(tmpDir, {
        schemaVersion: 3,
        bootstrapClaimed: true,
        tenants: [
          {
            id: 't-cp',
            name: 'Cred Pending Corp',
            slug: 'cred-pending-corp',
            subscriptionStatus: 'Active',
            billingEmail: 'admin@cp.local',
            createdAt: now,
            updatedAt: now,
            ssoConfig: {
              enabled: false,
              provider: 'OIDC',
              issuerUrl: '',
              clientId: '',
              domainHint: '',
              enforceSso: false,
              defaultRole: 'Read-only user',
              hasClientSecret: false,
            },
          },
        ],
        userCredentials: {},
        emailIndex: {},
        revokedSessionJtis: {},
        connectorRegistry: {},
      });

      const db = createLiveDatabase();
      db.wizardProgress = {
        lastStepId: 'discover',
        skippedStepIds: ['credentials'],
        credentialsPending: true,
        completedAt: null,
        savedAt: now,
      };
      saveTenantToSqlite(tmpDir, 't-cp', db);

      const reloaded = loadTenantFromSqlite(tmpDir, 't-cp');
      assert.equal(reloaded?.wizardProgress?.credentialsPending, true);
    } finally {
      closeSqlite();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
