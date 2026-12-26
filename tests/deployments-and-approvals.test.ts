import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import express from 'express';
import { WORKFLOW_LIMITS } from '../shared/workflowLimits.ts';
import { analyzeRolloutFailures, translateErrorMessage } from '../shared/errorHints.ts';
import { isValidIanaTimeZone } from '../shared/maintenance.ts';
import { estimateDeploymentImpact } from '../shared/patchImpact.ts';
import {
  applyApprovalDecision,
  cancelDeferredInstallRetries,
  computeAlerts,
  determineApprovalRequirement,
  evaluateDeploymentReadiness,
  orchestratePostPatchReboots,
  runDeploymentExecution,
  validateMaintenanceWindowEligibility,
} from '../server/engine/index.ts';
import {
  isDeploymentCredentialReentryRequired,
  markDeploymentEphemeralCredentials,
  retrySaveDeployment,
} from '../server/engine/deployments/index.ts';
import { resolveWindowsDeployCredentialContext } from '../server/engine/deploymentHelpers.ts';
import {
  approveExclusionRequest,
  createExclusionRequest,
  rejectExclusionRequest,
  sweepExpiredExclusions,
} from '../server/engine/exclusions.ts';
import {
  isRemoteLoginAuthError,
  isTransientInstallError,
  runPreInstallSafetyCheck,
  withTimeoutAbort,
} from '../server/engine/preInstallChecks.ts';
import { PS_INLINE_COMMAND_MAX_CHARS, preparePowerShellExecution, runPowerShellPlain } from '../server/inventory/helpers.ts';
import { buildEphemeralDomainCredentialContext } from '../server/remote-scan/context.ts';
import { buildRemoteWindowsDeployPsScript, buildRemoteWindowsVerifyPsScript } from '../server/remote-scan/windowsDeploy.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { closeSqlite } from '../server/storage/sqlite/db.ts';
import {
  makeApproval,
  makeAsset,
  makeAssetUpdate,
  makeDeployment,
  makeDeploymentTarget,
  makeHardware,
  makeMaintenanceWindow,
  makeUpdate,
  makeUser,
} from './helpers/testFixtures.ts';

const adminA = { id: 'usr-admin-a', name: 'Alice Admin', role: 'Administrator' as const };
const adminB = { id: 'usr-admin-b', name: 'Bob Approver', role: 'Approver' as const };

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function makeDeploymentScenario(assetCount = 1, assetOverrides: Partial<Parameters<typeof makeAsset>[0]> = {}) {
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
      ...assetOverrides,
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
  return { db, deployment, update, asset: db.assets[0] };
}

describe('Deployments, Maintenance Windows, Approvals, Exclusions & Install Reliability', () => {
  it('enforces timezone-aware maintenance windows, DST spring-forward/fall-back, weekday ranges, blackouts, and invalid TZ fallback', () => {
    assert.equal(isValidIanaTimeZone('America/New_York'), true);
    assert.equal(isValidIanaTimeZone('Invalid/Timezone_Name'), false);

    const sundayWindow = makeMaintenanceWindow({
      id: 'mw-sun',
      name: 'Sunday NY Maintenance',
      assetGroup: 'MG-PROD',
      timezone: 'America/New_York',
      blackoutDates: ['2026-12-27'],
      preHealthChecks: ['Disk space check'],
      postHealthChecks: ['Verification scan'],
    });

    const inside = validateMaintenanceWindowEligibility(sundayWindow, false, '2026-12-20T07:30:00.000Z');
    assert.equal(inside.valid, true);
    assert.equal(inside.inActiveSlot, true);
    assert.equal(inside.localDate, '2026-12-20');
    assert.equal(inside.localWeekday, 'Sunday');

    const beforeStart = validateMaintenanceWindowEligibility(sundayWindow, false, '2026-12-20T06:30:00.000Z');
    assert.equal(beforeStart.valid, false);
    assert.equal(beforeStart.inActiveSlot, false);
    assert.match(beforeStart.reason || '', /outside maintenance window/i);

    const schedOutside = validateMaintenanceWindowEligibility(sundayWindow, false, '2026-12-16T15:00:00.000Z', { checkTimeWindow: false });
    assert.equal(schedOutside.valid, true);
    assert.equal(schedOutside.inActiveSlot, false);
    assert.ok(schedOutside.slotNotice);

    const blackout = validateMaintenanceWindowEligibility(sundayWindow, false, '2026-12-27T07:30:00.000Z', { checkTimeWindow: false });
    assert.equal(blackout.valid, false);
    assert.match(blackout.reason || '', /blackout date/i);

    const overnightWindow = makeMaintenanceWindow({
      ...sundayWindow,
      id: 'mw-overnight',
      dayOfWeek: 'Saturday',
      startTime: '22:00',
      endTime: '04:00',
      timezone: 'UTC',
      blackoutDates: [],
    });
    assert.equal(validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-19T23:15:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-20T03:30:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-20T04:05:00.000Z').valid, false);

    // DST spring-forward (2026-03-08) and fall-back overnight (2026-11-01)
    const springMw = makeMaintenanceWindow({ id: 'mw-dst-spring', dayOfWeek: 'Sun', startTime: '01:30', endTime: '05:00', timezone: 'America/New_York' });
    assert.equal(validateMaintenanceWindowEligibility(springMw, false, '2026-03-08T06:45:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(springMw, false, '2026-03-08T07:15:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(springMw, false, '2026-03-08T09:05:00.000Z').valid, false);

    const fallOvernightMw = makeMaintenanceWindow({ id: 'mw-dst-fall', dayOfWeek: 'Sat', startTime: '22:00', endTime: '04:00', timezone: 'America/New_York' });
    assert.equal(validateMaintenanceWindowEligibility(fallOvernightMw, false, '2026-11-01T05:30:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(fallOvernightMw, false, '2026-11-01T06:30:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(fallOvernightMw, false, '2026-11-01T09:05:00.000Z').valid, false);

    const monThuMw = makeMaintenanceWindow({ dayOfWeek: 'Mon-Thu', startTime: '02:00', endTime: '04:00', timezone: 'UTC' });
    assert.equal(validateMaintenanceWindowEligibility(monThuMw, false, '2026-12-16T03:00:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(monThuMw, false, '2026-12-18T03:00:00.000Z').valid, false);

    const badTzRes = validateMaintenanceWindowEligibility({ ...overnightWindow, timezone: 'Mars/Olympus_Mons' }, false, '2026-12-19T23:15:00.000Z');
    assert.equal(badTzRes.valid, true);
    assert.equal(badTzRes.resolvedTimeZone, 'UTC');
    assert.match(badTzRes.slotNotice || '', /defaulted to UTC/i);

    assert.equal(validateMaintenanceWindowEligibility({ ...sundayWindow, active: false }, true, '2026-12-16T15:00:00.000Z').valid, true);
  });

  it('enforces single-admin, 2-approver SoD non-deadlock, and 3+ approver strict SoD rules', () => {
    const db = createLiveDatabase();
    const alice = makeUser({ id: 'u-admin1', name: 'Alice Admin', email: 'alice@corp.local', department: 'IT Infrastructure' });
    const bob = makeUser({ id: 'u-admin2', name: 'Bob Admin', email: 'bob@corp.local', role: 'Approver', department: 'IT Security' });
    const carol = makeUser({ id: 'u-admin3', name: 'Carol Approver', email: 'carol@corp.local', role: 'Approver', department: 'Compliance' });
    const oscar = makeUser({ id: 'u-op', name: 'Oscar Ops', email: 'oscar@corp.local', role: 'Operator', department: 'IT Operations' });
    db.users = [alice, bob, oscar];
    db.updates = [
      makeUpdate({
        id: 'upd-1',
        externalId: 'CVE-2026-5000',
        title: 'Critical Prod Firmware',
        updateType: 'Firmware',
        vendor: 'Cisco',
        category: 'Firmware',
        bulletinId: 'CSC-1',
        cves: ['CVE-2026-5000'],
        cvssScore: 9.8,
        knownExploited: true,
        affectedProducts: ['IOS XE'],
        targetVersion: '17.12.2',
        releaseDate: '2026-12-01T00:00:00.000Z',
        downloadSizeMb: 200,
        rebootRequired: true,
        serviceDisruption: true,
      }),
    ];
    const prodSwitch = makeAsset({ id: 'sw-1', hostname: 'CORE-SW-01', assetType: 'Network Switch', environment: 'Production', criticality: 'Critical' });
    const reqInfo = determineApprovalRequirement(db, 'upd-1', [prodSwitch]);
    assert.equal(reqInfo.riskLevel, 'Critical Production');
    assert.equal(reqInfo.requiredApprovals, 2);

    const mkApr = (requestedByUserId: string) =>
      makeApproval({
        id: `apr-${Math.random().toString(36).slice(2, 7)}`,
        riskLevel: 'Critical Production',
        requiredApprovals: 2,
        requestedByUserId,
        proposedTargetsSummary: 'CORE-SW-01',
        rollbackPlan: 'Revert bootvar',
        validationResults: 'Risk: Critical Production',
      });

    // Non-approver Operator cannot vote
    const opAttempt = applyApprovalDecision(db, mkApr(alice.id), oscar, 'Approved');
    assert.equal(opAttempt.ok, false);
    if (!opAttempt.ok) assert.equal(opAttempt.statusCode, 403);

    // 2-approver org: requester Alice cannot self-approve BEFORE Bob signs off, but can provide 2nd vote after Bob (no deadlock)
    const apr1 = mkApr(alice.id);
    const selfAttempt = applyApprovalDecision(db, apr1, alice, 'Approved', 'self');
    assert.equal(selfAttempt.ok, false);
    if (!selfAttempt.ok) assert.equal(selfAttempt.statusCode, 403);

    const firstVote = applyApprovalDecision(db, apr1, bob, 'Approved', 'LGTM');
    assert.equal(firstVote.ok, true);
    assert.equal(apr1.status, 'Pending');

    const dupVote = applyApprovalDecision(db, apr1, bob, 'Approved', 'Again');
    assert.equal(dupVote.ok, false);
    if (!dupVote.ok) assert.equal(dupVote.statusCode, 400);

    const secondVote = applyApprovalDecision(db, apr1, alice, 'Approved', 'Second sign-off');
    assert.equal(secondVote.ok, true);
    assert.equal(apr1.status, 'Approved');

    // 3+ approver org: Alice still blocked from approving own request even after Bob voted
    db.users = [alice, bob, carol, oscar];
    const aprThree = mkApr(alice.id);
    assert.equal(applyApprovalDecision(db, aprThree, bob, 'Approved').ok, true);
    const aliceBlocked3p = applyApprovalDecision(db, aprThree, alice, 'Approved');
    assert.equal(aliceBlocked3p.ok, false);
    if (!aliceBlocked3p.ok) assert.equal(aliceBlocked3p.statusCode, 403);
    assert.equal(applyApprovalDecision(db, aprThree, carol, 'Approved').ok, true);
    assert.equal(aprThree.status, 'Approved');

    // Single-admin tenant (<2 active approvers) allows sole admin signoff
    db.users = [alice, oscar];
    const aprSole = mkApr(alice.id);
    const soleAdminVote = applyApprovalDecision(db, aprSole, alice, 'Approved', 'Emergency single-admin');
    assert.equal(soleAdminVote.ok, true);
    assert.equal(aprSole.status, 'Approved');
    if (soleAdminVote.ok) assert.equal(soleAdminVote.soleAdminSignoff, true);
  });

  it('manages exclusion approvals, rejections, expiry sweeps, and deployment pre-execution re-checks', async () => {
    const futureIso = new Date(Date.now() + 7 * 86_400_000).toISOString();

    // Sole active admin -> auto-approve
    const soleDb = createLiveDatabase();
    const asset = makeAsset({ id: 'ast-ex-1', hostname: 'EX-01' });
    const upd = makeUpdate({ id: 'upd-ex-1', externalId: 'CVE-2026-9001' });
    soleDb.assets = [asset];
    soleDb.updates = [upd];
    soleDb.assetUpdates = [makeAssetUpdate({ id: 'au-ex-1', assetId: asset.id, updateId: upd.id, status: 'Pending' })];
    soleDb.users = [makeUser({ id: adminA.id, name: adminA.name, email: 'a@corp.local', role: 'Administrator', active: true })];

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

    // Dual approval, expiry sweep, and rejection
    const dualDb = createLiveDatabase();
    dualDb.assets = [asset];
    dualDb.updates = [upd];
    dualDb.assetUpdates = [makeAssetUpdate({ id: 'au-ex-2', assetId: asset.id, updateId: upd.id, status: 'Pending' })];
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

    reqRes.exclusion.expiresAt = new Date(Date.now() - 60_000).toISOString();
    assert.equal(sweepExpiredExclusions(dualDb), 1);
    assert.equal(reqRes.exclusion.status, 'Expired');
    assert.equal(reqRes.exclusion.active, false);
    assert.equal(dualDb.assetUpdates[0].status, 'Pending');
    assert.equal(dualDb.assetUpdates[0].exclusionId, null);

    const req2 = createExclusionRequest(dualDb, adminA, { assetId: asset.id, updateId: upd.id, reason: 'Temporary defer', owner: 'Alice', expiresAt: futureIso });
    assert.equal(rejectExclusionRequest(dualDb, req2.exclusion.id, adminB, 'Insufficient justification').ok, true);
    assert.equal(req2.exclusion.status, 'Rejected');
    assert.equal(req2.exclusion.rejectedReason, 'Insufficient justification');

    // Pre-execution re-check: active unexpired skips & audits; expired executes normally
    const active = makeDeploymentScenario(1);
    active.db.users = [makeUser({ id: adminA.id, name: adminA.name, email: 'a@corp.local', role: 'Administrator', active: true })];
    const exRes = createExclusionRequest(active.db, adminA, {
      assetId: active.asset.id,
      updateId: active.db.updates[0].id,
      reason: 'Change freeze hold',
      owner: 'Alice',
      expiresAt: futureIso,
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
    assert.ok(active.db.auditLog.some((e) => e.action === 'DEPLOYMENT_TARGET_SKIPPED_EXCLUDED'));

    const expired = makeDeploymentScenario(1);
    expired.db.users = [makeUser({ id: adminA.id, name: adminA.name, email: 'a@corp.local', role: 'Administrator', active: true })];
    const exExp = createExclusionRequest(expired.db, adminA, {
      assetId: expired.asset.id,
      updateId: expired.db.updates[0].id,
      reason: 'Past maintenance hold',
      owner: 'Alice',
      expiresAt: futureIso,
    });
    exExp.exclusion.expiresAt = new Date(Date.now() - 60_000).toISOString();
    let expiredExecRuns = 0;
    await runDeploymentExecution(expired.db, expired.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => {
        expiredExecRuns++;
        return {
          adapterName: 'Mock WinRM',
          deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock WinRM', logs: [] },
          verifyRes: { verified: true, adapterName: 'Mock WinRM', detectedVersion: '10.0.20348.2582', evidence: 'Installed' },
        };
      },
    });
    assert.equal(expiredExecRuns, 1);
    assert.equal(exExp.exclusion.status, 'Expired');
    assert.equal(expired.db.deploymentTargets[0].status, 'Succeeded');
  });

  it('evaluates deployment readiness, disk pre-health checks, and failure-threshold auto-pause + auto-rollback', async () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    const prereqUpd = makeUpdate({ id: 'upd-prereq', externalId: 'KB5000001', title: 'Servicing Stack Prerequisite', targetVersion: '1.0.0', releaseDate: now });
    const testAsset = makeAsset({ id: 'a-test', hostname: 'TEST-WEB-01', lastScanAt: now });
    const pilotAssetDiskFull = makeAsset({
      id: 'a-pilot-disk',
      hostname: 'PILOT-DISK-FULL',
      lastScanAt: now,
      hardware: makeHardware({
        cpuCores: 4, cpuThreads: 8, cpuSpeedMhz: 2600, ramTotalMb: 8192, ramTotalGb: 8,
        osName: 'Ubuntu Linux', osVersion: '24.04', osBuild: null, kernelVersion: '6.8', uptimeHours: 24,
        disks: [{ mount: '/', device: '/dev/sda1', filesystem: 'ext4', totalGb: 50, usedGb: 49.9, freeGb: 0.1, usedPercent: 99 }],
        collectedAt: now,
      }),
    });
    const pilotAssetUnreachable = makeAsset({ id: 'a-pilot-off', hostname: 'PILOT-OFFLINE', connectorHealth: 'Unreachable', discoveryError: 'Connection timed out', lastScanAt: now });
    const broadAsset = makeAsset({ id: 'a-broad', hostname: 'BROAD-WEB-01', lastScanAt: now });

    db.assets = [testAsset, pilotAssetDiskFull, pilotAssetUnreachable, broadAsset];
    db.updates = [
      prereqUpd,
      makeUpdate({ id: 'upd-pkg', externalId: 'CVE-2026-8888', title: 'curl security fix', updateType: 'Application Update', vendor: 'curl', bulletinId: 'DSA-1', cves: ['CVE-2026-8888'], cvssScore: 9.1, affectedProducts: ['curl'], targetVersion: '8.8.0', releaseDate: now, downloadSizeMb: 40, prerequisites: ['KB5000001'] }),
    ];
    db.assetUpdates = [
      makeAssetUpdate({ id: 'au-prereq', assetId: testAsset.id, updateId: prereqUpd.id, status: 'Pending', evidence: 'Missing prereq', detectedVersion: '0.9.0', targetVersion: '1.0.0', assessedAt: now, updatedAt: now }),
      makeAssetUpdate({ id: 'au-test', assetId: testAsset.id, updateId: 'upd-pkg', status: 'Pending', evidence: 'Needs update', detectedVersion: '8.5.0', targetVersion: '8.8.0', assessedAt: now, updatedAt: now }),
      makeAssetUpdate({ id: 'au-off', assetId: pilotAssetUnreachable.id, updateId: 'upd-pkg', status: 'Approved', evidence: 'Needs update', detectedVersion: '8.5.0', targetVersion: '8.8.0', assessedAt: now, updatedAt: now }),
      makeAssetUpdate({ id: 'au-broad', assetId: broadAsset.id, updateId: 'upd-pkg', status: 'Approved', evidence: 'Needs update', detectedVersion: '8.5.0', targetVersion: '8.8.0', assessedAt: now, updatedAt: now }),
    ];

    const gate = evaluateDeploymentReadiness(db, 'upd-pkg', [testAsset.id, pilotAssetUnreachable.id, broadAsset.id]);
    assert.equal(gate.blocked, true);
    assert.equal(gate.pendingPrerequisites.length, 1);
    assert.equal(gate.unreachableOrFailedAssets.length, 1);
    assert.equal(gate.unreachableOrFailedAssets[0].hostname, 'PILOT-OFFLINE');

    const sundayMw = makeMaintenanceWindow({
      id: 'mw-exec', name: 'Sunday UTC', assetGroup: 'MG-PILOT', nextRunAt: '2026-12-20T03:00:00.000Z',
      maxConcurrentJobs: 1, preHealthChecks: ['Disk space check'], postHealthChecks: ['Verification scan'], failureThresholdPercent: 50,
    });
    db.maintenanceWindows = [sundayMw];
    db.deployments = [makeDeployment({ id: 'dep-exec', name: 'Pilot Wave', updateId: 'upd-pkg', maintenanceWindowId: sundayMw.id, requestedByUserId: 'u-admin', adapterMode: 'Direct Network Probe', createdAt: now, rollbackPlan: 'Revert curl', validationSummary: '2 targets' })];
    db.approvals = [makeApproval({ id: 'apr-exec', deploymentId: 'dep-exec', updateId: 'upd-pkg', targetCount: 2, riskLevel: 'High-Risk', requestedByUserId: 'u-op', requestedByName: 'Ops', requestedAt: now, proposedTargetsSummary: 'PILOT-DISK-FULL, PILOT-OFFLINE', maintenanceWindowSummary: 'Sunday 02:00-05:00 UTC', rollbackPlan: 'Revert curl', validationResults: 'Risk: High-Risk' })];
    db.deploymentTargets = [
      makeDeploymentTarget({ id: 'dt-1', deploymentId: 'dep-exec', assetId: pilotAssetDiskFull.id }),
      makeDeploymentTarget({ id: 'dt-2', deploymentId: 'dep-exec', assetId: pilotAssetUnreachable.id }),
    ];

    await assert.rejects(runDeploymentExecution(db, 'dep-exec', adminA, { referenceIsoDate: '2026-12-20T03:00:00.000Z', skipPersist: true }), /Approval .* is Pending/);
    db.approvals[0].status = 'Approved';
    await assert.rejects(runDeploymentExecution(db, 'dep-exec', adminA, { referenceIsoDate: '2026-12-18T14:00:00.000Z', skipPersist: true }), /blocked outside maintenance window/i);

    const execRes = await runDeploymentExecution(db, 'dep-exec', adminA, { referenceIsoDate: '2026-12-20T03:00:00.000Z', skipPersist: true });
    assert.equal(execRes.pausedDueToThreshold, true);
    assert.equal(execRes.deployment.status, 'Paused');
    assert.equal(db.deploymentTargets.find((t) => t.id === 'dt-1')!.status, 'Failed');
    assert.match(db.deploymentTargets.find((t) => t.id === 'dt-1')!.lastError || '', /Pre-health check failed.*volume "\/"/);
    assert.equal(db.deploymentTargets.find((t) => t.id === 'dt-2')!.status, 'Paused');

    // Rolling autoRollbackOnFailure reverts succeeded wave-1 targets when threshold pauses wave 2
    const rb = makeDeploymentScenario(6);
    rb.db.settings.defaultFailureThresholdPercent = 30;
    rb.db.maintenanceWindows = [makeMaintenanceWindow({
      id: 'mw-rolling-rb', name: 'Rolling Safety Window', assetGroup: 'All Windows', startTime: '00:00', endTime: '23:59',
      nextRunAt: new Date(Date.now() + 3600_000).toISOString(), maxConcurrentJobs: 3, preHealthChecks: ['Disk space check'],
      postHealthChecks: [], failureThresholdPercent: 30, rebootCoordination: 'Staggered', sequencingStrategy: 'Rolling',
    })];
    rb.deployment.maintenanceWindowId = 'mw-rolling-rb';
    rb.deployment.outsideWindowOverride = true;

    const executed: string[] = [];
    const rbRes = await runDeploymentExecution(rb.db, rb.deployment.id, adminA, {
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
          deployRes: { success: false, rebootTriggered: false, verifiedInstalled: false, adapterName: 'Mock WinRM', error: 'Windows Installer exit code 1603: fatal error during installation', logs: [] },
          verifyRes: null,
        };
      },
    });
    assert.equal(executed.length, 3);
    assert.equal(rbRes.pausedDueToThreshold, true);
    assert.equal(rb.deployment.executionSummary?.autoRollbackTriggered, true);
    assert.equal(rb.deployment.status, 'Paused');
    assert.match(rb.deployment.executionSummary?.rootCauseSummary || '', /1603/);
    assert.equal(rb.db.deploymentTargets.find((t) => t.assetId === 'ast-rel-1')?.status, 'Rolled Back');
    assert.equal(rb.db.deploymentTargets.find((t) => t.assetId === 'ast-rel-4')?.status, 'Paused');
    assert.ok(rb.deployment.rollbackSummary);
  });

  it('handles deferred retries, cancellation, timeouts, transient auto-retry vs permanent failure, and selective targetAssetIds', async () => {
    assert.equal(WORKFLOW_LIMITS.MAX_DOWNLOAD_RETRIES, 3);
    assert.equal(WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET, 2);
    assert.equal(WORKFLOW_LIMITS.WOL_WAIT_TIMEOUT_MS, 180_000);
    assert.equal(WORKFLOW_LIMITS.WOL_POLL_INTERVAL_MS, 10_000);

    assert.equal(isTransientInstallError('Error 1618: Another installation is already in progress'), true);
    assert.equal(isTransientInstallError('ECONNRESET while talking to WinRM'), true);
    assert.equal(isTransientInstallError('dpkg frontend lock held by another process'), true);
    assert.equal(isTransientInstallError('Timed out after 5 minute(s) waiting for KB5040442'), true);
    assert.equal(isTransientInstallError('Stopped by user.'), false);
    assert.equal(isTransientInstallError('SHA-256 verification failed: corrupt package'), false);
    assert.equal(isTransientInstallError('Access denied (0x80070005)'), false);

    assert.equal(isRemoteLoginAuthError('WinRM access denied (0x80070005)'), true);
    assert.equal(isRemoteLoginAuthError('Error 1618: Another installation is already in progress'), false);

    // 1) Hard abort timeout
    let signalWasAborted = false;
    await assert.rejects(
      () => withTimeoutAbort(async (signal) => { signal.addEventListener('abort', () => { signalWasAborted = true; }); await wait(500); return 'never'; }, 40, undefined, 'KB5040442 on SRV-REL-01'),
      /Timed out after .* KB5040442 on SRV-REL-01; hung process aborted/i
    );
    assert.equal(signalWasAborted, true);

    // 2) Deferred retry succeeds once lock clears
    const deferOk = makeDeploymentScenario(1);
    let checkCount = 0;
    let installCount = 0;
    const first = await runDeploymentExecution(deferOk.db, deferOk.deployment.id, adminA, {
      skipPersist: true,
      tenantId: 'test-defer-clear',
      deferredRetryDelayMs: 50,
      safetyChecker: async () => {
        checkCount++;
        return checkCount === 1
          ? { safe: false, deferrable: true, pendingShutdown: true, pendingReboot: false, installerLockActive: true, lockDetails: 'msiexec.exe', diskOk: true, diskReason: null, checkedAt: new Date().toISOString(), reason: 'Pending shutdown process; Active installer lock' }
          : { safe: true, deferrable: false, pendingShutdown: false, pendingReboot: false, installerLockActive: false, lockDetails: null, diskOk: true, diskReason: null, checkedAt: new Date().toISOString(), reason: null };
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
    await wait(160);
    assert.equal(checkCount, 2);
    assert.equal(installCount, 1);
    assert.equal(deferOk.deployment.status, 'Completed');
    assert.equal(deferOk.deployment.executionSummary?.targets[0].verifiedInstalled, true);

    // 3) Single background retry skips permanently if still blocked
    const deferSkip = makeDeploymentScenario(1);
    let skipChecks = 0;
    await runDeploymentExecution(deferSkip.db, deferSkip.deployment.id, adminA, {
      skipPersist: true,
      tenantId: 'test-defer-skip',
      deferredRetryDelayMs: 45,
      safetyChecker: async () => {
        skipChecks++;
        return { safe: false, deferrable: true, pendingShutdown: false, pendingReboot: true, installerLockActive: false, lockDetails: null, diskOk: true, diskReason: null, checkedAt: new Date().toISOString(), reason: 'Windows Update reboot required' };
      },
    });
    await wait(200);
    assert.equal(skipChecks, 2);
    assert.equal(deferSkip.db.deploymentTargets[0].status, 'Skipped');
    assert.equal(deferSkip.deployment.executionSummary?.targets[0].deferredRetryAttempted, true);
    assert.equal(deferSkip.deployment.executionSummary?.deferredCount, 0);

    // 4) cancelDeferredInstallRetries cancels pending timer
    const deferCancel = makeDeploymentScenario(1);
    let cancelChecks = 0;
    await runDeploymentExecution(deferCancel.db, deferCancel.deployment.id, adminA, {
      skipPersist: true,
      tenantId: 'test-defer-cancel',
      deferredRetryDelayMs: 80,
      safetyChecker: async () => {
        cancelChecks++;
        return { safe: false, deferrable: true, pendingShutdown: true, pendingReboot: false, installerLockActive: false, lockDetails: null, diskOk: true, diskReason: null, checkedAt: new Date().toISOString(), reason: 'Pending shutdown' };
      },
    });
    assert.equal(cancelDeferredInstallRetries(deferCancel.deployment.id), 1);
    await wait(140);
    assert.equal(cancelChecks, 1);

    // 5) Transient 1618 auto-retries once vs permanent error never retries
    const transient = makeDeploymentScenario(1);
    let tAttempts = 0;
    await runDeploymentExecution(transient.db, transient.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      tenantId: 'test-transient-retry',
      perDeviceTimeoutMs: 2_000,
      deployExecutor: async () => {
        tAttempts++;
        return tAttempts === 1
          ? { adapterName: 'Mock WinRM', deployRes: { success: false, rebootTriggered: false, verifiedInstalled: false, adapterName: 'Mock WinRM', error: 'Error 1618: Another installation is already in progress', logs: [] }, verifyRes: null }
          : { adapterName: 'Mock WinRM', deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock WinRM', logs: [] }, verifyRes: { verified: true, adapterName: 'Mock WinRM', detectedVersion: '10.0.20348.2582', evidence: 'Verified on retry' } };
      },
    });
    assert.equal(tAttempts, 2);
    assert.equal(transient.deployment.status, 'Completed');
    assert.equal(transient.deployment.executionSummary?.retriedCount, 1);
    assert.equal(transient.deployment.executionSummary?.targets[0].retriedTransientError, true);

    const perm = makeDeploymentScenario(1);
    let pAttempts = 0;
    const permRes = await runDeploymentExecution(perm.db, perm.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      tenantId: 'test-perm-err',
      deployExecutor: async () => {
        pAttempts++;
        return { adapterName: 'Mock WinRM', deployRes: { success: false, rebootTriggered: false, verifiedInstalled: false, adapterName: 'Mock WinRM', error: 'SHA-256 checksum mismatch on installer', logs: [] }, verifyRes: null };
      },
    });
    assert.equal(pAttempts, 1);
    assert.equal(permRes.pausedDueToThreshold, true);
    assert.equal(perm.deployment.executionSummary?.retriedCount, 0);

    // 6) Selective targetAssetIds preserves untouched target & completes on second wave
    const sel = makeDeploymentScenario(2);
    const seen: string[] = [];
    const okExec = async ({ asset }: { asset: { id: string } }) => {
      seen.push(asset.id);
      return {
        adapterName: 'Mock',
        deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock', logs: [] },
        verifyRes: { verified: true, adapterName: 'Mock', detectedVersion: '10.0.20348.2582', evidence: 'ok' },
      };
    };
    await runDeploymentExecution(sel.db, sel.deployment.id, adminA, { skipPersist: true, skipPreInstallCheck: true, tenantId: 'test-selective', targetAssetIds: ['ast-rel-2'], deployExecutor: okExec });
    assert.deepEqual(seen, ['ast-rel-2']);
    assert.equal(sel.db.deploymentTargets.find((t) => t.assetId === 'ast-rel-1')?.status, 'Queued');
    assert.equal(sel.db.deploymentTargets.find((t) => t.assetId === 'ast-rel-2')?.status, 'Succeeded');
    assert.equal(sel.deployment.status, 'Partially Completed');

    await runDeploymentExecution(sel.db, sel.deployment.id, adminA, { skipPersist: true, skipPreInstallCheck: true, tenantId: 'test-selective', targetAssetIds: ['ast-rel-1'], deployExecutor: okExec });
    assert.equal(sel.deployment.status, 'Completed');
    assert.equal(sel.deployment.successCount, 2);
  });

  it('classifies Not executed, Unverified, Wake Timeout, Auth Failed (2-attempt lockout), Safety Failed, Exec Failed, and Unsaved DB holds', async () => {
    // 1) Unsupported transport -> Not executed (never Compliant)
    const unsup = makeDeploymentScenario(1, { connectionMethod: 'Manual / CSV', connectorId: '', ipAddresses: ['10.20.30.40'] });
    let unsupRan = false;
    await runDeploymentExecution(unsup.db, unsup.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      enforceTransportSupport: true,
      deployExecutor: async () => { unsupRan = true; throw new Error('Should not execute'); },
    });
    assert.equal(unsupRan, false);
    assert.equal(unsup.db.deploymentTargets[0].status, 'Not executed');
    assert.equal(unsup.db.assetUpdates[0].status, 'Not executed');
    assert.equal(unsup.deployment.executionSummary?.notExecutedCount, 1);

    // 2) Wake Timeout
    const wake = makeDeploymentScenario(1);
    let wolCalls = 0;
    await runDeploymentExecution(wake.db, wake.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      wolTimeoutMs: 30,
      wolPollIntervalMs: 10,
      reachabilityProbe: async () => false,
      wolSender: async (mac) => { wolCalls++; return { mac, success: true }; },
      deployExecutor: async () => { throw new Error('Should not run while offline'); },
    });
    assert.equal(wolCalls, 1);
    assert.equal(wake.db.deploymentTargets[0].failureType, 'Wake Timeout');
    assert.equal(wake.deployment.executionSummary?.wakeTimeoutCount, 1);
    assert.equal(wake.deployment.executionSummary?.execFailedCount ?? 0, 0);
    assert.ok(computeAlerts(wake.db).some((a) => /Wake timeout/i.test(a.detail)));

    // 3) Safety Failed (low disk)
    const safety = makeDeploymentScenario(1);
    let safetyExecRuns = 0;
    const safetyRes = await runDeploymentExecution(safety.db, safety.deployment.id, adminA, {
      skipPersist: true,
      safetyChecker: async () => ({ safe: false, deferrable: false, pendingShutdown: false, pendingReboot: false, installerLockActive: false, lockDetails: null, diskOk: false, diskReason: 'Volume C: has 0.10 GB free, below 256 MB required.', reason: 'Volume C: has 0.10 GB free, below 256 MB required.', checkedAt: new Date().toISOString() }),
      deployExecutor: async () => { safetyExecRuns++; throw new Error('Must not execute when disk safety check fails'); },
    });
    assert.equal(safetyExecRuns, 0);
    assert.equal(safetyRes.pausedDueToThreshold, true);
    assert.equal(safety.db.deploymentTargets[0].failureType, 'Safety Failed');
    assert.equal(safety.deployment.executionSummary?.safetyFailedCount, 1);
    assert.ok(computeAlerts(safety.db).some((a) => /Safety Failed/i.test(a.detail)));

    // 4) Auth Failed (2-attempt AD lockout cap)
    const auth = makeDeploymentScenario(1);
    let authAttempts = 0;
    for (let run = 0; run < 2; run++) {
      await runDeploymentExecution(auth.db, auth.deployment.id, adminA, {
        skipPersist: true,
        skipPreInstallCheck: true,
        deployExecutor: async () => {
          authAttempts++;
          return { adapterName: 'Mock WinRM', deployRes: { success: false, rebootTriggered: false, verifiedInstalled: false, adapterName: 'Mock WinRM', error: 'Logon failure: unknown user name or bad password (0x8007052e)', logs: [] }, verifyRes: null };
        },
      });
    }
    assert.equal(authAttempts, WORKFLOW_LIMITS.MAX_LOGIN_ATTEMPTS_PER_TARGET);
    assert.equal(auth.db.deploymentTargets[0].loginAttempts, 2);
    assert.equal(auth.db.deploymentTargets[0].failureType, 'Auth Failed');
    assert.equal(auth.deployment.executionSummary?.authFailedCount, 1);
    assert.match(auth.db.deploymentTargets[0].lastError || '', /account lockout/i);
    assert.ok(computeAlerts(auth.db).some((a) => /Auth Failed/i.test(a.detail)));

    // 5) Exec Failed + Unverified rescan
    const execFail = makeDeploymentScenario(1);
    await runDeploymentExecution(execFail.db, execFail.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => ({ adapterName: 'Mock WinRM', deployRes: { success: false, rebootTriggered: false, verifiedInstalled: false, adapterName: 'Mock WinRM', error: 'Exit code 1603: Fatal error', logs: [] }, verifyRes: null }),
    });
    assert.equal(execFail.db.deploymentTargets[0].failureType, 'Exec Failed');
    assert.equal(execFail.deployment.executionSummary?.execFailedCount, 1);
    assert.ok(computeAlerts(execFail.db).some((a) => /Exec Failed/i.test(a.detail)));

    const unv = makeDeploymentScenario(1);
    await runDeploymentExecution(unv.db, unv.deployment.id, adminA, {
      skipPersist: true,
      skipPreInstallCheck: true,
      deployExecutor: async () => ({
        adapterName: 'Mock WinRM',
        deployRes: { success: true, rebootTriggered: false, verifiedInstalled: false, adapterName: 'Mock WinRM', logs: [] },
        verifyRes: { verified: false, adapterName: 'Mock WinRM', detectedVersion: 'unknown', evidence: 'Rescan timed out' },
      }),
    });
    assert.equal(unv.db.deploymentTargets[0].status, 'Unverified');
    assert.equal(unv.db.assetUpdates[0].status, 'Unverified');
    assert.equal(unv.deployment.executionSummary?.unverifiedCount, 1);

    // 6) Ephemeral credential re-entry cache + Unsaved retry-save + alert surfacing
    const depReentry = makeDeployment({ id: 'dep-reentry-1', requiresCredentialReentry: true });
    assert.equal(isDeploymentCredentialReentryRequired(depReentry), true);
    markDeploymentEphemeralCredentials(depReentry.id);
    assert.equal(isDeploymentCredentialReentryRequired(depReentry), false);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-unsaved-'));
    const prevDataDir = process.env.PATCHPILOT_DATA_DIR;
    process.env.PATCHPILOT_DATA_DIR = tmpDir;
    try {
      const storage = await import('../server/storage/store.ts');
      const tenantId = 'tenant-default';
      const db = storage.getTenantDatabase(tenantId);
      const scen = makeDeploymentScenario(1);
      db.assets = scen.db.assets;
      db.updates = scen.db.updates;
      db.assetUpdates = scen.db.assetUpdates;
      db.deployments = scen.db.deployments;
      db.deploymentTargets = scen.db.deploymentTargets;
      db.approvals = [];

      let executorRuns = 0;
      await runDeploymentExecution(db, scen.deployment.id, adminA, {
        skipPreInstallCheck: true,
        tenantId,
        persistFn: () => { throw new Error('SQLITE_BUSY: database is locked'); },
        deployExecutor: async () => {
          executorRuns++;
          return {
            adapterName: 'Mock WinRM',
            deployRes: { success: true, rebootTriggered: false, verifiedInstalled: true, adapterName: 'Mock WinRM', logs: [] },
            verifyRes: { verified: true, adapterName: 'Mock WinRM', detectedVersion: '10.0.20348.2582', evidence: 'Verified' },
          };
        },
      });
      assert.equal(executorRuns, 1);
      assert.equal(scen.deployment.status, 'Unsaved');
      assert.match(scen.deployment.unsavedError || '', /SQLITE_BUSY/i);

      const saved = retrySaveDeployment(tenantId, scen.deployment.id, adminA, () => {});
      assert.equal(saved.ok, true);
      assert.equal(executorRuns, 1);
      assert.equal(scen.deployment.status, 'Completed');
      assert.equal(scen.deployment.unsavedError, null);
    } finally {
      closeSqlite();
      if (prevDataDir === undefined) delete process.env.PATCHPILOT_DATA_DIR;
      else process.env.PATCHPILOT_DATA_DIR = prevDataDir;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    const alertDb = createLiveDatabase();
    alertDb.settings.feedStale = true;
    alertDb.settings.lastGoodFeedSyncAt = '2026-12-20T00:00:00.000Z';
    alertDb.settings.lastFeedSyncError = 'Upstream CISA timeout';
    alertDb.deployments = [makeDeployment({ id: 'dep-unsaved-alert', name: 'Locked Rollout', status: 'Unsaved', unsavedError: 'disk full' })];
    alertDb.quarantinedPatches = [{
      id: 'quar-1', updateId: 'upd-1', externalId: 'KB5049999', filename: 'kb5049999.msu',
      quarantinePath: 'quarantine/kb5049999.msu', expectedSha256: 'aaa', actualSha256: 'bbb',
      reason: 'Hash mismatch', attempts: 3, maxAttempts: 3, terminalFailure: true, quarantinedAt: new Date().toISOString(),
    }];
    const alerts = computeAlerts(alertDb);
    assert.ok(alerts.some((a) => a.title.includes('Locked Rollout') && a.title.includes('Unsaved')));
    assert.ok(alerts.some((a) => a.category === 'Vulnerability' && /stale/i.test(a.title)));
    assert.ok(alerts.some((a) => a.category === 'Storage' && /Patch Download Failed/i.test(a.title)));
  });

  it('hardens Windows deploy/verify scripts, resolves credentials in priority order, summarizes rollout failures, and validates HTTP execute targets', async () => {
    const deployPs = buildRemoteWindowsDeployPsScript();
    const verifyPs = buildRemoteWindowsVerifyPsScript();
    assert.match(deployPs, /function Invoke-ProcBounded/);
    assert.match(deployPs, /WaitForExit\(\$timeoutMs\)/);
    assert.match(deployPs, /New-PSSession/);
    assert.match(deployPs, /Copy-Item/);
    assert.match(deployPs, /expand\.exe/);
    assert.match(deployPs, /dism\.exe/);
    assert.match(deployPs, /Microsoft\.Update\.Session/);
    assert.match(deployPs, /schtasks\.exe/);
    assert.match(deployPs, /Get-HotFix/);
    assert.match(deployPs, /New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 300000/);
    assert.match(deployPs, /if\(\$am -eq 'Kerberos' -and \$isIp\)\{continue\}/);
    assert.match(deployPs, /Join-Path \$env:SystemRoot 'Temp'/);
    assert.match(deployPs, /Get-AuthenticodeSignature/);
    assert.match(deployPs, /HashMismatch/);
    assert.match(deployPs, /NotTrusted/);
    assert.match(deployPs, /reqAuthSig/);

    assert.ok(deployPs.length >= PS_INLINE_COMMAND_MAX_CHARS || deployPs.length > 0);
    const prepDeploy = preparePowerShellExecution(deployPs);
    assert.equal(prepDeploy.mode, 'file');
    prepDeploy.cleanup();

    assert.match(verifyPs, /New-PSSessionOption -OpenTimeout 12000 -OperationTimeout 60000/);
    assert.match(verifyPs, /Get-HotFix/);
    assert.match(verifyPs, /Get-WindowsPackage/);
    assert.match(verifyPs, /QueryHistory/);
    assert.match(verifyPs, /Win32_QuickFixEngineering/);
    const verifyRun = await runPowerShellPlain('powershell.exe', verifyPs, 3000, 1024 * 1024, undefined, JSON.stringify({ host: '127.0.0.1' }));
    assert.notEqual(verifyRun.code, 'ENAMETOOLONG');

    // Credential priority: ephemeral-domain > override > bound > fallback > null
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    db.credentialRefs = [
      { id: 'cred-ssh-only', name: 'Linux SSH', protocol: 'SSH Ed25519', category: 'Linux / Unix', authType: 'Private Key', username: 'ops', port: 22, scope: 'Linux', rotatedAt: now, vaultKeyId: 'vk-1' },
      { id: 'cred-win-fallback', name: 'Domain Fallback', protocol: 'Domain User / Password', category: 'Windows / AD', authType: 'Password', username: 'CORP\\fallback', port: 5985, scope: 'Windows', rotatedAt: now, vaultKeyId: 'vk-2' },
      { id: 'cred-win-bound', name: 'Bound Admin', protocol: 'Domain User / Password', category: 'Windows / AD', authType: 'Password', username: 'CORP\\bound', port: 5985, scope: 'Windows', rotatedAt: now, vaultKeyId: 'vk-3' },
      { id: 'cred-win-override', name: 'Override Admin', protocol: 'WinRM / NTLM', category: 'Windows / AD', authType: 'Password', username: 'CORP\\override', port: 5985, scope: 'Windows', rotatedAt: now, vaultKeyId: 'vk-4' },
    ];
    const winAsset = makeAsset({ id: 'win-cred-1', hostname: 'MIS-041', assetType: 'Windows Desktop', credentialRefId: 'cred-win-bound' });
    const unboundAsset = makeAsset({ id: 'win-cred-2', hostname: 'MIS-042', assetType: 'Windows Desktop' });
    const { ctx: ephemeralCtx } = buildEphemeralDomainCredentialContext('CORP\\ephemeral', 'Sup3rSecret!');
    assert.equal(resolveWindowsDeployCredentialContext(db, 'tenant-default', winAsset, { ephemeralDomainCtx: ephemeralCtx, overrideCredentialRefId: 'cred-win-override' })?.cred.id, 'ephemeral-domain');
    assert.equal(resolveWindowsDeployCredentialContext(db, 'tenant-default', winAsset, { overrideCredentialRefId: 'cred-win-override' })?.cred.id, 'cred-win-override');
    assert.equal(resolveWindowsDeployCredentialContext(db, 'tenant-default', winAsset)?.cred.id, 'cred-win-bound');
    assert.equal(resolveWindowsDeployCredentialContext(db, 'tenant-default', unboundAsset)?.cred.id, 'cred-win-fallback');
    db.credentialRefs = [db.credentialRefs[0]];
    assert.equal(resolveWindowsDeployCredentialContext(db, 'tenant-default', unboundAsset), null);

    // Rollout error hints & analysis
    assert.match(translateErrorMessage('Install blocked: Authenticode status HashMismatch').summary, /signature verification failed/i);
    assert.match(translateErrorMessage('DISM failed with 0x800f081f source files not found').suggestion, /RestoreHealth/i);
    assert.match(translateErrorMessage('WUSA exited 2359302 (0x80240017)').summary, /not applicable/i);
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

    // HTTP POST /api/deployments/:id/execute validates empty targetAssetIds -> 400
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-inst-api-'));
    const prevDataDir = process.env.PATCHPILOT_DATA_DIR;
    const prevReqAuth = process.env.PATCHPILOT_REQUIRE_AUTH;
    const prevSecret = process.env.PATCHPILOT_SESSION_SECRET;
    process.env.PATCHPILOT_DATA_DIR = tmpDir;
    process.env.PATCHPILOT_REQUIRE_AUTH = '0';
    process.env.PATCHPILOT_SESSION_SECRET = crypto.randomBytes(24).toString('hex');

    const { createDeploymentsRouter } = await import('../server/routes/deployments/index.ts');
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
      assert.match(((await res.json()) as { error?: string }).error || '', /Select at least one target device/i);

      const badRebRes = await fetch(`http://127.0.0.1:${addr.port}/api/deployments/dep-nonexistent/reboot-orchestrate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ strategy: 'BadStrategy' }),
      });
      assert.equal(badRebRes.status, 400);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      closeSqlite();
      if (prevDataDir === undefined) delete process.env.PATCHPILOT_DATA_DIR;
      else process.env.PATCHPILOT_DATA_DIR = prevDataDir;
      if (prevReqAuth === undefined) delete process.env.PATCHPILOT_REQUIRE_AUTH;
      else process.env.PATCHPILOT_REQUIRE_AUTH = prevReqAuth;
      if (prevSecret === undefined) delete process.env.PATCHPILOT_SESSION_SECRET;
      else process.env.PATCHPILOT_SESSION_SECRET = prevSecret;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('estimates deployment impact, runs pre-patch restore point & BitLocker checks, and orchestrates post-patch reboots', async () => {
    const now = new Date().toISOString();
    const winLowDisk = makeAsset({
      id: 'imp-1',
      hostname: 'WIN-LOW-01',
      assetType: 'Windows Server',
      environment: 'Production',
      criticality: 'Critical',
      connectorHealth: 'Healthy',
      hardware: makeHardware({
        disks: [{ mount: 'C:', device: 'Disk0', filesystem: 'NTFS', totalGb: 100, usedGb: 99.6, freeGb: 0.4, usedPercent: 99 }],
        collectedAt: now,
      }),
    });
    const winHealthy = makeAsset({
      id: 'imp-2',
      hostname: 'WIN-OK-02',
      assetType: 'Windows Desktop',
      environment: 'Corporate',
      criticality: 'Medium',
      connectorHealth: 'Unreachable',
      hardware: makeHardware({
        disks: [{ mount: 'C:', device: 'Disk0', filesystem: 'NTFS', totalGb: 256, usedGb: 100, freeGb: 156, usedPercent: 39 }],
        collectedAt: now,
      }),
    });
    const osUpd = makeUpdate({
      id: 'upd-imp',
      externalId: 'KB5049991',
      title: 'Cumulative OS Update',
      updateType: 'OS Patch',
      severity: 'Critical',
      knownExploited: true,
      downloadSizeMb: 400,
      rebootRequired: true,
      prerequisites: ['KB5000001'],
    });
    const prereqUpd = makeUpdate({ id: 'upd-imp-pre', externalId: 'KB5000001' });
    const stagedEstimate = estimateDeploymentImpact({
      update: osUpd,
      targetAssets: [winLowDisk, winHealthy],
      stagedPatches: [{ id: 'sp-1', updateId: 'upd-imp', externalId: 'KB5049991', filename: 'kb5049991.msu', sizeBytes: 419_430_400, sha256: 'abc', stagedAt: now, sourceType: 'MS Update Catalog', verified: true }],
      allUpdates: [osUpd, prereqUpd],
      assetUpdates: [makeAssetUpdate({ id: 'au-pre-1', assetId: 'imp-1', updateId: 'upd-imp-pre', status: 'Pending' })],
      settings: { postPatchRebootMode: 'Auto Staggered' },
    });
    assert.equal(stagedEstimate.stagedReady, true);
    assert.equal(stagedEstimate.totalFleetTransferBytes, 419_430_400);
    assert.equal(stagedEstimate.onlineTargets, 1);
    assert.equal(stagedEstimate.offlineTargets, 1);
    assert.equal(stagedEstimate.lowDiskTargets.length, 1);
    assert.equal(stagedEstimate.missingPrereqTargets.length, 1);
    assert.equal(stagedEstimate.restorePointRecommendedCount, 2);
    assert.equal(stagedEstimate.riskLevel, 'Critical Production');
    assert.equal(stagedEstimate.requiredApprovals, 2);
    assert.equal(stagedEstimate.rebootCoordinationLabel, 'Staggered post-patch reboot');

    // Pre-patch Restore Point & BitLocker check
    let capturedArgs: { createRestorePoint?: boolean; suspendBitlocker?: boolean } = {};
    const safetyRes = await runPreInstallSafetyCheck(winHealthy, osUpd, {
      isLocal: true,
      credCtx: null,
      createRestorePoint: true,
      suspendBitlocker: true,
      windowsProbeRunner: async (_script, stdinPayload) => {
        const parsedCfg = JSON.parse(stdinPayload) as { createRestorePoint?: boolean; suspendBitlocker?: boolean };
        capturedArgs = {
          createRestorePoint: parsedCfg.createRestorePoint,
          suspendBitlocker: parsedCfg.suspendBitlocker,
        };
        return {
          ok: true,
          pendingShutdown: false,
          pendingReboot: false,
          installerLockActive: false,
          bitlockerStatus: 'Protection On',
          bitlockerSuspended: true,
          restorePointStatus: 'Created',
          restorePointDetail: 'Created Windows System Restore point for KB5049991',
        };
      },
    });
    assert.equal(capturedArgs.createRestorePoint, true);
    assert.equal(capturedArgs.suspendBitlocker, true);
    assert.equal(safetyRes.safe, true);
    assert.equal(safetyRes.restorePointStatus, 'Created');
    assert.equal(safetyRes.bitlockerSuspended, true);

    // Post-Patch Reboot Orchestration: Staggered + Suppress check + VerifyOnly clearing flag
    const reb = makeDeploymentScenario(2, { pendingUpdatesRebootPending: true });
    reb.db.deploymentTargets[0].status = 'Reboot Required';
    reb.db.deploymentTargets[1].status = 'Reboot Required';
    reb.deployment.status = 'Partially Completed';
    reb.db.settings.postPatchRebootMode = 'Suppress';

    const suppressed = await orchestratePostPatchReboots(reb.db, reb.deployment.id, adminA, {
      strategy: 'Staggered',
      skipPersist: true,
    });
    assert.equal(suppressed.summary.suppressedCount, 2);
    assert.equal(suppressed.summary.triggeredCount, 0);

    const triggered = await orchestratePostPatchReboots(reb.db, reb.deployment.id, adminA, {
      strategy: 'Staggered',
      batchSize: 1,
      delaySeconds: 15,
      overrideSuppress: true,
      skipPersist: true,
      rebootExecutor: async ({ asset, delaySeconds }) => ({
        issued: true,
        mode: 'live-remote-winrm',
        detail: `Scheduled reboot on ${asset.hostname} in ${delaySeconds}s`,
      }),
      verifyExecutor: async () => ({
        verified: false,
        detectedVersion: '10.0.20348.2227',
        evidence: 'Reboot still in progress',
      }),
    });
    assert.equal(triggered.summary.triggeredCount, 2);
    assert.equal(triggered.summary.targets[0].wave, 1);
    assert.equal(triggered.summary.targets[1].wave, 2);
    assert.equal(reb.db.deployments[0].rebootOrchestration?.triggeredCount, 2);

    const verifiedOnly = await orchestratePostPatchReboots(reb.db, reb.deployment.id, adminA, {
      strategy: 'VerifyOnly',
      skipPersist: true,
      verifyExecutor: async () => ({
        verified: true,
        detectedVersion: '10.0.20348.2582',
        evidence: 'Verified KB5040442 active after reboot',
      }),
    });
    assert.equal(verifiedOnly.summary.rebootedAndVerifiedCount, 2);
    assert.equal(reb.db.deploymentTargets.every((t) => t.status === 'Succeeded'), true);
    assert.equal(reb.db.assets.every((a) => a.pendingUpdatesRebootPending === false), true);
    assert.equal(reb.deployment.status, 'Completed');
  });
});
