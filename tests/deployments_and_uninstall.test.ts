import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import { describe, it } from 'node:test';
import { clearActivityForTests, getActivitySnapshot } from '../server/services/activityTracker.ts';
import {
  applyApprovalDecision, applyConnectorJobResult, approveUninstallJob, cancelUninstallJob,
  createUninstallJob, determineApprovalRequirement, doesSoftwareMatchPackage, evaluateDeploymentReadiness,
  executeUninstallJob, markUninstalledUpdatesPending, runDeploymentExecution, validateMaintenanceWindowEligibility,
} from '../server/engine.ts';
import {
  PS_INLINE_COMMAND_MAX_CHARS,
  preparePowerShellExecution,
  runPowerShellPlain,
} from '../server/inventory/helpers.ts';
import { buildRemoteUninstallPowerShellScript } from '../server/remoteScan/windowsUninstall.ts';
import {
  buildRemoteWindowsDeployPsScript,
  buildRemoteWindowsVerifyPsScript,
} from '../server/remoteScan/windowsDeploy.ts';
import { buildEphemeralDomainCredentialContext } from '../server/remoteScan/context.ts';
import { resolveWindowsDeployCredentialContext } from '../server/engine/deploymentHelpers.ts';
import { executeLocalOsUninstall } from '../server/engine/localUninstallExecutor.ts';
import { formatFriendlyError, translateErrorMessage } from '../shared/errorHints.ts';
import {
  aggregateFleetSoftware, aggregateInstalledPatchesAndUpdates, buildWindowsSilentUninstallCommand, extractKbId, getProtectedPackageReason,
  getUninstallCommandPreview, isInstalledPatchRecord, isSafeUninstallPackageName,
} from '../shared/uninstall.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  makeApproval, makeAsset, makeAssetUpdate, makeConnector, makeDeployment,
  makeDeploymentTarget, makeHardware, makeMaintenanceWindow, makeSoftware, makeUpdate, makeUser,
} from './testFixtures.ts';

describe('Testing, Validation & Safety Controls (shared/maintenance.ts & server/engine.ts)', () => {
  it('enforces timezone-aware day, time, overnight spillover, blackout dates, and schedule mode', () => {
    const sundayWindow = makeMaintenanceWindow({
      id: 'mw-sun', name: 'Sunday NY Maintenance', assetGroup: 'MG-PROD',
      timezone: 'America/New_York', // EST = UTC-5 in December
      blackoutDates: ['2026-12-27'], preHealthChecks: ['Disk space check'], postHealthChecks: ['Verification scan'],
    });

    // 2026-12-20T07:30:00Z = Sunday 02:30 AM EST -> inside window
    const inside = validateMaintenanceWindowEligibility(sundayWindow, false, '2026-12-20T07:30:00.000Z');
    assert.equal(inside.valid, true);
    assert.equal(inside.inActiveSlot, true);
    assert.equal(inside.localDate, '2026-12-20');
    assert.equal(inside.localWeekday, 'Sunday');

    // 2026-12-20T06:30:00Z = Sunday 01:30 AM EST -> outside 02:00-05:00
    const beforeStart = validateMaintenanceWindowEligibility(sundayWindow, false, '2026-12-20T06:30:00.000Z');
    assert.equal(beforeStart.valid, false);
    assert.equal(beforeStart.inActiveSlot, false);
    assert.match(beforeStart.reason || '', /outside maintenance window/i);

    // Schedule mode (checkTimeWindow: false) allows advance scheduling outside slot but surfaces notice
    const schedOutside = validateMaintenanceWindowEligibility(sundayWindow, false, '2026-12-16T15:00:00.000Z', { checkTimeWindow: false });
    assert.equal(schedOutside.valid, true);
    assert.equal(schedOutside.inActiveSlot, false);
    assert.ok(schedOutside.slotNotice);

    // Blackout date in window's timezone blocks even if checkTimeWindow is false
    const blackout = validateMaintenanceWindowEligibility(sundayWindow, false, '2026-12-27T07:30:00.000Z', { checkTimeWindow: false });
    assert.equal(blackout.valid, false);
    assert.match(blackout.reason || '', /blackout date/i);

    // Overnight window: Saturday 22:00 - 04:00 UTC
    const overnightWindow = makeMaintenanceWindow({ ...sundayWindow, id: 'mw-overnight', dayOfWeek: 'Saturday', startTime: '22:00', endTime: '04:00', timezone: 'UTC', blackoutDates: [] });
    assert.equal(validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-19T23:15:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-20T03:30:00.000Z').valid, true);
    assert.equal(validateMaintenanceWindowEligibility(overnightWindow, false, '2026-12-20T04:05:00.000Z').valid, false);

    // Invalid timezone falls back gracefully to UTC without throwing
    const badTzRes = validateMaintenanceWindowEligibility({ ...overnightWindow, timezone: 'Mars/Olympus_Mons' }, false, '2026-12-19T23:15:00.000Z');
    assert.equal(badTzRes.valid, true);
    assert.equal(badTzRes.resolvedTimeZone, 'UTC');

    // Outside-window override bypasses paused/time checks
    assert.equal(validateMaintenanceWindowEligibility({ ...sundayWindow, active: false }, true, '2026-12-16T15:00:00.000Z').valid, true);
  });

  it('enforces dual-approver segregation when 2+ approvers exist and avoids single-admin deadlock', () => {
    const db = createLiveDatabase();
    db.users = [
      makeUser({ id: 'u-admin1', name: 'Alice Admin', email: 'alice@corp.local', department: 'IT Infrastructure' }),
      makeUser({ id: 'u-admin2', name: 'Bob Admin', email: 'bob@corp.local', department: 'IT Security' }),
      makeUser({ id: 'u-op', name: 'Oscar Ops', email: 'oscar@corp.local', role: 'Operator', department: 'IT Operations' }),
    ];
    db.updates = [
      makeUpdate({
        id: 'upd-1', externalId: 'CVE-2026-5000', title: 'Critical Prod Firmware', updateType: 'Firmware',
        vendor: 'Cisco', category: 'Firmware', bulletinId: 'CSC-1', cves: ['CVE-2026-5000'],
        cvssScore: 9.8, knownExploited: true, affectedProducts: ['IOS XE'], targetVersion: '17.12.2',
        releaseDate: '2026-12-01T00:00:00.000Z', downloadSizeMb: 200, rebootRequired: true, serviceDisruption: true,
      }),
    ];
    const prodSwitch = makeAsset({ id: 'sw-1', hostname: 'CORE-SW-01', assetType: 'Network Switch', environment: 'Production', criticality: 'Critical' });
    const reqInfo = determineApprovalRequirement(db, 'upd-1', [prodSwitch]);
    assert.equal(reqInfo.riskLevel, 'Critical Production');
    assert.equal(reqInfo.requiredApprovals, 2);

    const mkApr = (requestedByUserId: string) =>
      makeApproval({
        id: `apr-${Math.random().toString(36).slice(2, 7)}`, riskLevel: 'Critical Production',
        requiredApprovals: 2, requestedByUserId, proposedTargetsSummary: 'CORE-SW-01',
        rollbackPlan: 'Revert bootvar', validationResults: 'Risk: Critical Production',
      });

    // With 2 active admins, Alice cannot self-approve her Critical Production request
    const apr1 = mkApr('u-admin1');
    const selfAttempt = applyApprovalDecision(db, apr1, db.users[0], 'Approved', 'self');
    assert.equal(selfAttempt.ok, false);
    if (!selfAttempt.ok) assert.equal(selfAttempt.statusCode, 403);

    // Operator requests -> Bob approves (1/2) -> Bob cannot vote twice -> Alice approves (2/2)
    const apr2 = mkApr('u-op');
    const firstVote = applyApprovalDecision(db, apr2, db.users[1], 'Approved', 'LGTM');
    assert.equal(firstVote.ok, true);
    assert.equal(apr2.status, 'Pending');

    const dupVote = applyApprovalDecision(db, apr2, db.users[1], 'Approved', 'Again');
    assert.equal(dupVote.ok, false);
    if (!dupVote.ok) assert.equal(dupVote.statusCode, 400);

    const secondVote = applyApprovalDecision(db, apr2, db.users[0], 'Approved', 'Second sign-off');
    assert.equal(secondVote.ok, true);
    assert.equal(apr2.status, 'Approved');

    // Single-admin tenant (< 2 active approvers) allows sole Administrator finalization without deadlock
    db.users = [db.users[0], db.users[2]];
    const apr3 = mkApr('u-admin1');
    const soleAdminVote = applyApprovalDecision(db, apr3, db.users[0], 'Approved', 'Emergency single-admin');
    assert.equal(soleAdminVote.ok, true);
    assert.equal(apr3.status, 'Approved');
    if (soleAdminVote.ok) assert.equal(soleAdminVote.soleAdminSignoff, true);
  });

  it('evaluates deployment readiness for unassessed/unreachable/prerequisite targets and catches missing disk headroom & threshold auto-pause', async () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    const prereqUpd = makeUpdate({ id: 'upd-prereq', externalId: 'KB5000001', title: 'Servicing Stack Prerequisite', targetVersion: '1.0.0', releaseDate: now });
    const testAsset = makeAsset({ id: 'a-test', hostname: 'TEST-WEB-01', lastScanAt: now });
    const pilotAssetDiskFull = makeAsset({
      id: 'a-pilot-disk', hostname: 'PILOT-DISK-FULL', lastScanAt: now,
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

    // 1. evaluateDeploymentReadiness flags missing prerequisites and unreachable hosts directly on target devices
    const gate = evaluateDeploymentReadiness(db, 'upd-pkg', [testAsset.id, pilotAssetUnreachable.id, broadAsset.id]);
    assert.equal(gate.blocked, true);
    assert.equal(gate.pendingPrerequisites.length, 1);
    assert.equal(gate.unreachableOrFailedAssets.length, 1);
    assert.equal(gate.unreachableOrFailedAssets[0].hostname, 'PILOT-OFFLINE');

    // 2. runDeploymentExecution enforces maintenance window, approval, disk pre-health, and threshold auto-pause
    const sundayMw = makeMaintenanceWindow({
      id: 'mw-exec', name: 'Sunday UTC', assetGroup: 'MG-PILOT', nextRunAt: '2026-12-20T03:00:00.000Z',
      maxConcurrentJobs: 1, // Force sequential 1-per-wave to test wave pause
      preHealthChecks: ['Disk space check'], postHealthChecks: ['Verification scan'], failureThresholdPercent: 50,
    });
    db.maintenanceWindows = [sundayMw];
    db.deployments = [
      makeDeployment({ id: 'dep-exec', name: 'Pilot Wave', updateId: 'upd-pkg', maintenanceWindowId: sundayMw.id, requestedByUserId: 'u-admin', adapterMode: 'Direct Network Probe', createdAt: now, rollbackPlan: 'Revert curl', validationSummary: '2 targets' }),
    ];
    db.approvals = [
      makeApproval({ id: 'apr-exec', deploymentId: 'dep-exec', updateId: 'upd-pkg', targetCount: 2, riskLevel: 'High-Risk', requestedByUserId: 'u-op', requestedByName: 'Ops', requestedAt: now, proposedTargetsSummary: 'PILOT-DISK-FULL, PILOT-OFFLINE', maintenanceWindowSummary: 'Sunday 02:00-05:00 UTC', rollbackPlan: 'Revert curl', validationResults: 'Risk: High-Risk' }),
    ];
    db.deploymentTargets = [
      makeDeploymentTarget({ id: 'dt-1', deploymentId: 'dep-exec', assetId: pilotAssetDiskFull.id }),
      makeDeploymentTarget({ id: 'dt-2', deploymentId: 'dep-exec', assetId: pilotAssetUnreachable.id }),
    ];

    const actor = { id: 'u-admin', name: 'Admin', role: 'Administrator' as const };

    await assert.rejects(runDeploymentExecution(db, 'dep-exec', actor, { referenceIsoDate: '2026-12-20T03:00:00.000Z', skipPersist: true }), /Approval .* is Pending/);

    db.approvals[0].status = 'Approved';
    await assert.rejects(runDeploymentExecution(db, 'dep-exec', actor, { referenceIsoDate: '2026-12-18T14:00:00.000Z', skipPersist: true }), /blocked outside maintenance window/i);

    // Execute inside window -> disk-full host fails pre-health check (1/2 = 50% >= 50%), triggering auto-pause on wave 2!
    const execRes = await runDeploymentExecution(db, 'dep-exec', actor, { referenceIsoDate: '2026-12-20T03:00:00.000Z', skipPersist: true });
    assert.equal(execRes.pausedDueToThreshold, true);
    assert.equal(execRes.deployment.status, 'Paused');
    assert.equal(db.deploymentTargets.find((t) => t.id === 'dt-1')!.status, 'Failed');
    assert.match(db.deploymentTargets.find((t) => t.id === 'dt-1')!.lastError || '', /Pre-health check failed.*volume "\/"/);
    assert.equal(db.deploymentTargets.find((t) => t.id === 'dt-2')!.status, 'Paused');
  });
});

describe('Software Uninstalling Module (shared/uninstall.ts & server/engine.ts)', () => {
  it('blocks protected OS packages, shell injection characters, and aggregates fleet software cleanly', () => {
    assert.equal(isSafeUninstallPackageName('telnet'), true);
    assert.equal(isSafeUninstallPackageName('7-Zip (x64)'), true);
    assert.equal(isSafeUninstallPackageName('telnet; rm -rf /'), false);
    assert.equal(isSafeUninstallPackageName('-rf'), false);
    assert.ok(getProtectedPackageReason('systemd'));
    assert.ok(getProtectedPackageReason('linux-image-6.8.0-generic'));
    assert.ok(getProtectedPackageReason('openssh-server'));
    assert.equal(getProtectedPackageReason('telnet'), null);

    const a1 = makeAsset({ id: 'a-u1', hostname: 'WKS-01', assetType: 'Windows Desktop', osOrFirmwareVersion: 'Windows 11' });
    const a2 = makeAsset({ id: 'a-u2', hostname: 'LNX-01', assetType: 'Linux Server', osOrFirmwareVersion: 'Rocky Linux 9' });
    assert.match(getUninstallCommandPreview(a1, '7-Zip', 'Registry'), /Uninstall-Package/);
    assert.match(getUninstallCommandPreview(a2, 'telnet', 'Package Manager'), /^rpm -e -- telnet$/);

    const fleet = aggregateFleetSoftware(
      [a1, a2],
      [
        makeSoftware({ id: 'sw-1', assetId: 'a-u1', name: 'telnet', vendor: 'Distro', version: '0.17', installDate: '2026-12-01', sourceCategory: 'Package Manager' }),
        makeSoftware({ id: 'sw-2', assetId: 'a-u2', name: 'telnet', vendor: 'Distro', version: '0.17-85', installDate: '2026-12-01', source: 'rpm', sourceCategory: 'Package Manager' }),
        makeSoftware({ id: 'sw-3', assetId: 'a-u2', name: 'systemd', vendor: 'Red Hat', version: '252', installDate: '2026-12-01', source: 'rpm', sourceCategory: 'Package Manager' }),
      ]
    );
    assert.equal(fleet.length, 2);
    assert.equal(fleet[0].name, 'telnet');
    assert.equal(fleet[0].hostCount, 2);
    assert.equal(fleet[0].protectedReason, null);
    assert.ok(fleet[1].protectedReason);
  });

  it('enforces protected package rejection, dual-approver segregation, connector Uninstall completion, and cancellation', async () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    const admin1 = makeUser({ id: 'adm-1', email: 'a@corp.local' });
    const admin2 = makeUser({ id: 'adm-2', name: 'Bob Admin', email: 'b@corp.local', department: 'SecOps' });
    db.users = [admin1, admin2];
    db.connectors = [makeConnector({ id: 'conn-hq', tokenExpiresAt: now, lastHeartbeatAt: now, capabilities: ['Uninstall'] })];
    db.assets = [makeAsset({ id: 'srv-prod-1', hostname: 'PROD-WEB-01', assetType: 'Linux Server', environment: 'Production', criticality: 'Critical', connectorId: 'conn-hq', connectionMethod: 'SSH' })];
    db.installedSoftware = [
      makeSoftware({ id: 'sw-rem-1', assetId: 'srv-prod-1', name: 'telnet', vendor: 'Debian', version: '0.17-44', installDate: now, source: 'dpkg-query', sourceCategory: 'Package Manager' }),
    ];

    assert.throws(() => createUninstallJob(db, { packageName: 'systemd', targetAssetIds: ['srv-prod-1'], reason: 'test' }, admin1), /protected/i);

    const job = createUninstallJob(db, { packageName: 'telnet', targetAssetIds: ['srv-prod-1'], reason: 'Disable insecure telnet' }, admin1);
    assert.equal(job.status, 'Pending Approval');
    assert.equal(job.requiredApprovals, 2);

    // Dual-approver segregation prevents requester from self-approving when 2+ admins exist
    assert.throws(() => approveUninstallJob(db, job.id, admin1), /Segregation of duties/);
    approveUninstallJob(db, job.id, admin2);
    assert.equal(job.status, 'Pending Approval');
    assert.equal(job.approvedByUserIds.length, 1);

    // Requester can provide the second distinct sign-off after admin2 approved
    approveUninstallJob(db, job.id, admin1);
    assert.equal(job.status, 'Queued');

    const executed = await executeUninstallJob(db, job.id, admin1);
    assert.equal(executed.status, 'Running');
    const connJob = db.jobs.find((j) => j.jobType === 'Uninstall');
    assert.ok(connJob);
    assert.equal(connJob.uninstallPayload?.packageName, 'telnet');

    applyConnectorJobResult(db, connJob, 'Completed', 'Removed telnet and verified absent');
    assert.equal(executed.status, 'Completed');
    assert.equal(executed.successCount, 1);
    assert.equal(executed.targets[0].verifiedRemoved, true);
    assert.equal(db.installedSoftware.length, 0);

    // Cancellation flow on a non-production asset
    db.assets.push(makeAsset({ id: 'lab-1', hostname: 'LAB-01', environment: 'Lab', criticality: 'Low', connectorId: 'conn-hq' }));
    const job2 = createUninstallJob(db, { packageName: 'netcat', targetAssetIds: ['lab-1'], reason: 'Cleanup lab' }, admin1);
    assert.equal(job2.status, 'Queued');
    const cancelled = cancelUninstallJob(db, job2.id, admin2);
    assert.equal(cancelled.status, 'Cancelled');
    assert.equal(cancelled.targets[0].status, 'Skipped');
  });

  it('aggregates installed patches, Windows KB hotfixes, Linux distro patches, and rollback deployments', () => {
    assert.equal(extractKbId('Security Update for Microsoft Windows (KB5046617)'), 'KB5046617');
    assert.equal(extractKbId('regular-app 1.2.3'), null);
    assert.ok(getProtectedPackageReason('base-files'));

    const winHost = makeAsset({ id: 'win-patch-1', hostname: 'WIN-APP-01', assetType: 'Windows Server', osOrFirmwareVersion: 'Windows Server 2022' });
    const debHost = makeAsset({ id: 'deb-patch-1', hostname: 'DEB-WEB-01', assetType: 'Linux Server', osOrFirmwareVersion: 'Debian 12 (bookworm)' });

    assert.equal(getUninstallCommandPreview(winHost, 'KB5046617', 'On-Device'), 'PowerShell/WinRM: wusa.exe /uninstall /kb:5046617 /quiet /norestart');
    assert.equal(isInstalledPatchRecord({ name: 'Security Update for Microsoft Windows (KB5046617)', version: 'KB5046617', source: 'Win32_QuickFixEngineering', sourceCategory: 'On-Device' }), true);
    assert.equal(isInstalledPatchRecord({ name: 'curl', version: '7.88.1-10+deb12u8', source: 'dpkg-query', sourceCategory: 'Package Manager' }), true);
    assert.equal(isInstalledPatchRecord({ name: 'htop', version: '3.2.2-2', source: 'dpkg-query', sourceCategory: 'Package Manager' }), false);

    const kbUpdate = makeUpdate({
      id: 'upd-kb-1', externalId: 'KB5046617', title: '2026-11 Cumulative Update for Windows Server 2022',
      category: 'Security Update', bulletinId: 'KB5046617', cvssScore: 9.8, cves: ['CVE-2026-1100'],
      releaseDate: '2026-11-12', affectedProducts: ['Windows Server 2022'], targetVersion: '10.0.20348.2849',
      downloadSizeMb: 420, rebootRequired: true, serviceDisruption: true, knownRansomwareCampaign: false, source: 'Microsoft MSRC Live',
    });

    const appUpdate = makeUpdate({
      id: 'upd-app-1', externalId: 'DSA-5800-1', title: 'curl security update', vendor: 'Debian',
      updateType: 'Application Update', category: 'Security Update', bulletinId: 'DSA-5800-1', severity: 'Important',
      cvssScore: 7.5, cves: ['CVE-2026-2200'], releaseDate: '2026-11-14', affectedProducts: ['curl'],
      targetVersion: '7.88.1-10+deb12u8', downloadSizeMb: 1.5, knownRansomwareCampaign: false, source: 'OS Package Repo',
    });

    const now = new Date().toISOString();
    const groups = aggregateInstalledPatchesAndUpdates({
      assets: [winHost, debHost],
      installedSoftware: [
        makeSoftware({ id: 'sw-kb', assetId: 'win-patch-1', name: 'Security Update for Microsoft Windows (KB5046617)', vendor: 'Microsoft Corporation', version: 'KB5046617', installDate: '2026-11-13', source: 'Win32_QuickFixEngineering', sourceCategory: 'On-Device' }),
        makeSoftware({ id: 'sw-curl', assetId: 'deb-patch-1', name: 'curl', vendor: 'Debian', version: '7.88.1-10+deb12u8', installDate: '2026-11-15', source: 'dpkg-query', sourceCategory: 'Package Manager' }),
        makeSoftware({ id: 'sw-base', assetId: 'deb-patch-1', name: 'base-files', vendor: 'Debian', version: '12.4+deb12u15', installDate: '2026-11-15', source: 'dpkg-query', sourceCategory: 'Package Manager' }),
        makeSoftware({ id: 'sw-htop', assetId: 'deb-patch-1', name: 'htop', vendor: 'Debian', version: '3.2.2-2', installDate: '2026-11-15', source: 'dpkg-query', sourceCategory: 'Package Manager' }),
      ],
      updates: [kbUpdate, appUpdate],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-kb', assetId: 'win-patch-1', updateId: 'upd-kb-1', status: 'Compliant', evidence: 'KB5046617 installed', detectedVersion: 'KB5046617', targetVersion: '10.0.20348.2849', assessedAt: now, updatedAt: now, verifiedAt: now }),
        makeAssetUpdate({ id: 'au-curl', assetId: 'deb-patch-1', updateId: 'upd-app-1', status: 'Compliant', evidence: 'curl 7.88.1-10+deb12u8 installed', detectedVersion: '7.88.1-10+deb12u8', targetVersion: '7.88.1-10+deb12u8', assessedAt: now, updatedAt: now, verifiedAt: now }),
      ],
      deployments: [
        makeDeployment({ id: 'dep-curl-1', name: 'Deploy curl patch', updateId: 'upd-app-1', overrideReason: '', requestedByUserId: 'adm-1', requestedByName: 'Alice Admin', createdAt: now, startedAt: now, completedAt: now, status: 'Completed', rollbackPlan: 'apt-get install curl=previous', successCount: 1 }),
      ],
      deploymentTargets: [
        makeDeploymentTarget({ id: 'dt-curl-1', deploymentId: 'dep-curl-1', assetId: 'deb-patch-1', status: 'Succeeded', progressPercent: 100, attempts: 1, verifiedByScanAt: now }),
      ],
    });

    assert.equal(groups.length, 3);
    const kbGroup = groups.find((g) => g.kbId === 'KB5046617');
    assert.ok(kbGroup);
    assert.equal(kbGroup.uninstallPackageName, 'KB5046617');
    assert.equal(kbGroup.kind, 'Windows Hotfix (KB)');
    assert.equal(kbGroup.relatedUpdate?.id, 'upd-kb-1');
    assert.deepEqual(kbGroup.cves, ['CVE-2026-1100']);
    assert.equal(kbGroup.protectedReason, null);
    assert.ok(kbGroup.statuses.includes('Compliant'));

    const curlGroup = groups.find((g) => g.uninstallPackageName === 'curl');
    assert.ok(curlGroup);
    assert.equal(curlGroup.rollbackDeploymentId, 'dep-curl-1');
    assert.equal(curlGroup.relatedUpdate?.id, 'upd-app-1');
    assert.equal(curlGroup.protectedReason, null);

    const baseGroup = groups.find((g) => g.uninstallPackageName === 'base-files');
    assert.ok(baseGroup);
    assert.ok(baseGroup.protectedReason);
    assert.equal(groups.some((g) => g.uninstallPackageName === 'htop'), false);
  });

  it('matches KB hotfix inventory records on uninstall, reverts AssetUpdate status to Pending, and rejects protected/unsafe OS commands', async () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    const admin1 = makeUser({ id: 'adm-kb-1', email: 'alice-kb@corp.local' });
    db.users = [admin1];
    db.connectors = [makeConnector({ id: 'conn-kb', name: 'KB Connector', hostname: 'conn-kb-01', tokenExpiresAt: now, lastHeartbeatAt: now, capabilities: ['Uninstall'] })];
    db.assets = [makeAsset({ id: 'win-kb-1', hostname: 'WIN-KB-01', assetType: 'Windows Server', osOrFirmwareVersion: 'Windows Server 2022', environment: 'Lab', criticality: 'Low', connectorId: 'conn-kb' })];
    db.installedSoftware = [
      makeSoftware({ id: 'sw-kb-5046617', assetId: 'win-kb-1', name: 'Security Update for Microsoft Windows (KB5046617)', vendor: 'Microsoft Corporation', version: 'KB5046617', installDate: now, source: 'Win32_QuickFixEngineering', sourceCategory: 'On-Device' }),
    ];
    db.updates = [
      makeUpdate({
        id: 'upd-kb-5046617', externalId: 'KB5046617', title: '2026-11 Cumulative Update for Windows Server 2022',
        category: 'Security Update', bulletinId: 'KB5046617', cvssScore: 9.8, cves: ['CVE-2026-1100'],
        releaseDate: '2026-11-12', affectedProducts: ['Windows Server 2022'], targetVersion: '10.0.20348.2849',
        downloadSizeMb: 420, rebootRequired: true, serviceDisruption: true, knownRansomwareCampaign: false, source: 'Microsoft MSRC Live',
      }),
    ];
    db.assetUpdates = [
      makeAssetUpdate({ id: 'au-kb-5046617', assetId: 'win-kb-1', updateId: 'upd-kb-5046617', status: 'Compliant', evidence: 'KB5046617 installed', detectedVersion: 'KB5046617', targetVersion: '10.0.20348.2849', assessedAt: now, updatedAt: now, verifiedAt: now }),
    ];

    assert.equal(doesSoftwareMatchPackage(db.installedSoftware[0], 'KB5046617'), true);
    assert.equal(doesSoftwareMatchPackage(db.installedSoftware[0], 'KB9999999'), false);

    const job = createUninstallJob(db, { packageName: 'KB5046617', targetAssetIds: ['win-kb-1'], sourceCategory: 'On-Device', reason: 'Remove faulty hotfix' }, admin1);
    assert.equal(job.status, 'Queued');
    const executed = await executeUninstallJob(db, job.id, admin1);
    assert.equal(executed.status, 'Running');

    const connJob = db.jobs.find((j) => j.jobType === 'Uninstall' && j.connectorId === 'conn-kb');
    assert.ok(connJob);
    applyConnectorJobResult(db, connJob, 'Completed', 'Uninstalled KB5046617 via wusa.exe');

    assert.equal(db.installedSoftware.length, 0);
    assert.equal(db.assetUpdates[0].status, 'Pending');
    assert.equal(db.assetUpdates[0].verifiedAt, null);
    assert.match(db.assetUpdates[0].evidence, /was uninstalled/i);

    // Local OS executor guards reject unsafe/protected targets cleanly before spawning OS commands
    const unsafeRes = await executeLocalOsUninstall('HOST-1', 'curl; rm -rf /', 'Package Manager');
    assert.equal(unsafeRes.success, false);
    assert.match(unsafeRes.error || '', /safety validation/i);

    const protectedRes = await executeLocalOsUninstall('HOST-1', 'systemd', 'Package Manager');
    assert.equal(protectedRes.success, false);
    assert.match(protectedRes.error || '', /protected|core os/i);

    const runtimeProtectedRes = await executeLocalOsUninstall('HOST-1', 'Node.js Runtime (Host Process)', 'Runtime');
    assert.equal(runtimeProtectedRes.success, false);
    assert.match(runtimeProtectedRes.error || '', /protected|core os/i);

    const onDeviceRes = await executeLocalOsUninstall('HOST-1', 'yarn-v1.22.22', 'On-Device');
    assert.equal(onDeviceRes.success, false);
    assert.match(onDeviceRes.error || '', /On-Device\/Runtime/i);

    // Direct markUninstalledUpdatesPending helper check for product match
    db.updates.push({ ...db.updates[0], id: 'upd-curl', externalId: 'DSA-5999', bulletinId: 'DSA-5999', affectedProducts: ['curl'] });
    db.assetUpdates.push(
      makeAssetUpdate({ id: 'au-curl-revert', assetId: 'win-kb-1', updateId: 'upd-curl', status: 'Reboot required', evidence: 'curl upgraded', detectedVersion: '8.0.0', targetVersion: '8.0.0', assessedAt: now, updatedAt: now, verifiedAt: now })
    );
    const reverted = markUninstalledUpdatesPending(db, 'win-kb-1', 'curl', now);
    assert.equal(reverted, 1);
    assert.equal(db.assetUpdates[1].status, 'Pending');
  });

  it('translates browser Failed to fetch errors, builds safe silent commands, preserves WinRM timeouts/3010/DISM invariants, and always finishes uninstall activities', async () => {
    const friendly = formatFriendlyError('Failed to fetch');
    assert.notEqual(friendly, 'Failed to fetch');
    assert.match(friendly, /Lost connection to the PatchPilot server/i);

    const oarCmd = buildWindowsSilentUninstallCommand({
      uninstallString: '"C:\\Program Files\\Common Files\\Microsoft Shared\\OFFICE16\\Oarpmany.exe" /removereleaseinpatch "{90160000-0011-0000-0000-0000000FF1CE}" "{12345678-1234-1234-1234-1234567890AB}" 1033',
    });
    assert.equal(oarCmd?.kind, 'msp-patch');
    assert.equal(oarCmd?.exe, 'msiexec.exe');
    assert.equal(oarCmd?.isOfficePatch, true);
    assert.ok(oarCmd?.args.includes('/package'));
    assert.ok(oarCmd?.args.includes('/uninstall'));

    const officeChildCmd = buildWindowsSilentUninstallCommand({
      psChildName: '{90160000-0011-0000-0000-0000000FF1CE}_Office16.PROPLUSR_{8B7A6954-1234-4321-ABCD-1234567890EF}',
    });
    assert.equal(officeChildCmd?.kind, 'msp-patch');
    assert.equal(officeChildCmd?.isOfficePatch, true);
    assert.equal(officeChildCmd?.productGuid, '{90160000-0011-0000-0000-0000000FF1CE}');
    assert.equal(officeChildCmd?.patchGuid, '{8B7A6954-1234-4321-ABCD-1234567890EF}');

    const innoCmd = buildWindowsSilentUninstallCommand({
      uninstallString: '"C:\\Program Files\\MyApp\\unins000.exe"',
    });
    assert.equal(innoCmd?.kind, 'exe');
    assert.ok(innoCmd?.args.includes('/VERYSILENT'));

    const psScript = buildRemoteUninstallPowerShellScript();
    assert.match(psScript, /OpenTimeout 10000/);
    assert.match(psScript, /New-CimSessionOption/);
    assert.match(psScript, /\$lastCode -eq 3010/);
    assert.match(psScript, /dism\.exe/);
    assert.match(psScript, /HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall/);
    assert.match(psScript, /MSIPATCHREMOVE=/);
    assert.match(psScript, /Test-LocalMsiPatch/);
    assert.match(psScript, /Test-RemoteMsiPatch/);
    assert.match(psScript, /Find-RemoteApps/);

    const tenantId = 'tenant-uninst-cleanup-test';
    clearActivityForTests(tenantId);
    const db = createLiveDatabase();
    const admin1 = makeUser({ id: 'adm-clean-1', email: 'clean@corp.local' });
    db.users = [admin1];
    db.connectors = [makeConnector({ id: 'conn-off', name: 'Offline Collector', status: 'Offline', hostname: 'conn-off' })];
    db.assets = [makeAsset({ id: 'rem-off-1', hostname: 'REM-OFF-01', assetType: 'Windows Server', environment: 'Lab', criticality: 'Low', connectorId: 'conn-off' })];

    const job = createUninstallJob(db, { packageName: '7-Zip', targetAssetIds: ['rem-off-1'], sourceCategory: 'Registry', reason: 'Cleanup' }, admin1);
    const finished = await executeUninstallJob(db, job.id, admin1, { tenantId });
    assert.equal(finished.status, 'Failed');

    const snap = getActivitySnapshot(tenantId);
    assert.equal(snap.active.length, 0, 'Activity must never stay stuck running after failure');
    assert.equal(snap.recent.length, 1);
    assert.equal(snap.recent[0].status, 'failed');
    clearActivityForTests(tenantId);
  });

  it('executes oversized remote uninstall scripts via ephemeral -File scripts to prevent spawn ENAMETOOLONG', async () => {
    const shortPrep = preparePowerShellExecution('Write-Output "ok"');
    assert.equal(shortPrep.mode, 'command');
    assert.equal(shortPrep.tempFilePath, null);
    assert.deepEqual(shortPrep.args, ['-NoProfile', '-NonInteractive', '-Command', 'Write-Output "ok"']);

    const psScript = buildRemoteUninstallPowerShellScript();
    assert.ok(psScript.length >= PS_INLINE_COMMAND_MAX_CHARS);
    assert.ok(psScript.length > 32_767, 'Remote uninstall script exceeds Windows CreateProcessW limit when passed inline');

    const prep = preparePowerShellExecution(psScript);
    assert.equal(prep.mode, 'file');
    assert.ok(prep.tempFilePath && prep.tempFilePath.startsWith(os.tmpdir()));
    assert.ok(prep.args.includes('-File'));
    assert.ok(prep.args.includes('-ExecutionPolicy'));
    const totalCliLen = prep.args.join(' ').length;
    assert.ok(totalCliLen < 512, `Expected compact CLI args (<512 chars), got ${totalCliLen}`);

    const rawFile = fs.readFileSync(prep.tempFilePath!, 'utf8');
    assert.ok(rawFile.startsWith('\uFEFF'), 'Expected UTF-8 BOM for Windows PowerShell 5.1 compatibility');
    assert.equal(rawFile.slice(1), psScript);
    prep.cleanup();
    assert.equal(fs.existsSync(prep.tempFilePath!), false);

    // Executing with stdinPayload on a 36KB+ script never produces ENAMETOOLONG and never leaks temp files
    const beforeTmp = new Set(
      fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith('patchpilot-ps-') && f.endsWith('.ps1'))
    );
    const res = await runPowerShellPlain(
      'powershell.exe',
      psScript,
      3000,
      1024 * 1024,
      undefined,
      JSON.stringify({ host: '127.0.0.1', packageName: '7-Zip', kbId: '' })
    );
    assert.notEqual(res.code, 'ENAMETOOLONG');
    assert.doesNotMatch(res.errorMessage || '', /ENAMETOOLONG/i);
    const afterTmp = fs
      .readdirSync(os.tmpdir())
      .filter((f) => f.startsWith('patchpilot-ps-') && f.endsWith('.ps1') && !beforeTmp.has(f));
    assert.equal(afterTmp.length, 0, `Expected no leftover temp .ps1 files in ${os.tmpdir()}`);

    const friendlyTooLong = formatFriendlyError('spawn ENAMETOOLONG');
    assert.notEqual(friendlyTooLong, 'spawn ENAMETOOLONG');
    assert.match(friendlyTooLong, /length limit/i);
  });

  it('builds Windows deployment/verification scripts without ENAMETOOLONG, resolves credentials in priority order, and classifies connector vs WinRM errors accurately', async () => {
    const connectorHint = translateErrorMessage(
      'Direct control-plane deployment for KB5126256 on Windows (AD / WinRM) requires running PatchPilot on a Windows host or pairing an Online On-Premises Connector (direct-probe) in the target subnet.'
    );
    assert.equal(connectorHint.matched, true);
    assert.match(connectorHint.summary, /No Windows host connection or online connector/i);
    assert.doesNotMatch(connectorHint.summary, /Windows remote management blocked/i);
    assert.doesNotMatch(connectorHint.suggestion, /TrustedHosts/i);

    const legacyConnectorHint = translateErrorMessage(
      'Direct control-plane deployment for KB5126256 requires an Online On-Premises Connector (direct-probe) to execute AD / WinRM inside the target subnet.'
    );
    assert.match(legacyConnectorHint.summary, /No Windows host connection or online connector/i);
    assert.doesNotMatch(legacyConnectorHint.suggestion, /TrustedHosts/i);

    const realWinRmHint = translateErrorMessage('WinRM cannot complete the operation; verify TrustedHosts and WS-Management listener.');
    assert.equal(realWinRmHint.matched, true);
    assert.match(realWinRmHint.summary, /Windows remote management blocked this request/i);
    assert.match(realWinRmHint.suggestion, /TrustedHosts/i);

    const deployPs = buildRemoteWindowsDeployPsScript();
    assert.match(deployPs, /New-PSSession/);
    assert.match(deployPs, /Copy-Item/);
    assert.match(deployPs, /expand\.exe/);
    assert.match(deployPs, /dism\.exe/);
    assert.match(deployPs, /Microsoft\.Update\.Session/);
    assert.match(deployPs, /schtasks\.exe/);
    assert.match(deployPs, /Get-HotFix/);

    const prepDeploy = preparePowerShellExecution(deployPs);
    assert.equal(prepDeploy.mode, 'file');
    prepDeploy.cleanup();

    const verifyPs = buildRemoteWindowsVerifyPsScript();
    assert.match(verifyPs, /Get-HotFix/);
    assert.match(verifyPs, /Get-WindowsPackage/);
    assert.match(verifyPs, /QueryHistory/);
    assert.match(verifyPs, /Win32_QuickFixEngineering/);

    const verifyRun = await runPowerShellPlain('powershell.exe', verifyPs, 3000, 1024 * 1024, undefined, JSON.stringify({ host: '127.0.0.1' }));
    assert.notEqual(verifyRun.code, 'ENAMETOOLONG');

    const db = createLiveDatabase();
    const now = new Date().toISOString();
    db.credentialRefs = [
      {
        id: 'cred-ssh-only',
        name: 'Linux SSH',
        protocol: 'SSH Ed25519',
        category: 'Linux / Unix',
        authType: 'Private Key',
        username: 'ops',
        port: 22,
        scope: 'Linux',
        rotatedAt: now,
        vaultKeyId: 'vk-missing-1',
      },
      {
        id: 'cred-win-fallback',
        name: 'Domain Fallback',
        protocol: 'Domain User / Password',
        category: 'Windows / AD',
        authType: 'Password',
        username: 'CORP\\fallback',
        port: 5985,
        scope: 'Windows',
        rotatedAt: now,
        vaultKeyId: 'vk-missing-2',
      },
      {
        id: 'cred-win-bound',
        name: 'Bound Admin',
        protocol: 'Domain User / Password',
        category: 'Windows / AD',
        authType: 'Password',
        username: 'CORP\\bound',
        port: 5985,
        scope: 'Windows',
        rotatedAt: now,
        vaultKeyId: 'vk-missing-3',
      },
      {
        id: 'cred-win-override',
        name: 'Override Admin',
        protocol: 'WinRM / NTLM',
        category: 'Windows / AD',
        authType: 'Password',
        username: 'CORP\\override',
        port: 5985,
        scope: 'Windows',
        rotatedAt: now,
        vaultKeyId: 'vk-missing-4',
      },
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
  });
});
