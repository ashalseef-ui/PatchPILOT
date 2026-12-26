import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { clearActivityForTests, getActivitySnapshot } from '../server/services/activityTracker.ts';
import {
  applyConnectorJobResult,
  approveUninstallJob,
  cancelUninstallJob,
  createUninstallJob,
  doesSoftwareMatchPackage,
  executeDeploymentRollback,
  executeUninstallJob,
  markUninstalledUpdatesPending,
  rollbackDeployment,
} from '../server/engine/index.ts';
import { executeLocalOsUninstall } from '../server/engine/localUninstallExecutor.ts';
import { PS_INLINE_COMMAND_MAX_CHARS, preparePowerShellExecution, runPowerShellPlain } from '../server/inventory/helpers.ts';
import { buildRemoteUninstallPowerShellScript } from '../server/remote-scan/windowsUninstall.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { closeSqlite } from '../server/storage/sqlite/db.ts';
import { formatFriendlyError } from '../shared/errorHints.ts';
import {
  aggregateFleetSoftware,
  aggregateInstalledPatchesAndUpdates,
  buildWindowsSilentUninstallCommand,
  extractKbId,
  getProtectedPackageReason,
  getUninstallCommandPreview,
  isInstalledPatchRecord,
  isSafeUninstallPackageName,
} from '../shared/uninstall.ts';
import {
  makeAsset,
  makeAssetUpdate,
  makeConnector,
  makeDeployment,
  makeDeploymentTarget,
  makeMaintenanceWindow,
  makeSoftware,
  makeUpdate,
  makeUser,
} from './helpers/testFixtures.ts';

const adminActor = { id: 'usr-admin', name: 'Alice Admin', role: 'Administrator' as const };

describe('Software/KB Uninstalling & Deployment Rollback', () => {
  it('validates uninstall safety guards, builds Win/Linux commands & patch aggregations, and guards local OS execution', async () => {
    assert.equal(isSafeUninstallPackageName('telnet'), true);
    assert.equal(isSafeUninstallPackageName('7-Zip (x64)'), true);
    assert.equal(isSafeUninstallPackageName('telnet; rm -rf /'), false);
    assert.equal(isSafeUninstallPackageName('-rf'), false);
    assert.ok(getProtectedPackageReason('systemd'));
    assert.ok(getProtectedPackageReason('linux-image-6.8.0-generic'));
    assert.ok(getProtectedPackageReason('openssh-server'));
    assert.ok(getProtectedPackageReason('base-files'));
    assert.equal(getProtectedPackageReason('telnet'), null);
    assert.equal(extractKbId('Security Update for Microsoft Windows (KB5046617)'), 'KB5046617');
    assert.equal(extractKbId('regular-app 1.2.3'), null);

    const a1 = makeAsset({ id: 'a-u1', hostname: 'WKS-01', assetType: 'Windows Desktop', osOrFirmwareVersion: 'Windows 11' });
    const a2 = makeAsset({ id: 'a-u2', hostname: 'LNX-01', assetType: 'Linux Server', osOrFirmwareVersion: 'Rocky Linux 9' });
    assert.match(getUninstallCommandPreview(a1, '7-Zip', 'Registry'), /Uninstall-Package/);
    assert.match(getUninstallCommandPreview(a2, 'telnet', 'Package Manager'), /^rpm -e -- telnet$/);
    assert.equal(getUninstallCommandPreview(a1, 'KB5046617', 'On-Device'), 'PowerShell/WinRM: wusa.exe /uninstall /kb:5046617 /quiet /norestart');

    assert.equal(isInstalledPatchRecord({ name: 'Security Update for Microsoft Windows (KB5046617)', version: 'KB5046617', source: 'Win32_QuickFixEngineering', sourceCategory: 'On-Device' }), true);
    assert.equal(isInstalledPatchRecord({ name: 'curl', version: '7.88.1-10+deb12u8', source: 'dpkg-query', sourceCategory: 'Package Manager' }), true);
    assert.equal(isInstalledPatchRecord({ name: 'htop', version: '3.2.2-2', source: 'dpkg-query', sourceCategory: 'Package Manager' }), false);

    const fleet = aggregateFleetSoftware(
      [a1, a2],
      [
        makeSoftware({ id: 'sw-1', assetId: 'a-u1', name: 'telnet', vendor: 'Distro', version: '0.17', installDate: '2026-12-01', sourceCategory: 'Package Manager' }),
        makeSoftware({ id: 'sw-2', assetId: 'a-u2', name: 'telnet', vendor: 'Distro', version: '0.17-85', installDate: '2026-12-01', source: 'rpm', sourceCategory: 'Package Manager' }),
        makeSoftware({ id: 'sw-3', assetId: 'a-u2', name: 'systemd', vendor: 'Red Hat', version: '252', installDate: '2026-12-01', source: 'rpm', sourceCategory: 'Package Manager' }),
      ]
    );
    assert.equal(fleet.length, 2);
    assert.equal(fleet[0].hostCount, 2);
    assert.equal(fleet[0].protectedReason, null);
    assert.ok(fleet[1].protectedReason);

    const now = new Date().toISOString();
    const kbUpdate = makeUpdate({ id: 'upd-kb-1', externalId: 'KB5046617', bulletinId: 'KB5046617', cves: ['CVE-2026-1100'], affectedProducts: ['Windows Server 2022'] });
    const appUpdate = makeUpdate({ id: 'upd-app-1', externalId: 'DSA-5800-1', bulletinId: 'DSA-5800-1', cves: ['CVE-2026-2200'], affectedProducts: ['curl'] });
    const groups = aggregateInstalledPatchesAndUpdates({
      assets: [makeAsset({ id: 'win-patch-1', hostname: 'WIN-PATCH-01', assetType: 'Windows Server' }), makeAsset({ id: 'deb-patch-1', hostname: 'DEB-PATCH-01', assetType: 'Linux Server' })],
      installedSoftware: [
        makeSoftware({ id: 'sw-kb', assetId: 'win-patch-1', name: 'Security Update for Microsoft Windows (KB5046617)', version: 'KB5046617', source: 'Win32_QuickFixEngineering', sourceCategory: 'On-Device' }),
        makeSoftware({ id: 'sw-curl', assetId: 'deb-patch-1', name: 'curl', version: '7.88.1-10+deb12u8', source: 'dpkg-query', sourceCategory: 'Package Manager' }),
        makeSoftware({ id: 'sw-base', assetId: 'deb-patch-1', name: 'base-files', version: '12.4+deb12u15', source: 'dpkg-query', sourceCategory: 'Package Manager' }),
        makeSoftware({ id: 'sw-htop', assetId: 'deb-patch-1', name: 'htop', version: '3.2.2-2', source: 'dpkg-query', sourceCategory: 'Package Manager' }),
      ],
      updates: [kbUpdate, appUpdate],
      assetUpdates: [
        makeAssetUpdate({ id: 'au-kb', assetId: 'win-patch-1', updateId: 'upd-kb-1', status: 'Compliant', detectedVersion: 'KB5046617', verifiedAt: now }),
        makeAssetUpdate({ id: 'au-curl', assetId: 'deb-patch-1', updateId: 'upd-app-1', status: 'Compliant', detectedVersion: '7.88.1-10+deb12u8', verifiedAt: now }),
      ],
      deployments: [makeDeployment({ id: 'dep-curl-1', updateId: 'upd-app-1', status: 'Completed', successCount: 1 })],
      deploymentTargets: [makeDeploymentTarget({ id: 'dt-curl-1', deploymentId: 'dep-curl-1', assetId: 'deb-patch-1', status: 'Succeeded', progressPercent: 100, verifiedByScanAt: now })],
    });
    assert.equal(groups.length, 3);
    assert.equal(groups.find((g) => g.kbId === 'KB5046617')?.kind, 'Windows Hotfix (KB)');
    assert.equal(groups.find((g) => g.uninstallPackageName === 'curl')?.rollbackDeploymentId, 'dep-curl-1');
    assert.ok(groups.find((g) => g.uninstallPackageName === 'base-files')?.protectedReason);
    assert.equal(groups.some((g) => g.uninstallPackageName === 'htop'), false);

    // Local executor safety blocks
    assert.match((await executeLocalOsUninstall('HOST-1', 'curl; rm -rf /', 'Package Manager')).error || '', /safety validation/i);
    assert.match((await executeLocalOsUninstall('HOST-1', 'systemd', 'Package Manager')).error || '', /protected|core os/i);
    assert.match((await executeLocalOsUninstall('HOST-1', 'Node.js Runtime (Host Process)', 'Runtime')).error || '', /protected|core os/i);
    assert.match((await executeLocalOsUninstall('HOST-1', 'yarn-v1.22.22', 'On-Device')).error || '', /On-Device\/Runtime/i);
  });

  it('enforces uninstall job approval SoD, KB hotfix revert to Pending, cancellation, and missing maintenance window check', async () => {
    const db = createLiveDatabase();
    const now = new Date().toISOString();
    const admin1 = makeUser({ id: 'adm-1', email: 'a@corp.local' });
    const admin2 = makeUser({ id: 'adm-2', name: 'Bob Admin', email: 'b@corp.local', department: 'SecOps' });
    db.users = [admin1, admin2];
    db.connectors = [makeConnector({ id: 'conn-hq', tokenExpiresAt: now, lastHeartbeatAt: now, capabilities: ['Uninstall'] })];
    db.assets = [makeAsset({ id: 'srv-prod-1', hostname: 'PROD-WEB-01', assetType: 'Linux Server', environment: 'Production', criticality: 'Critical', connectorId: 'conn-hq', connectionMethod: 'SSH' })];
    db.installedSoftware = [makeSoftware({ id: 'sw-rem-1', assetId: 'srv-prod-1', name: 'telnet', vendor: 'Debian', version: '0.17-44', source: 'dpkg-query', sourceCategory: 'Package Manager' })];

    assert.throws(() => createUninstallJob(db, { packageName: 'systemd', targetAssetIds: ['srv-prod-1'], reason: 'test' }, admin1), /protected/i);
    const job = createUninstallJob(db, { packageName: 'telnet', targetAssetIds: ['srv-prod-1'], reason: 'Disable insecure telnet' }, admin1);
    assert.equal(job.status, 'Pending Approval');
    assert.equal(job.requiredApprovals, 2);
    assert.throws(() => approveUninstallJob(db, job.id, admin1), /Segregation of duties/);
    approveUninstallJob(db, job.id, admin2);
    approveUninstallJob(db, job.id, admin1);
    assert.equal(job.status, 'Queued');

    const executed = await executeUninstallJob(db, job.id, admin1);
    assert.equal(executed.status, 'Running');
    const connJob = db.jobs.find((j) => j.jobType === 'Uninstall');
    assert.ok(connJob);
    applyConnectorJobResult(db, connJob, 'Completed', 'Removed telnet');
    assert.equal(executed.status, 'Completed');
    assert.equal(executed.targets[0].verifiedRemoved, true);
    assert.equal(db.installedSoftware.length, 0);

    // Cancel flow + KB hotfix matching & AssetUpdate revert
    const winHost = makeAsset({ id: 'win-kb-1', hostname: 'WIN-KB-01', assetType: 'Windows Server', environment: 'Lab', criticality: 'Low', connectorId: 'conn-hq' });
    db.assets.push(winHost);
    db.installedSoftware = [makeSoftware({ id: 'sw-kb-5046617', assetId: winHost.id, name: 'Security Update for Microsoft Windows (KB5046617)', version: 'KB5046617', source: 'Win32_QuickFixEngineering', sourceCategory: 'On-Device' })];
    db.updates = [makeUpdate({ id: 'upd-kb-5046617', externalId: 'KB5046617', bulletinId: 'KB5046617', affectedProducts: ['Windows Server 2022'] })];
    db.assetUpdates = [makeAssetUpdate({ id: 'au-kb-5046617', assetId: winHost.id, updateId: 'upd-kb-5046617', status: 'Compliant', detectedVersion: 'KB5046617', verifiedAt: now })];
    assert.equal(doesSoftwareMatchPackage(db.installedSoftware[0], 'KB5046617'), true);
    assert.equal(doesSoftwareMatchPackage(db.installedSoftware[0], 'KB9999999'), false);

    db.users = [admin1]; // sole admin
    const kbJob = createUninstallJob(db, { packageName: 'KB5046617', targetAssetIds: [winHost.id], sourceCategory: 'On-Device', reason: 'Remove faulty hotfix' }, admin1);
    await executeUninstallJob(db, kbJob.id, admin1);
    const kbConnJob = db.jobs.find((j) => j.jobType === 'Uninstall' && j.state === 'Queued');
    assert.ok(kbConnJob);
    applyConnectorJobResult(db, kbConnJob, 'Completed', 'Uninstalled KB5046617');
    assert.equal(db.installedSoftware.length, 0);
    assert.equal(db.assetUpdates[0].status, 'Pending');
    assert.equal(db.assetUpdates[0].verifiedAt, null);
    assert.match(db.assetUpdates[0].evidence, /was uninstalled/i);

    db.updates.push({ ...db.updates[0], id: 'upd-curl', externalId: 'DSA-5999', bulletinId: 'DSA-5999', affectedProducts: ['curl'] });
    db.assetUpdates.push(makeAssetUpdate({ id: 'au-curl-revert', assetId: winHost.id, updateId: 'upd-curl', status: 'Reboot required', verifiedAt: now }));
    assert.equal(markUninstalledUpdatesPending(db, winHost.id, 'curl', now), 1);
    assert.equal(db.assetUpdates[1].status, 'Pending');

    const jobCancel = createUninstallJob(db, { packageName: 'netcat', targetAssetIds: [winHost.id], reason: 'Cleanup lab' }, admin1);
    assert.equal(cancelUninstallJob(db, jobCancel.id, admin1).status, 'Cancelled');

    // Missing maintenance window fails cleanly without misparsing overrideReason
    db.maintenanceWindows = [makeMaintenanceWindow({ id: 'mw-sunday', timezone: 'UTC' })];
    db.installedSoftware = [makeSoftware({ id: 'sw-mw-1', assetId: winHost.id, name: 'telnet' })];
    const mwJob = createUninstallJob(db, {
      packageName: 'telnet', targetAssetIds: [winHost.id], maintenanceWindowId: 'mw-sunday',
      outsideWindowOverride: true, overrideReason: 'Emergency ticket INC-9001', reason: 'Remove telnet',
    }, admin1);
    assert.equal(mwJob.overrideReason, 'Emergency ticket INC-9001');
    mwJob.outsideWindowOverride = false;
    db.maintenanceWindows = [];
    await assert.rejects(executeUninstallJob(db, mwJob.id, admin1), /Assigned maintenance window was not found/i);
  });

  it('builds Office/Inno/MSP silent commands, runs oversized PS scripts via -File without ENAMETOOLONG or temp leaks, and finishes activity on failure', async () => {
    const oarCmd = buildWindowsSilentUninstallCommand({
      uninstallString: '"C:\\Program Files\\Common Files\\Microsoft Shared\\OFFICE16\\Oarpmany.exe" /removereleaseinpatch "{90160000-0011-0000-0000-0000000FF1CE}" "{12345678-1234-1234-1234-1234567890AB}" 1033',
    });
    assert.equal(oarCmd?.kind, 'msp-patch');
    assert.equal(oarCmd?.exe, 'msiexec.exe');
    assert.equal(oarCmd?.isOfficePatch, true);
    assert.ok(oarCmd?.args.includes('/package') && oarCmd?.args.includes('/uninstall'));

    const officeChildCmd = buildWindowsSilentUninstallCommand({
      psChildName: '{90160000-0011-0000-0000-0000000FF1CE}_Office16.PROPLUSR_{8B7A6954-1234-4321-ABCD-1234567890EF}',
    });
    assert.equal(officeChildCmd?.kind, 'msp-patch');
    assert.equal(officeChildCmd?.productGuid, '{90160000-0011-0000-0000-0000000FF1CE}');
    assert.equal(officeChildCmd?.patchGuid, '{8B7A6954-1234-4321-ABCD-1234567890EF}');

    const innoCmd = buildWindowsSilentUninstallCommand({ uninstallString: '"C:\\Program Files\\MyApp\\unins000.exe"' });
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
    assert.match(psScript, /Invoke-WusaSystemTask/);
    assert.match(psScript, /SkipCACheck/);
    assert.match(psScript, /\$ca\['Port'\]=\$tPort/);
    assert.match(psScript, /\$cimWsManOptSsl/);
    assert.match(psScript, /function WinRm-Uninstall\(\$name,\$kbId\)\{\s*\$ErrorActionPreference='Stop'\s*function Short-Err/);

    const shortPrep = preparePowerShellExecution('Write-Output "ok"');
    assert.equal(shortPrep.mode, 'command');
    assert.equal(shortPrep.tempFilePath, null);

    assert.ok(psScript.length >= PS_INLINE_COMMAND_MAX_CHARS && psScript.length > 32_767);
    const prep = preparePowerShellExecution(psScript);
    assert.equal(prep.mode, 'file');
    assert.ok(prep.tempFilePath?.startsWith(os.tmpdir()));
    assert.ok(prep.args.join(' ').length < 512);
    const rawFile = fs.readFileSync(prep.tempFilePath!, 'utf8');
    assert.ok(rawFile.startsWith('\uFEFF') && rawFile.slice(1) === psScript);
    prep.cleanup();
    assert.equal(fs.existsSync(prep.tempFilePath!), false);

    const beforeTmp = new Set(fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith('patchpilot-ps-') && f.endsWith('.ps1')));
    const res = await runPowerShellPlain('powershell.exe', psScript, 3000, 1024 * 1024, undefined, JSON.stringify({ host: '127.0.0.1', packageName: '7-Zip', kbId: '' }));
    assert.notEqual(res.code, 'ENAMETOOLONG');
    const afterTmp = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith('patchpilot-ps-') && f.endsWith('.ps1') && !beforeTmp.has(f));
    assert.equal(afterTmp.length, 0);
    assert.match(formatFriendlyError('spawn ENAMETOOLONG'), /length limit/i);

    const tenantId = 'tenant-uninst-cleanup-test';
    clearActivityForTests(tenantId);
    const db = createLiveDatabase();
    db.users = [adminActor as unknown as (typeof db.users)[number]];
    db.connectors = [makeConnector({ id: 'conn-off', status: 'Offline' })];
    db.assets = [makeAsset({ id: 'rem-off-1', hostname: 'REM-OFF-01', environment: 'Lab', criticality: 'Low', connectorId: 'conn-off' })];
    const failJob = createUninstallJob(db, { packageName: '7-Zip', targetAssetIds: ['rem-off-1'], sourceCategory: 'Registry', reason: 'Cleanup' }, adminActor);
    const finished = await executeUninstallJob(db, failJob.id, adminActor, { tenantId });
    assert.equal(finished.status, 'Failed');
    const snap = getActivitySnapshot(tenantId);
    assert.equal(snap.active.length, 0);
    assert.equal(snap.recent[0]?.status, 'failed');
    clearActivityForTests(tenantId);
  });

  it('queues connector Rollback jobs, handles offline/reboot-required/selective rollbacks, blocks protected packages, and validates rollback HTTP inputs', async () => {
    const now = new Date().toISOString();
    const db = createLiveDatabase();
    db.connectors = [makeConnector({ id: 'conn-branch', name: 'Branch Connector', site: 'Branch-A', capabilities: ['Uninstall', 'Rollback'] })];
    const asset = makeAsset({ id: 'ast-win-1', hostname: 'WIN-BR-01', assetType: 'Windows Server', site: 'Branch-A', connectorId: 'conn-branch' });
    const update = makeUpdate({ id: 'upd-kb', externalId: 'KB5034441', title: '2024-01 Security Update (KB5034441)', bulletinId: 'KB5034441', affectedProducts: ['Windows Server 2022'] });
    db.assets = [asset];
    db.updates = [update];
    db.installedSoftware = [makeSoftware({ id: 'sw-kb', assetId: asset.id, name: 'Security Update for Windows (KB5034441)', version: 'KB5034441', source: 'Windows QFE', sourceCategory: 'On-Device' })];
    db.assetUpdates = [makeAssetUpdate({ id: 'au-1', assetId: asset.id, updateId: update.id, status: 'Compliant', detectedVersion: '10.0.20348.2227', verifiedAt: now })];
    db.configurationBackups = [{ id: 'bkp-001', assetId: asset.id, createdAt: now, sizeKb: 1024, checksumSha256: 'abc123def456abc123def456abc123def456abc123def456abc123def4560000', configSummary: 'Pre-patch snapshot', triggeredBy: 'Alice Admin', status: 'Verified' }];
    db.deployments = [makeDeployment({ id: 'dep-conn-rb', name: 'Branch KB5034441 Rollout', updateId: update.id, status: 'Completed', successCount: 1, rollbackPlan: 'Uninstall KB5034441 via wusa' })];
    db.deploymentTargets = [makeDeploymentTarget({ id: 'dt-1', deploymentId: 'dep-conn-rb', assetId: asset.id, status: 'Succeeded', progressPercent: 100, preBackupId: 'bkp-001', verifiedByScanAt: now })];

    const res = await executeDeploymentRollback(db, 'dep-conn-rb', adminActor, 'Regression detected', { skipPersist: true, tenantId: 'default' });
    assert.equal(res.queuedCount, 1);
    assert.equal(res.deployment.status, 'Running');
    assert.equal(res.rollbackSummary.mode, 'queued');

    const connJob = db.jobs.find((j) => j.jobType === 'Rollback' && j.connectorId === 'conn-branch' && j.state === 'Queued');
    assert.ok(connJob);
    assert.equal(connJob.rollbackPayload?.kbId, 'KB5034441');
    assert.equal(connJob.rollbackPayload?.preBackupId, 'bkp-001');
    assert.ok(connJob.idempotencyKey.startsWith('idem-rollback-dep-conn-rb-'));

    applyConnectorJobResult(db, connJob, 'Completed', 'wusa.exe /uninstall /kb:5034441: reverted KB5034441 and verified absence.');
    assert.equal(res.deployment.status, 'Rolled Back');
    assert.equal(db.deploymentTargets[0].status, 'Rolled Back');
    assert.equal(db.assetUpdates[0].status, 'Rolled back');
    assert.equal(db.installedSoftware.some((s) => s.id === 'sw-kb'), false);

    // Offline connector fails honestly -> online connector returning reboot-required sets Reboot Required
    db.connectors[0].status = 'Offline';
    db.deployments = [makeDeployment({ id: 'dep-off', updateId: update.id, status: 'Completed', successCount: 1 })];
    db.deploymentTargets = [makeDeploymentTarget({ id: 'dt-off', deploymentId: 'dep-off', assetId: asset.id, status: 'Succeeded', progressPercent: 100 })];
    const offRes = await executeDeploymentRollback(db, 'dep-off', adminActor, 'Undo update', { skipPersist: true, tenantId: 'default' });
    assert.equal(offRes.failedCount, 1);
    assert.equal(offRes.deployment.status, 'Failed');

    db.connectors[0].status = 'Online';
    const retryRes = await executeDeploymentRollback(db, 'dep-off', adminActor, 'Retry after online', { skipPersist: true, tenantId: 'default' });
    const rebootJob = db.jobs.find((j) => j.jobType === 'Rollback' && j.state === 'Queued');
    assert.ok(rebootJob);
    applyConnectorJobResult(db, rebootJob, 'Completed', 'reverted KB5034442 (reboot required to finalize removal).');
    assert.equal(db.deploymentTargets[0].status, 'Reboot Required');
    assert.equal(retryRes.deployment.status, 'Partially Completed');
    assert.equal(retryRes.deployment.rollbackSummary?.rebootRequiredCount, 1);

    // Selective rollback & protected core package guard
    const dbSel = createLiveDatabase();
    const s1 = makeAsset({ id: 'ast-1', hostname: 'APP-01' });
    const s2 = makeAsset({ id: 'ast-2', hostname: 'APP-02' });
    const updApp = makeUpdate({ id: 'upd-app', externalId: 'CVE-2026-1001', title: 'nginx security update' });
    dbSel.assets = [s1, s2];
    dbSel.updates = [updApp];
    dbSel.assetUpdates = [
      makeAssetUpdate({ id: 'au-1', assetId: s1.id, updateId: updApp.id, status: 'Compliant' }),
      makeAssetUpdate({ id: 'au-2', assetId: s2.id, updateId: updApp.id, status: 'Compliant' }),
    ];
    dbSel.deployments = [makeDeployment({ id: 'dep-sel', updateId: updApp.id, status: 'Completed', successCount: 2 })];
    dbSel.deploymentTargets = [
      makeDeploymentTarget({ id: 'dt-1', deploymentId: 'dep-sel', assetId: s1.id, status: 'Succeeded', progressPercent: 100 }),
      makeDeploymentTarget({ id: 'dt-2', deploymentId: 'dep-sel', assetId: s2.id, status: 'Succeeded', progressPercent: 100 }),
    ];
    assert.equal(rollbackDeployment(dbSel, 'dep-sel', adminActor, 'Roll back APP-01 only', { targetAssetIds: [s1.id], skipPersist: true }).deployment.status, 'Partially Completed');
    assert.equal(rollbackDeployment(dbSel, 'dep-sel', adminActor, 'Roll back APP-02 too', { targetAssetIds: [s2.id], skipPersist: true }).deployment.status, 'Rolled Back');
    const rbJobs = dbSel.jobs.filter((j) => j.jobType === 'Rollback');
    assert.equal(rbJobs.length, 2);
    assert.notEqual(rbJobs[0].idempotencyKey, rbJobs[1].idempotencyKey);

    const dbProt = createLiveDatabase();
    dbProt.assets = [makeAsset({ id: 'ast-prot', hostname: 'LIN-CORE-01', assetType: 'Linux Server', connectorId: 'direct-probe' })];
    dbProt.updates = [makeUpdate({ id: 'upd-kern', externalId: 'systemd', title: 'systemd critical update', affectedProducts: ['systemd'] })];
    dbProt.deployments = [makeDeployment({ id: 'dep-prot', updateId: 'upd-kern', status: 'Completed', successCount: 1 })];
    dbProt.deploymentTargets = [makeDeploymentTarget({ id: 'dt-prot', deploymentId: 'dep-prot', assetId: 'ast-prot', status: 'Succeeded', progressPercent: 100 })];
    const protRes = await executeDeploymentRollback(dbProt, 'dep-prot', adminActor, 'Attempt core removal', { skipPersist: true, tenantId: 'default' });
    assert.equal(protRes.failedCount, 1);
    assert.equal(protRes.rollbackSummary.targets[0].adapterUsed, 'Safety Guard');

    // HTTP POST /api/deployments/:id/rollback API checks
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-rb-api-'));
    const prevDataDir = process.env.PATCHPILOT_DATA_DIR;
    const prevSqlite = process.env.PATCHPILOT_SQLITE_FILE;
    const prevReqAuth = process.env.PATCHPILOT_REQUIRE_AUTH;
    process.env.PATCHPILOT_DATA_DIR = tmpDir;
    process.env.PATCHPILOT_SQLITE_FILE = path.join(tmpDir, 'test.sqlite');
    process.env.PATCHPILOT_REQUIRE_AUTH = '0';

    const { DEFAULT_TENANT_ID, getTenantDatabase, persistTenantDatabase, getPlatformState } = await import('../server/storage/index.ts');
    const p = getPlatformState();
    const tenantId = p.tenants[0]?.id || DEFAULT_TENANT_ID;
    const apiDb = getTenantDatabase(tenantId);
    const depId = `dep-api-${crypto.randomUUID().slice(0, 6)}`;
    const upd = makeUpdate({ id: 'upd-api-rb', externalId: 'KB5099999', title: 'KB5099999' });
    const ast = makeAsset({ id: 'ast-api-rb', hostname: 'REM-HOST-01', connectorId: 'direct-probe' });
    apiDb.updates.push(upd);
    apiDb.assets.push(ast);
    apiDb.deployments.push(makeDeployment({ id: depId, updateId: upd.id, status: 'Completed', successCount: 1 }));
    apiDb.deploymentTargets.push(makeDeploymentTarget({ id: `dt-${depId}`, deploymentId: depId, assetId: ast.id, status: 'Succeeded', progressPercent: 100 }));
    persistTenantDatabase(tenantId);

    const express = await import('express');
    const { createDeploymentsRouter } = await import('../server/routes/deployments/index.ts');
    const app = (express.default || express)();
    app.use(express.json());
    app.use('/api', createDeploymentsRouter());
    const server = app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve, reject) => { server.once('listening', () => resolve()); server.once('error', reject); });
    const address = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${address.port}`;

    try {

      assert.equal((await fetch(`${baseUrl}/api/deployments/${depId}/rollback`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ credentialRefId: 'cred-does-not-exist' }) })).status, 400);
      assert.equal((await fetch(`${baseUrl}/api/deployments/${depId}/rollback`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ targetAssetIds: [] }) })).status, 400);

      const okRes = await fetch(`${baseUrl}/api/deployments/${depId}/rollback`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ reason: 'Manual revert confirmed', recordOnly: true }) });
      assert.equal(okRes.status, 200);
      const body = (await okRes.json()) as { deployment: { status: string }; rolledBackCount: number; rollbackSummary: { mode: string; overallStatus: string } };
      assert.equal(body.deployment.status, 'Rolled Back');
      assert.equal(body.rolledBackCount, 1);
      assert.equal(body.rollbackSummary.mode, 'record-only');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      closeSqlite();
      if (prevDataDir === undefined) delete process.env.PATCHPILOT_DATA_DIR;
      else process.env.PATCHPILOT_DATA_DIR = prevDataDir;
      if (prevSqlite === undefined) delete process.env.PATCHPILOT_SQLITE_FILE;
      else process.env.PATCHPILOT_SQLITE_FILE = prevSqlite;
      if (prevReqAuth === undefined) delete process.env.PATCHPILOT_REQUIRE_AUTH;
      else process.env.PATCHPILOT_REQUIRE_AUTH = prevReqAuth;
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
