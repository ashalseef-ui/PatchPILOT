import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { applyConnectorJobResult, evaluateDeploymentReadiness, rollbackDeployment, runDeploymentExecution } from '../server/engine/index.ts';
import {
  appendRemotePcLog,
  assertSufficientDiskSpace,
  collectRequiredPatchesToRepo,
  findVerifiedStagedPatchForUpdate,
  getPatchRepoHealth,
  getRemotePcLogFolderName,
  getRequiredPatchManifest,
  getUpdateFolderRelativePath,
  isPathWithinDir,
  preflightPatchDownload,
  replaceFileSafe,
  resolvePatchRepoDir,
  resolveSafeRepoRelativeFile,
  scanLocalPatchRepository,
  stagePatchBuffer,
  validateAndConfigurePatchRepoPath,
  verifyPatchDownloadPreflight,
} from '../server/patch-repo/index.ts';
import { syncPendingUpdatesToCatalog } from '../server/feeds/assessor.ts';
import { normalizeRawWindowsPendingUpdates } from '../server/remote-scan/windowsPending.ts';
import { deleteQuarantinedPatchFile, quarantinePatchFile } from '../server/patch-repo/manifest.ts';
import { walkRepoFiles } from '../server/patch-repo/paths.ts';
import {
  extractKbNumber,
  getDriverCatalogQueries,
  isAllowedMicrosoftDownloadHost,
  isLinuxOnlyUpdate,
  parseCatalogDownloadUrls,
  parseCatalogSearchResults,
  resolveAndDownloadFromMsCatalog,
  streamHttpsDownloadToDisk,
} from '../server/patch-repo/windowsDownloader.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { buildInstallSequencePlan } from '../shared/installSequence.ts';
import {
  findMatchingStagedPatch,
  formatByteSize,
  isLargePatchBytes,
  parseCatalogSizeTextToBytes,
  resolvePatchSizeBytes,
  sanitizeWuaDownloadSizeBytes,
} from '../shared/patchRepoUtils.ts';
import {
  makeAsset,
  makeAssetUpdate,
  makeConnector,
  makeDeployment,
  makeDeploymentTarget,
  makeHardware,
  makeUpdate,
} from './helpers/testFixtures.ts';

describe('Patch Repository, Windows Downloads & Install Sequence', () => {
  it('blocks unsafe system paths, enforces dir containment, validates repo health, and replaces files safely', () => {
    for (const unsafe of ['/', '/var', '/etc/cron.d', '/bin/sub', '/proc/1', '/sys/fs', '/dev/null', '/tmp/bad\0path']) {
      assert.throws(() => resolvePatchRepoDir(unsafe), `Expected unsafe path to throw: ${unsafe}`);
    }
    assert.equal(resolvePatchRepoDir('./patch-repository'), path.resolve(process.cwd(), './patch-repository'));
    assert.equal(resolvePatchRepoDir('/srv/patches'), '/srv/patches');
    assert.equal(resolvePatchRepoDir('/var/lib/patchpilot-repo'), '/var/lib/patchpilot-repo');

    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-repo-safe-'));
    try {
      const targetDir = path.join(tmpBase, 'nested', 'central-repo');
      const db = createLiveDatabase();
      const configured = validateAndConfigurePatchRepoPath(db, `  ${targetDir}  `);
      assert.equal(configured.repoPath, targetDir);
      assert.equal(db.settings.localPatchRepoPath, targetDir);
      assert.equal(configured.health.writable, true);

      const payload = Buffer.from('fake-deb-binary-content');
      stagePatchBuffer(db, 'curl_8.5.0-2ubuntu10_amd64.deb', payload, null, 'Uploaded');
      const healthAfter = getPatchRepoHealth(targetDir);
      assert.deepEqual({ files: healthAfter.fileCount, bytes: healthAfter.totalBytes, writable: healthAfter.writable }, { files: 1, bytes: payload.byteLength, writable: true });
      assert.equal(getPatchRepoHealth('/etc/patch-repo').writable, false);

      assert.equal(isPathWithinDir(targetDir, path.join(targetDir, 'sub', 'patch.msu')), true);
      assert.equal(isPathWithinDir(targetDir, path.join(tmpBase, 'nested', 'central-repo-evil', 'patch.msu')), false);
      assert.equal(isPathWithinDir(targetDir, path.join(targetDir, '..', 'outside.msu')), false);
      assert.equal(isPathWithinDir(targetDir, targetDir), false);
      assert.equal(isPathWithinDir(targetDir, targetDir, true), true);

      const src = path.join(targetDir, 'incoming.tmp');
      const dest = path.join(targetDir, 'target.msu');
      fs.writeFileSync(dest, Buffer.from('old'));
      fs.writeFileSync(src, Buffer.from('new'));
      replaceFileSafe(src, dest);
      assert.equal(fs.existsSync(src), false);
      assert.equal(fs.readFileSync(dest, 'utf8'), 'new');
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('enforces requireCentralRepoOnly/SHA-256 readiness, organizes per-update shared folders, blocks traversal, and disambiguates revisions', async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-repo-gate-'));
    try {
      const nowIso = new Date().toISOString();
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpBase;
      db.settings.requireCentralRepoOnly = true;
      db.settings.requireStagedPackageChecksum = true;
      db.settings.patchRepoMode = 'shared';
      db.settings.organizeByUpdateFolders = true;
      db.settings.preferLocalPatchRepo = true;

      const winAsset = makeAsset({ id: 'a-rev-1', hostname: 'WS-REV-01', connectorId: 'conn-hq', lastCheckInAt: nowIso, lastScanAt: nowIso });
      const rev1 = makeUpdate({ id: 'u-kb-r1', externalId: 'KB5049999', bulletinId: 'KB5049999', sourceUpdateId: 'aaaa1111-bbbb-2222-cccc-333333333333', revisionNumber: 201, downloadSizeMb: 700, releaseDate: nowIso });
      const rev2 = makeUpdate({ ...rev1, id: 'u-kb-r2', revisionNumber: 202, downloadSizeMb: 710 });
      const appUpd = makeUpdate({ id: 'u-7zip', externalId: 'CVE-2026-7ZIP', updateType: 'Application Update', affectedProducts: ['7-Zip'], targetVersion: '24.09', releaseDate: nowIso });

      db.assets = [winAsset];
      db.connectors = [makeConnector({ id: 'conn-hq', status: 'Online', lastHeartbeatAt: nowIso, tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString() })];
      db.updates = [rev1, rev2, appUpd];
      db.assetUpdates = [
        makeAssetUpdate({ id: 'au-r1', assetId: winAsset.id, updateId: rev1.id, status: 'Pending', assessedAt: nowIso, updatedAt: nowIso }),
        makeAssetUpdate({ id: 'au-r2', assetId: winAsset.id, updateId: rev2.id, assessedAt: nowIso, updatedAt: nowIso }),
        makeAssetUpdate({ id: 'au-app', assetId: winAsset.id, updateId: appUpd.id, assessedAt: nowIso, updatedAt: nowIso }),
      ];

      // Missing artifact blocks readiness; staging allows; tampering blocks; rollback clears verifiedAt; Not assessed gates out
      assert.equal(evaluateDeploymentReadiness(db, rev1.id).blocked, true);
      const staged = stagePatchBuffer(db, 'windows11-kb5049999-r201.msu', Buffer.from('rev201-bytes'), rev1.id, 'MS Update Catalog');
      assert.equal(staged.folderName, 'OS_Patches/KB5049999');
      assert.equal(evaluateDeploymentReadiness(db, rev1.id).blocked, false);

      fs.writeFileSync(path.join(tmpBase, staged.relativePath!), Buffer.from('tampered'));
      assert.equal(evaluateDeploymentReadiness(db, rev1.id).blocked, true);
      stagePatchBuffer(db, 'windows11-kb5049999-r201.msu', Buffer.from('rev201-bytes'), rev1.id, 'MS Update Catalog');

      const manifest = getRequiredPatchManifest(db);
      assert.ok(manifest.find((m) => m.updateId === rev1.id)?.stagedFile);
      assert.equal(manifest.find((m) => m.updateId === rev2.id)?.stagedFile, null);

      const collectRes = await collectRequiredPatchesToRepo(db, [rev1.id, appUpd.id], undefined, { skipNetworkLookups: true });
      assert.equal(collectRes.alreadyStagedCount, 1);
      assert.equal(collectRes.createdFoldersCount, 1);
      const appFolder = path.join(tmpBase, 'Application_Updates', 'CVE-2026-7ZIP');
      assert.equal(fs.existsSync(path.join(appFolder, 'README_PATCH_INFO.txt')), true);
      fs.writeFileSync(path.join(appFolder, 'installer-x64.msi'), Buffer.from('7zip-msi'));
      const scanRes = scanLocalPatchRepository(db);
      assert.equal(scanRes.scannedCount, 2);
      assert.equal(findVerifiedStagedPatchForUpdate(db, appUpd.id)?.record.relativePath, 'Application_Updates/CVE-2026-7ZIP/installer-x64.msi');

      // Traversal confinement on relative path resolution
      assert.equal(resolveSafeRepoRelativeFile(tmpBase, 'Application_Updates/CVE-2026-7ZIP/installer-x64.msi'), path.join(appFolder, 'installer-x64.msi'));
      for (const badRel of ['../outside.exe', '/etc/passwd', 'OS_Patches/../../secret']) {
        assert.throws(() => resolveSafeRepoRelativeFile(tmpBase, badRel));
      }

      // Connector dispatch includes full relativePath + Rollback clears verifiedAt + Not assessed excluded
      db.deployments = [makeDeployment({ id: 'dep-rel', updateId: rev1.id, outsideWindowOverride: true, createdAt: nowIso })];
      db.deploymentTargets = [makeDeploymentTarget({ id: 'dt-rel', deploymentId: 'dep-rel', assetId: winAsset.id })];
      await runDeploymentExecution(db, 'dep-rel', { id: 'u-admin', name: 'Admin', role: 'Administrator' }, { skipPersist: true });
      const depJob = db.jobs.find((j) => j.deploymentId === 'dep-rel');
      assert.equal(depJob?.stagedPatch?.downloadPath, '/api/patch-repo/files/OS_Patches/KB5049999/windows11-kb5049999-r201.msu');

      applyConnectorJobResult(db, depJob!, 'Completed', 'Installed KB5049999');
      rollbackDeployment(db, 'dep-rel', { id: 'u-1', name: 'Admin', role: 'Administrator' }, 'Revert', { skipPersist: true });
      assert.equal(db.assetUpdates[0].status, 'Rolled back');
      assert.equal(db.assetUpdates[0].verifiedAt, null);

      db.settings.requireCentralRepoOnly = false;
      db.assetUpdates[0].status = 'Not assessed';
      assert.equal(evaluateDeploymentReadiness(db, rev1.id).eligibleAssetCount, 0);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('pre-checks existing files on disk before network lookup, emits progress, resolves patch sizes, and quarantines corrupted downloads', async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-precheck-quar-'));
    try {
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpBase;
      db.settings.organizeByUpdateFolders = true;
      const nowIso = new Date().toISOString();
      const existingOsUpd = makeUpdate({ id: 'u-pre-os', externalId: 'KB5048100', bulletinId: 'KB5048100', downloadSizeMb: 250, releaseDate: nowIso });
      const pendingDrv = makeUpdate({ id: 'u-pre-drv', externalId: 'DRV-9001', updateType: 'Driver', title: 'Intel Ethernet Driver', downloadSizeMb: 18, releaseDate: nowIso });
      db.assets = [makeAsset({ id: 'a-pre', hostname: 'WIN-PRE-01' })];
      db.updates = [existingOsUpd, pendingDrv];
      db.assetUpdates = [
        makeAssetUpdate({ id: 'au-po', assetId: 'a-pre', updateId: existingOsUpd.id }),
        makeAssetUpdate({ id: 'au-pd', assetId: 'a-pre', updateId: pendingDrv.id }),
      ];

      const osDir = path.join(tmpBase, getUpdateFolderRelativePath(existingOsUpd));
      fs.mkdirSync(osDir, { recursive: true });
      fs.writeFileSync(path.join(osDir, 'windows11-kb5048100-x64.msu'), Buffer.from('existing-msu'));

      const queries: string[] = [];
      const events: Array<{ phase: string; skippedExisting?: boolean; current: number; total: number }> = [];
      const res = await collectRequiredPatchesToRepo(db, [existingOsUpd.id, pendingDrv.id], undefined, {
        onProgress: (ev) => events.push({ phase: ev.phase, skippedExisting: ev.skippedExisting, current: ev.current, total: ev.total }),
        msCatalogDownloader: async (q) => { queries.push(q); return { ok: false, query: q, reason: 'skip' }; },
      });
      assert.equal(res.alreadyStagedCount, 1);
      assert.equal(events.some((e) => e.phase === 'checking' && e.skippedExisting), true);
      assert.equal(events[events.length - 1]?.phase, 'done');
      assert.equal(queries.some((q) => q.includes('KB5048100')), false);

      const matched = findMatchingStagedPatch(db.stagedPatches ?? [], existingOsUpd)!;
      assert.equal(resolvePatchSizeBytes({ stagedFile: matched, catalogUpdate: existingOsUpd }), matched.sizeBytes);
      assert.equal(resolvePatchSizeBytes({ maxDownloadSizeBytes: 700 * 1024 * 1024, catalogUpdate: existingOsUpd }), 700 * 1024 * 1024);
      assert.equal(formatByteSize(0), '—');
      assert.equal(formatByteSize(700 * 1024 * 1024), '700.00 MB');

      // Quarantine bad file outside walkRepoFiles and delete cleanly
      const badFile = path.join(tmpBase, 'bad-update.msu');
      fs.writeFileSync(badFile, 'corrupted-bytes');
      const entry = quarantinePatchFile(db, tmpBase, badFile, {
        updateId: 'upd-q-1', externalId: 'KB5040001', filename: 'bad-update.msu', expectedSha256: 'aaaa', actualSha256: 'bbbb', reason: 'SHA-256 mismatch', attempts: 3, terminalFailure: true,
      });
      assert.equal(fs.existsSync(badFile), false);
      assert.ok(entry.quarantinePath.startsWith('quarantine/'));
      assert.equal(walkRepoFiles(tmpBase).some((f) => f.relativePath.includes('bad-update')), false);
      assert.ok(deleteQuarantinedPatchFile(db, entry.id));
      assert.equal((db.quarantinedPatches ?? []).length, 0);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('skips Linux-only updates, allowlists Microsoft CDNs, unescapes ASP.NET catalog links, ranks candidates, and collects Windows patches', async () => {
    const linuxPkg = makeUpdate({ id: 'u-lnx', externalId: 'USN-7001-1', title: 'Ubuntu OpenSSL', vendor: 'Canonical', source: 'OS Package Repo', affectedProducts: ['Ubuntu 24.04'] });
    const winKb = makeUpdate({ id: 'u-kb', externalId: 'KB5044284', bulletinId: 'KB5044284', title: '2026-10 Cumulative (KB5044284)', affectedProducts: ['Windows 11 24H2'] });
    const drv = makeUpdate({ id: 'u-drv', externalId: 'DRV-I219', updateType: 'Driver', vendor: 'Intel', title: 'Intel Ethernet Driver', affectedProducts: ['Intel(R) Ethernet Connection I219-LM'] });
    const fw = makeUpdate({ id: 'u-fw', externalId: 'DELL-BIOS-1.20', updateType: 'Firmware', vendor: 'Dell', title: 'Latitude 5440 BIOS', downloadUrl: 'https://downloads.dell.com/bios/Latitude5440_1.20.exe' });
    const app = makeUpdate({ id: 'u-app', externalId: '7ZIP-24.09', updateType: 'Application Update', vendor: '7-Zip', title: '7-Zip 24.09', affectedProducts: ['7-Zip'] });

    assert.equal(isLinuxOnlyUpdate(linuxPkg), true);
    assert.equal(isLinuxOnlyUpdate(winKb), false);
    assert.equal(isLinuxOnlyUpdate(drv), false);
    assert.equal(isLinuxOnlyUpdate(fw), false);
    assert.equal(isLinuxOnlyUpdate({ ...linuxPkg, downloadUrl: 'https://vendor.example.com/pkg.msi' }), false);
    assert.equal(extractKbNumber(winKb), 'KB5044284');

    assert.equal(isAllowedMicrosoftDownloadHost('catalog.sf.dl.delivery.mp.microsoft.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('evil-microsoft.com'), false);

    // Unescaping ASP.NET DownloadDialog JS URLs + prefers .msu before .cab
    const dialogHtml = `
      downloadInformation[0].files[0].url = 'https:\\/\\/catalog.s.download.windowsupdate.com\\/c\\/setup.cab';
      downloadInformation[0].files[1].url = 'https:\\u002f\\u002fcatalog.s.download.windowsupdate.com\\u002fd\\u002fkb5051987-x64.msu?t\\u003d123\\u0026amp;sig=xyz';
      downloadInformation[0].files[2].url = 'https://attacker.example/fake.msu';
    `;
    const urls = parseCatalogDownloadUrls(dialogHtml);
    assert.equal(urls.length, 2);
    assert.equal(urls[0].includes('.msu'), true);
    assert.equal(urls[1].endsWith('.cab'), true);

    // Search scoring + fallback through catalog candidates
    const winAsset = makeAsset({
      id: 'w1', hostname: 'W11-01', osOrFirmwareVersion: 'Windows 11 24H2 x64',
      hardware: makeHardware({ architecture: 'x64', osName: 'Windows 11 Pro', drivers: [{ deviceName: 'Intel(R) Ethernet Connection I219-LM', provider: 'Intel', driverVersion: '12.19.1.37', driverDate: '2025-11-12', deviceClass: 'Net', hardwareId: 'PCI\\VEN_8086&DEV_0D4E' }] }),
    });
    const searchHtml = `<table>
      <tr id="11111111-1111-1111-1111-111111111111_R0"><td></td><td>2026-10 Cumulative Update for Windows 11 Version 24H2 for ARM64-based Systems (KB5044284)</td><td>Windows 11</td><td>Security Updates</td><td>10/8/2026</td><td>410 MB</td></tr>
      <tr id="22222222-2222-2222-2222-222222222222_R1"><td></td><td>2026-10 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5044284)</td><td>Windows 11</td><td>Security Updates</td><td>10/8/2026</td><td>450 MB</td></tr>
    </table>`;
    assert.equal(parseCatalogSearchResults(searchHtml, 'KB5044284', [winAsset])[0]?.uid, '22222222-2222-2222-2222-222222222222');
    assert.deepEqual(getDriverCatalogQueries(drv, [winAsset]), ['PCI\\VEN_8086&DEV_0D4E', 'Intel(R) Ethernet Connection I219-LM']);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-win-collect-'));
    const directDlDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-win-direct-'));
    try {
      let attempt = 0;
      const fallback = await resolveAndDownloadFromMsCatalog('KB5044284', directDlDir, [winAsset], {
        fetchFn: async (u) => {
          if (u.includes('Search.aspx')) return { status: 200, headers: {}, body: Buffer.from(searchHtml, 'utf8') };
          attempt++;
          return { status: 200, headers: {}, body: Buffer.from(attempt === 1 ? '<html>empty</html>' : dialogHtml, 'utf8') };
        },
        streamDownloadFn: async (u, dir) => {
          const fp = path.join(dir, 'kb5044284-x64.msu');
          fs.writeFileSync(fp, 'msu');
          return { finalUrl: u, filename: 'kb5044284-x64.msu', filePath: fp, sizeBytes: 3, sha256: 'abc', contentType: 'application/octet-stream' };
        },
      });
      assert.equal(fallback.ok, true);
      assert.equal(attempt, 2);

      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpDir;
      db.settings.organizeByUpdateFolders = true;
      db.assets = [winAsset];
      db.updates = [winKb, drv, fw, app, linuxPkg];
      db.assetUpdates = db.updates.map((u, idx) => makeAssetUpdate({ id: `au-${idx}`, assetId: winAsset.id, updateId: u.id, targetVersion: u.targetVersion }));
      const writeFake = (dir: string, name: string, body: string) => {
        const filePath = path.join(dir, name);
        fs.writeFileSync(filePath, body);
        return { filename: name, filePath, sizeBytes: Buffer.byteLength(body), sha256: crypto.createHash('sha256').update(body).digest('hex'), contentType: 'application/octet-stream' };
      };
      const collected = await collectRequiredPatchesToRepo(db, undefined, undefined, {
        msCatalogDownloader: async (q, dir) => {
          const fn = q.startsWith('KB') ? 'kb5044284.msu' : 'i219.cab';
          return { ok: true, query: q, matchedTitle: q, downloaded: { ...writeFake(dir, fn, q), finalUrl: `https://download.windowsupdate.com/${fn}` } };
        },
        urlDownloader: async (u, dir) => ({ ...writeFake(dir, 'Latitude5440_1.20.exe', u), finalUrl: u }),
        wingetDownloader: async (_u, dir) => ({ ok: true, ...writeFake(dir, '7z2409-x64.msi', 'winget') }),
      });
      assert.equal(collected.downloadedCount, 4);
      assert.deepEqual(collected.skippedLinuxIds, ['USN-7001-1']);
      const stagedMap = new Map((db.stagedPatches ?? []).map((s) => [s.externalId, s]));
      assert.equal(stagedMap.get('KB5044284')?.sourceType, 'MS Update Catalog');
      assert.equal(stagedMap.get('DELL-BIOS-1.20')?.sourceType, 'HTTPS Fetch');
      assert.equal(stagedMap.get('7ZIP-24.09')?.sourceType, 'Winget Collect');
      assert.equal(stagedMap.has('USN-7001-1'), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      fs.rmSync(directDlDir, { recursive: true, force: true });
    }
  });

  it('guards downloads against insufficient disk space in preflight, collector, and HTTPS stream', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-disk-guard-'));
    try {
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpDir;
      const winAsset = makeAsset({ id: 'a-disk', hostname: 'WIN-01' });
      const bigKb = makeUpdate({ id: 'u-big', externalId: 'KB5050001', bulletinId: 'KB5050001', downloadSizeMb: 450 });
      db.assets = [winAsset];
      db.updates = [bigKb];
      db.assetUpdates = [makeAssetUpdate({ id: 'au-big', assetId: winAsset.id, updateId: bigKb.id })];

      const lowPre = preflightPatchDownload(db, { updateIds: [bigKb.id] }, undefined, { getFreeBytes: () => 100 * 1024 * 1024 });
      assert.equal(lowPre.sufficientSpace, false);
      assert.match(lowPre.warning || '', /Not enough free disk space/i);

      const okPre = preflightPatchDownload(db, { updateIds: [bigKb.id] }, undefined, { getFreeBytes: () => 2 * 1024 * 1024 * 1024 });
      assert.equal(okPre.sufficientSpace, true);

      assert.throws(() => assertSufficientDiskSpace(tmpDir, 200 * 1024 * 1024, 'KB5050001', () => 50 * 1024 * 1024), /Insufficient disk space/);
      await assert.rejects(() => collectRequiredPatchesToRepo(db, [bigKb.id], undefined, { getFreeBytes: () => 20 * 1024 * 1024 }), /Insufficient disk space/);
      await assert.rejects(() => streamHttpsDownloadToDisk('https://download.windowsupdate.com/kb5050001.msu', tmpDir, { estimatedBytes: 100 * 1024 * 1024, getFreeBytes: () => 10 * 1024 * 1024 }), /Insufficient disk space/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('plans phased Windows install sequence, hides superseded KBs, auto-adds prerequisites in Urgent mode, and scopes endpoints', () => {
    const winClient = makeAsset({ id: 'ws-1', hostname: 'PC-FIN-01', assetType: 'Windows Desktop', osOrFirmwareVersion: 'Windows 11 Pro 24H2' });
    const winServer = makeAsset({ id: 'srv-1', hostname: 'SRV-SQL-01', assetType: 'Windows Server', osOrFirmwareVersion: 'Windows Server 2022', criticality: 'Critical' });

    const ssu = makeUpdate({ id: 'u-ssu', externalId: 'KB5040001-SSU', title: 'Servicing Stack Update for Windows 11 24H2', severity: 'Moderate', cvssScore: 5.0 });
    const fw = makeUpdate({ id: 'u-fw', externalId: 'DELL-BIOS-1.20', title: 'Dell Latitude BIOS 1.20', updateType: 'Firmware', vendor: 'Dell', category: 'Firmware', rebootRequired: true, serviceDisruption: true });
    const drv = makeUpdate({ id: 'u-drv', externalId: 'INTEL-NIC-12.20', title: 'Intel I219-LM Ethernet Driver', updateType: 'Driver', vendor: 'Intel', category: 'Driver', severity: 'Moderate', cvssScore: 4.5 });
    const oldKb = makeUpdate({ id: 'u-kb-old', externalId: 'KB5041111', title: '2026-08 Cumulative Update for Windows 11 24H2', supersededBy: 'KB5044284', rebootRequired: true });
    const newKb = makeUpdate({ id: 'u-kb-new', externalId: 'KB5044284', title: '2026-10 Cumulative Update for Windows 11 24H2', severity: 'Critical', cvssScore: 9.1, knownExploited: true, knownRansomwareCampaign: true, prerequisites: ['KB5040001-SSU'], rebootRequired: true });
    const app = makeUpdate({ id: 'u-app', externalId: 'CHROME-131', title: 'Google Chrome 131 Security Update', updateType: 'Application Update', vendor: 'Google', severity: 'Important', cvssScore: 7.5 });

    const allUpdates = [ssu, fw, drv, oldKb, newKb, app];
    const pairs = [...allUpdates.map((u) => makeAssetUpdate({ id: `${winClient.id}-${u.id}`, assetId: winClient.id, updateId: u.id })), makeAssetUpdate({ id: `${winServer.id}-${newKb.id}`, assetId: winServer.id, updateId: newKb.id })];

    const fullPlan = buildInstallSequencePlan({ assets: [winClient, winServer], updates: allUpdates, assetUpdates: pairs, stagedPatches: [], mode: 'all', hideSuperseded: true, includePrerequisites: true });
    assert.equal(fullPlan.summary.supersededHiddenCount, 1);
    assert.deepEqual(fullPlan.steps.map((s) => s.update.externalId), ['KB5040001-SSU', 'DELL-BIOS-1.20', 'INTEL-NIC-12.20', 'KB5044284', 'CHROME-131']);
    assert.equal(fullPlan.summary.rebootCheckpoints >= 2, true);
    assert.equal(fullPlan.steps[0].prerequisiteFor.includes('KB5044284'), true);

    const urgentPlan = buildInstallSequencePlan({ assets: [winClient, winServer], updates: allUpdates, assetUpdates: pairs, stagedPatches: [], mode: 'urgent', includePrerequisites: true });
    assert.deepEqual(urgentPlan.steps.map((s) => s.update.externalId), ['KB5040001-SSU', 'KB5044284']);
    assert.equal(urgentPlan.steps[0].includedAsPrerequisite, true);

    const riskyIds = buildInstallSequencePlan({ assets: [winClient, winServer], updates: allUpdates, assetUpdates: pairs, stagedPatches: [], mode: 'risky', includePrerequisites: false, hideSuperseded: true }).steps.map((s) => s.update.externalId);
    assert.equal(riskyIds.includes('DELL-BIOS-1.20'), true);
    assert.equal(riskyIds.includes('CHROME-131'), false);

    const srvPlan = buildInstallSequencePlan({ assets: [winClient, winServer], updates: allUpdates, assetUpdates: pairs, stagedPatches: [], scope: 'windows_servers', mode: 'all' });
    assert.deepEqual(srvPlan.steps.map((s) => s.update.externalId), ['KB5044284']);
    assert.equal(srvPlan.summary.serverTargetCount, 1);
  });

  it('stores secret-redacted remote PC logs under local repo logs/<PC_FOLDER>/ and excludes logs from patch scans', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-remote-logs-'));
    try {
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpDir;
      const pc = makeAsset({ id: 'a-mis', hostname: 'MIS-041', ipAddresses: ['10.20.30.41'] });
      const tricky = makeAsset({ id: 'a-tricky', hostname: '../CON..', ipAddresses: ['10.20.30.99'] });

      assert.equal(getRemotePcLogFolderName(pc), 'MIS-041');
      assert.equal(getRemotePcLogFolderName({ id: 'a-con', hostname: 'CON', ipAddresses: [] }), '_CON');
      assert.equal(getRemotePcLogFolderName(tricky).includes('..'), false);
      assert.equal(getRemotePcLogFolderName(tricky).includes('/'), false);

      const logFile = appendRemotePcLog({
        db,
        asset: pc,
        category: 'deploy',
        status: 'ERROR',
        transport: 'WinRM',
        command: 'msiexec.exe /i agent.msi SITE_TOKEN=supersecret123 /qn',
        summary: 'Failed auth with password=MySecretPass! Authorization: Bearer abcdefghijklmnop',
        details: ['[INFO] Checking prereqs'],
        error: 'Access denied',
        timestamp: '2026-12-26T09:30:00.000Z',
      });
      assert.ok(logFile);
      assert.equal(logFile, path.join(tmpDir, 'logs', 'MIS-041', '2026-12-26.log'));

      const content = fs.readFileSync(logFile, 'utf8');
      assert.match(content, /\[2026-12-26T09:30:00\.000Z\] \[ERROR\] \[DEPLOY\] MIS-041 \(10\.20\.30\.41\)/);
      assert.match(content, /SITE_TOKEN=\[REDACTED\]/);
      assert.match(content, /password=\[REDACTED\]/);
      assert.match(content, /Authorization: Bearer \[REDACTED\]/);
      assert.equal(content.includes('supersecret123'), false);
      assert.equal(content.includes('MySecretPass!'), false);

      assert.equal(walkRepoFiles(tmpDir).length, 0);
      assert.equal(getPatchRepoHealth(tmpDir).fileCount, 0);
      assert.equal(scanLocalPatchRepository(db).scannedCount, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('sanitizes inflated WUA cumulative sizes (>1 GB), alerts on verified >1 GB packages, verifies catalog/HEAD sizes, and returns all preflight packages unfiltered', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-size-verify-'));
    try {
      const gb = 1024 * 1024 * 1024;
      const bogus112Gb = 112 * gb;

      // Helper sanity checks (strict 1 GB threshold)
      assert.equal(sanitizeWuaDownloadSizeBytes(bogus112Gb), null);
      assert.equal(sanitizeWuaDownloadSizeBytes(1.5 * gb), null);
      assert.equal(sanitizeWuaDownloadSizeBytes(720 * 1024 * 1024), 720 * 1024 * 1024);
      assert.equal(isLargePatchBytes(1.1 * gb), true);
      assert.equal(isLargePatchBytes(720 * 1024 * 1024), false);
      assert.equal(parseCatalogSizeTextToBytes('684.5 MB'), Math.round(684.5 * 1024 * 1024));
      assert.equal(parseCatalogSizeTextToBytes('1.5 GB'), Math.round(1.5 * gb));

      // WUA normalization prefers plausible MinDownloadSize over inflated 112 GB MaxDownloadSize
      const normalized = normalizeRawWindowsPendingUpdates([
        {
          title: '2025-10 Cumulative Update for Windows 10 Version 22H2 for x64-based Systems (KB5066791)',
          updateId: '99999999-1111-2222-3333-444444444444',
          revisionNumber: 1,
          maxDownloadSizeBytes: bogus112Gb,
          minDownloadSizeBytes: 680 * 1024 * 1024,
          kbIds: ['5066791'],
          categories: ['Security Updates'],
          rebootRequired: true,
        },
      ]);
      assert.equal(normalized[0]?.maxDownloadSizeBytes, 680 * 1024 * 1024);

      // resolvePatchSizeBytes ignores unverified >1 GB estimates but keeps verified HTTP/staged sizes
      assert.equal(resolvePatchSizeBytes({ maxDownloadSizeBytes: bogus112Gb }), 0);
      assert.equal(resolvePatchSizeBytes({ maxDownloadSizeBytes: 1.5 * gb }), 0);
      assert.equal(resolvePatchSizeBytes({ verifiedSizeBytes: 1.5 * gb }), Math.round(1.5 * gb));

      // Existing bloated DB record (KB5066791 stored at 112 GB) & unverified >1 GB entry flagged in preflight
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpDir;
      const winAsset = makeAsset({ id: 'a-kb', hostname: 'WIN10-01', osOrFirmwareVersion: 'Windows 10 22H2 x64' });
      const kbBloated = makeUpdate({
        id: 'u-kb5066791',
        externalId: 'KB5066791',
        bulletinId: 'KB5066791',
        title: '2025-10 Cumulative Update for Windows 10 Version 22H2 for x64-based Systems (KB5066791)',
        downloadSizeMb: 112 * 1024,
      });
      const bigVendor = makeUpdate({
        id: 'u-big-fw',
        externalId: 'FW-BIG-1.5GB',
        title: 'Large Vendor Firmware Bundle',
        updateType: 'Firmware',
        downloadSizeMb: 1536, // 1.5 GB
        downloadUrl: 'https://downloads.dell.com/fw/big.exe',
      });
      const stagedKb = makeUpdate({
        id: 'u-staged',
        externalId: 'KB5049000',
        bulletinId: 'KB5049000',
        downloadSizeMb: 120,
      });
      const linuxUpd = makeUpdate({
        id: 'u-lnx-only',
        externalId: 'USN-9000-1',
        title: 'Ubuntu Kernel Update',
        vendor: 'Canonical',
        source: 'OS Package Repo',
        affectedProducts: ['Ubuntu 24.04'],
      });
      const extraKbs = Array.from({ length: 5 }, (_, idx) =>
        makeUpdate({
          id: `u-extra-${idx}`,
          externalId: `KB505100${idx}`,
          bulletinId: `KB505100${idx}`,
          downloadSizeMb: 45 + idx,
        })
      );

      db.assets = [winAsset];
      db.updates = [kbBloated, bigVendor, stagedKb, linuxUpd, ...extraKbs];
      db.assetUpdates = db.updates.map((u, idx) =>
        makeAssetUpdate({ id: `au-sv-${idx}`, assetId: winAsset.id, updateId: u.id })
      );
      stagePatchBuffer(db, 'windows10-kb5049000.msu', Buffer.from('staged-msu'), stagedKb.id, 'MS Update Catalog');

      // Sync preflight returns ALL 9 packages (never sliced to 6 or hiding staged/Linux items)
      const syncPre = preflightPatchDownload(db, {}, undefined, { getFreeBytes: () => 50 * gb });
      assert.equal(syncPre.items.length, 9);
      assert.equal(syncPre.alreadyStagedCount, 1);
      assert.equal(syncPre.skippedLinuxCount, 1);
      assert.equal(syncPre.pendingCount, 7);
      assert.equal(syncPre.items.some((i) => i.externalId === 'KB5049000' && i.status === 'already-staged'), true);
      assert.equal(syncPre.items.some((i) => i.externalId === 'USN-9000-1' && i.status === 'skipped-linux'), true);

      const bloatedRow = syncPre.items.find((i) => i.externalId === 'KB5066791');
      assert.equal(bloatedRow?.estimatedBytes, 0);
      assert.equal(bloatedRow?.suspiciousEstimate, true);
      const unverifiedBigRow = syncPre.items.find((i) => i.externalId === 'FW-BIG-1.5GB');
      assert.equal(unverifiedBigRow?.estimatedBytes, 0);
      assert.equal(unverifiedBigRow?.suspiciousEstimate, true);
      assert.match(syncPre.verificationWarning || '', /KB5066791/);
      assert.match(syncPre.verificationWarning || '', /FW-BIG-1\.5GB/);

      // Async preflight verifies real catalog/HEAD sizes before download and alerts on verified >1 GB
      const verifiedPre = await verifyPatchDownloadPreflight(db, {}, undefined, {
        getFreeBytes: () => 50 * gb,
        probeCatalogFn: async (q) =>
          q === 'KB5066791'
            ? { ok: true, sizeBytes: 684 * 1024 * 1024, sizeText: '684.0 MB' }
            : { ok: false, sizeBytes: 0 },
        probeUrlFn: async () => ({ ok: true, sizeBytes: Math.round(1.5 * gb) }),
      });
      const verifiedKb = verifiedPre.items.find((i) => i.externalId === 'KB5066791');
      assert.equal(verifiedKb?.estimatedBytes, 684 * 1024 * 1024);
      assert.equal(verifiedKb?.sizeSource, 'catalog');
      assert.equal(verifiedKb?.suspiciousEstimate, false);
      assert.equal(verifiedPre.largePackageCount, 1);
      assert.match(verifiedPre.largePackageAlert || '', /1\.50 GB/);
      assert.match(verifiedPre.largePackageAlert || '', /double-check/i);
      assert.ok(verifiedPre.sizeVerifiedAt);

      // syncPendingUpdatesToCatalog auto-heals bloated >1 GB entries in db.updates
      const changed = syncPendingUpdatesToCatalog(db);
      assert.ok(changed >= 2);
      assert.equal(db.updates.find((u) => u.id === 'u-kb5066791')?.downloadSizeMb, 0);
      assert.equal(db.updates.find((u) => u.id === 'u-big-fw')?.downloadSizeMb, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
