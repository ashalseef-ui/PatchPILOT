import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  collectRequiredPatchesToRepo,
  findVerifiedStagedPatchForUpdate,
  getPatchRepoHealth,
  getRequiredPatchManifest,
  getUpdateFolderRelativePath,
  isPathWithinDir,
  replaceFileSafe,
  resolvePatchRepoDir,
  resolveSafeRepoRelativeFile,
  scanLocalPatchRepository,
  stagePatchBuffer,
  validateAndConfigurePatchRepoPath,
} from '../server/patchRepo.ts';
import {
  findMatchingStagedPatch,
  formatByteSize,
  resolvePatchSizeBytes,
} from '../shared/patchRepoUtils.ts';
import { evaluateDeploymentReadiness, rollbackDeployment, runDeploymentExecution } from '../server/engine.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  makeAsset,
  makeAssetUpdate,
  makeConnector,
  makeDeployment,
  makeDeploymentTarget,
  makeUpdate,
} from './testFixtures.ts';

describe('Central patch repository configuration (server/patchRepo.ts)', () => {
  it('blocks unsafe system directories and null bytes while allowing safe repository paths', () => {
    for (const unsafe of ['/', '/var', '/etc/cron.d', '/bin/sub', '/proc/1', '/sys/fs', '/dev/null', '/tmp/bad\0path']) {
      assert.throws(() => resolvePatchRepoDir(unsafe), `Expected unsafe path to throw: ${unsafe}`);
    }

    assert.equal(resolvePatchRepoDir('./patch-repository'), path.resolve(process.cwd(), './patch-repository'));
    assert.equal(resolvePatchRepoDir('/srv/patches'), '/srv/patches');
    assert.equal(resolvePatchRepoDir('/var/lib/patchpilot-repo'), '/var/lib/patchpilot-repo');
  });

  it('creates a missing folder, verifies writability, updates settings, and reports staged file health', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-repo-test-'));
    try {
      const targetDir = path.join(tmpBase, 'nested', 'central-repo');
      const db = createLiveDatabase();

      const configured = validateAndConfigurePatchRepoPath(db, `  ${targetDir}  `);
      assert.equal(configured.repoPath, targetDir);
      assert.equal(db.settings.localPatchRepoPath, targetDir);
      assert.equal(configured.health.exists, true);
      assert.equal(configured.health.writable, true);
      assert.equal(configured.health.fileCount, 0);
      assert.equal(configured.health.totalBytes, 0);
      assert.equal(configured.health.error, null);

      const payload = Buffer.from('fake-deb-binary-content');
      stagePatchBuffer(db, 'curl_8.5.0-2ubuntu10_amd64.deb', payload, null, 'Uploaded');

      const healthAfter = getPatchRepoHealth(targetDir);
      assert.equal(healthAfter.fileCount, 1);
      assert.equal(healthAfter.totalBytes, payload.byteLength);
      assert.equal(healthAfter.writable, true);

      const forbiddenHealth = getPatchRepoHealth('/etc/patch-repo');
      assert.equal(forbiddenHealth.exists, false);
      assert.equal(forbiddenHealth.writable, false);
      assert.ok(forbiddenHealth.error);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('blocks evaluateDeploymentReadiness when requireCentralRepoOnly artifact is missing or SHA-256 tampered, and clears verifiedAt on rollback', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-gate-test-'));
    try {
      const nowIso = new Date().toISOString();
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpBase;
      db.settings.requireCentralRepoOnly = true;
      db.settings.requireStagedPackageChecksum = true;

      const asset = makeAsset({
        id: 'a-gate',
        hostname: 'SRV-GATE-01',
        lastCheckInAt: nowIso,
        lastScanAt: nowIso,
      });
      const upd = makeUpdate({
        id: 'u-gate',
        externalId: 'CVE-2026-GATE',
        title: 'Gate Test Update',
        vendor: 'Debian',
        bulletinId: 'DSA-1',
        cves: ['CVE-2026-GATE'],
        cvssScore: 9.8,
        affectedProducts: ['curl'],
        targetVersion: '8.5.0',
        releaseDate: nowIso,
        downloadSizeMb: 5,
      });
      db.assets = [asset];
      db.updates = [upd];
      db.assetUpdates = [
        makeAssetUpdate({
          id: 'au-gate',
          assetId: asset.id,
          updateId: upd.id,
          status: 'Compliant',
          evidence: 'pre-rollback',
          detectedVersion: '8.5.0',
          targetVersion: '8.5.0',
          assessedAt: nowIso,
          updatedAt: nowIso,
          verifiedAt: nowIso,
        }),
      ];

      // 1. Missing artifact -> blocked before scheduling
      const missingGate = evaluateDeploymentReadiness(db, upd.id);
      assert.equal(missingGate.blocked, true);
      assert.ok(missingGate.missingStagedRepoArtifact);

      // 2. Valid staged artifact -> allowed
      const staged = stagePatchBuffer(
        db,
        'curl_8.5.0_amd64.deb',
        Buffer.from('valid-deb-bytes'),
        upd.id,
        'Uploaded'
      );
      const validGate = evaluateDeploymentReadiness(db, upd.id);
      assert.equal(validGate.blocked, false);
      assert.equal(validGate.missingStagedRepoArtifact, null);

      // 3. Tampered file on disk (SHA-256 mismatch) -> blocked
      fs.writeFileSync(path.join(tmpBase, staged.filename), Buffer.from('tampered-bytes'));
      const tamperedGate = evaluateDeploymentReadiness(db, upd.id);
      assert.equal(tamperedGate.blocked, true);
      assert.ok(tamperedGate.missingStagedRepoArtifact);

      // 4. Rollback clears verifiedAt and marks status 'Rolled back'
      db.deployments = [
        makeDeployment({
          id: 'dep-rb',
          name: 'Rollback Test',
          updateId: upd.id,
          status: 'Failed',
          createdAt: nowIso,
          startedAt: nowIso,
          failureCount: 1,
          rollbackPlan: 'Restore previous package version',
          validationSummary: 'Failed post-check',
        }),
      ];
      db.deploymentTargets = [
        makeDeploymentTarget({
          id: 'dt-rb',
          deploymentId: 'dep-rb',
          assetId: asset.id,
          status: 'Failed',
          progressPercent: 45,
          attempts: 1,
          lastError: 'Install failed',
        }),
      ];

      rollbackDeployment(db, 'dep-rb', { id: 'u-1', name: 'Admin', role: 'Administrator' }, 'Health check failed', { skipPersist: true });
      assert.equal(db.deploymentTargets[0].status, 'Rolled Back');
      assert.equal(db.assetUpdates[0].status, 'Rolled back');
      assert.equal(db.assetUpdates[0].verifiedAt, null);

      // 5. 'Not assessed' pairs are excluded from deployment eligibility and flagged
      db.settings.requireCentralRepoOnly = false;
      db.assetUpdates[0].status = 'Not assessed';
      const unassessedGate = evaluateDeploymentReadiness(db, upd.id);
      assert.equal(unassessedGate.eligibleAssetCount, 0);
      assert.equal(unassessedGate.unreachableOrFailedAssets.length, 1);
      assert.match(unassessedGate.unreachableOrFailedAssets[0].reason, /Not assessed/);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('organizes patches into per-update folders for local shared folder mode and blocks relative path traversal', async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-shared-folder-'));
    try {
      const nowIso = new Date().toISOString();
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpBase;
      db.settings.patchRepoMode = 'shared';
      db.settings.sharedPatchFolderPath = '\\\\FILESERVER\\PatchShare';
      db.settings.organizeByUpdateFolders = true;

      const winAsset = makeAsset({
        id: 'a-win-1',
        hostname: 'WS-FIN-01',
        assetType: 'Windows Desktop',
        lastCheckInAt: nowIso,
        lastScanAt: nowIso,
      });
      const kbUpdate = makeUpdate({
        id: 'u-kb5034763',
        externalId: 'KB5034763',
        title: '2026-02 Cumulative Update for Windows 11',
        bulletinId: 'KB5034763',
        cves: ['CVE-2026-21410'],
        cvssScore: 9.1,
        knownExploited: true,
        targetVersion: '10.0.22631',
        releaseDate: nowIso,
        downloadSizeMb: 420,
        source: 'Microsoft MSRC Live',
        rebootRequired: true,
      });
      const appUpdate = makeUpdate({
        id: 'u-7zip',
        externalId: 'CVE-2026-7ZIP',
        title: '7-Zip Security Update 24.09',
        updateType: 'Application Update',
        vendor: 'Igor Pavlov',
        bulletinId: '7ZIP-2409',
        cves: ['CVE-2026-7ZIP'],
        severity: 'Important',
        cvssScore: 7.8,
        affectedProducts: ['7-Zip'],
        targetVersion: '24.09',
        releaseDate: nowIso,
        downloadSizeMb: 2,
      });

      db.assets = [winAsset];
      db.updates = [kbUpdate, appUpdate];
      db.assetUpdates = [
        makeAssetUpdate({
          id: 'au-kb',
          assetId: winAsset.id,
          updateId: kbUpdate.id,
          evidence: 'Missing KB5034763',
          detectedVersion: '10.0.22621',
          targetVersion: '10.0.22631',
          assessedAt: nowIso,
          updatedAt: nowIso,
        }),
        makeAssetUpdate({
          id: 'au-app',
          assetId: winAsset.id,
          updateId: appUpdate.id,
          evidence: '7-Zip 23.01 installed',
          detectedVersion: '23.01',
          targetVersion: '24.09',
          assessedAt: nowIso,
          updatedAt: nowIso,
        }),
      ];

      assert.equal(getUpdateFolderRelativePath(kbUpdate), 'OS_Patches/KB5034763');
      assert.equal(getUpdateFolderRelativePath(appUpdate), 'Application_Updates/CVE-2026-7ZIP');

      // Stage KB installer — saved directly into OS_Patches/KB5034763/
      const stagedKb = stagePatchBuffer(
        db,
        'windows11.0-kb5034763-x64.msu',
        Buffer.from('msu-payload-bytes'),
        kbUpdate.id,
        'Uploaded'
      );
      assert.equal(stagedKb.folderName, 'OS_Patches/KB5034763');
      assert.equal(stagedKb.relativePath, 'OS_Patches/KB5034763/windows11.0-kb5034763-x64.msu');
      assert.equal(
        fs.existsSync(path.join(tmpBase, 'OS_Patches', 'KB5034763', 'windows11.0-kb5034763-x64.msu')),
        true
      );

      // Collect required patches scaffolds missing Application_Updates/CVE-2026-7ZIP folder + README_PATCH_INFO.txt
      const collectRes = await collectRequiredPatchesToRepo(db);
      assert.equal(collectRes.alreadyStagedCount, 1);
      assert.equal(collectRes.createdFoldersCount, 1);
      assert.deepEqual(collectRes.folderPaths, [
        'OS_Patches/KB5034763',
        'Application_Updates/CVE-2026-7ZIP',
      ]);
      const appFolder = path.join(tmpBase, 'Application_Updates', 'CVE-2026-7ZIP');
      assert.equal(fs.existsSync(path.join(appFolder, 'README_PATCH_INFO.txt')), true);

      // Drop an installer directly into the shared folder's update directory and rescan
      fs.writeFileSync(path.join(appFolder, 'installer-x64.msi'), Buffer.from('7zip-msi-bytes'));
      const scanRes = scanLocalPatchRepository(db);
      assert.equal(scanRes.scannedCount, 2); // README_PATCH_INFO.txt is ignored
      assert.equal(scanRes.matchedCount, 2);
      const verifiedApp = findVerifiedStagedPatchForUpdate(db, appUpdate.id);
      assert.ok(verifiedApp);
      assert.equal(
        verifiedApp.record.relativePath,
        'Application_Updates/CVE-2026-7ZIP/installer-x64.msi'
      );

      // Traversal confinement on relative path resolution
      assert.equal(
        resolveSafeRepoRelativeFile(tmpBase, 'Application_Updates/CVE-2026-7ZIP/installer-x64.msi'),
        path.join(appFolder, 'installer-x64.msi')
      );
      assert.throws(() => resolveSafeRepoRelativeFile(tmpBase, '../outside.exe'));
      assert.throws(() => resolveSafeRepoRelativeFile(tmpBase, '/etc/passwd'));
      assert.throws(() => resolveSafeRepoRelativeFile(tmpBase, 'OS_Patches/../../secret'));
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('matches staged patches by UpdateID + RevisionNumber without colliding revisions and encodes full relativePath on connector dispatch', async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-rev-repo-'));
    try {
      const nowIso = new Date().toISOString();
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpBase;
      db.settings.organizeByUpdateFolders = true;
      db.settings.preferLocalPatchRepo = true;

      const winAsset = makeAsset({
        id: 'a-rev-1',
        hostname: 'WS-REV-01',
        assetType: 'Windows Desktop',
        site: 'HQ',
        connectorId: 'conn-hq',
        connectionMethod: 'AD / WinRM',
        lastCheckInAt: nowIso,
        lastScanAt: nowIso,
      });
      const rev1 = makeUpdate({
        id: 'u-kb-rev1',
        externalId: 'KB5049999',
        bulletinId: 'KB5049999',
        title: 'Cumulative Update Rev 201',
        sourceUpdateId: 'aaaa1111-bbbb-2222-cccc-333333333333',
        revisionNumber: 201,
        downloadSizeMb: 700,
        releaseDate: nowIso,
      });
      const rev2 = makeUpdate({
        id: 'u-kb-rev2',
        externalId: 'KB5049999',
        bulletinId: 'KB5049999',
        title: 'Cumulative Update Rev 202',
        sourceUpdateId: 'aaaa1111-bbbb-2222-cccc-333333333333',
        revisionNumber: 202,
        downloadSizeMb: 710,
        releaseDate: nowIso,
      });

      db.assets = [winAsset];
      db.connectors = [
        makeConnector({
          id: 'conn-hq',
          name: 'HQ Connector',
          site: 'HQ',
          status: 'Online',
          hostname: 'conn-hq.local',
          version: '1.0.0',
          tokenExpiresAt: new Date(Date.now() + 3600_000).toISOString(),
          lastHeartbeatAt: nowIso,
          capabilities: [],
          managedAssetCount: 1,
        }),
      ];
      db.updates = [rev1, rev2];
      db.assetUpdates = [
        makeAssetUpdate({ id: 'au-r1', assetId: winAsset.id, updateId: rev1.id, assessedAt: nowIso, updatedAt: nowIso }),
        makeAssetUpdate({ id: 'au-r2', assetId: winAsset.id, updateId: rev2.id, assessedAt: nowIso, updatedAt: nowIso }),
      ];

      // Stage Rev 201 only
      const staged = stagePatchBuffer(
        db,
        'windows11-kb5049999-r201.msu',
        Buffer.from('rev201-bytes'),
        rev1.id,
        'MS Update Catalog'
      );
      assert.equal(staged.sourceUpdateId, rev1.sourceUpdateId);
      assert.equal(staged.revisionNumber, 201);

      const manifest = getRequiredPatchManifest(db);
      assert.ok(manifest.find((m) => m.updateId === rev1.id)?.stagedFile, 'Rev 201 must match its staged file');
      assert.equal(
        manifest.find((m) => m.updateId === rev2.id)?.stagedFile,
        null,
        'Rev 201 staged file must NOT satisfy Rev 202 even with the same KB'
      );

      // Collector skips already-staged Rev 201 and does not re-download it
      const collectRes = await collectRequiredPatchesToRepo(db, [rev1.id, rev2.id], undefined, {
        skipNetworkLookups: true,
      });
      assert.equal(collectRes.alreadyStagedCount, 1);
      assert.equal(collectRes.downloadedCount, 0);

      // Connector dispatch encodes full subfolder relativePath in downloadPath
      const dep = makeDeployment({
        id: 'dep-relpath',
        name: 'Deploy Rev 201',
        updateId: rev1.id,
        status: 'Queued',
        outsideWindowOverride: true,
        createdAt: nowIso,
      });
      db.deployments = [dep];
      db.deploymentTargets = [
        makeDeploymentTarget({
          id: 'dt-relpath',
          deploymentId: dep.id,
          assetId: winAsset.id,
          status: 'Queued',
        }),
      ];

      await runDeploymentExecution(db, dep.id, { id: 'u-admin', name: 'Admin', role: 'Administrator' }, { skipPersist: true });
      const job = db.jobs.find((j) => j.deploymentId === dep.id);
      assert.ok(job?.stagedPatch);
      assert.equal(
        job.stagedPatch.downloadPath,
        '/api/patch-repo/files/OS_Patches/KB5049999/windows11-kb5049999-r201.msu'
      );
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('pre-checks existing files on disk before downloading, emits progress events, and resolves patch sizes cleanly', async () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-precheck-'));
    try {
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpBase;
      db.settings.organizeByUpdateFolders = true;
      const nowIso = new Date().toISOString();

      const asset = makeAsset({ id: 'a-win-pre', hostname: 'WIN-PRE-01' });
      const existingOsUpd = makeUpdate({
        id: 'u-pre-os',
        externalId: 'KB5048100',
        bulletinId: 'KB5048100',
        updateType: 'OS Patch',
        title: 'Cumulative Security Update',
        downloadSizeMb: 250,
        releaseDate: nowIso,
      });
      const pendingDrvUpd = makeUpdate({
        id: 'u-pre-drv',
        externalId: 'DRV-9001',
        bulletinId: 'DRV-9001',
        updateType: 'Driver',
        title: 'Intel Ethernet Driver',
        downloadSizeMb: 18,
        releaseDate: nowIso,
      });

      db.assets = [asset];
      db.updates = [existingOsUpd, pendingDrvUpd];
      db.assetUpdates = [
        makeAssetUpdate({ id: 'au-po', assetId: asset.id, updateId: existingOsUpd.id, assessedAt: nowIso, updatedAt: nowIso }),
        makeAssetUpdate({ id: 'au-pd', assetId: asset.id, updateId: pendingDrvUpd.id, assessedAt: nowIso, updatedAt: nowIso }),
      ];

      // Manually place an installer inside the KB update folder BEFORE collectRequiredPatchesToRepo runs
      const osRel = getUpdateFolderRelativePath(existingOsUpd);
      const osDir = path.join(tmpBase, osRel);
      fs.mkdirSync(osDir, { recursive: true });
      fs.writeFileSync(path.join(osDir, 'windows11-kb5048100-x64.msu'), Buffer.from('existing-msu-content'));

      const queries: string[] = [];
      const events: Array<{ phase: string; current: number; total: number; skippedExisting?: boolean }> = [];

      const res = await collectRequiredPatchesToRepo(
        db,
        [existingOsUpd.id, pendingDrvUpd.id],
        undefined,
        {
          onProgress: (ev) => {
            events.push({
              phase: ev.phase,
              current: ev.current,
              total: ev.total,
              skippedExisting: ev.skippedExisting,
            });
          },
          msCatalogDownloader: async (query) => {
            queries.push(query);
            return { ok: false, query, reason: 'Mock network skipped' };
          },
        }
      );

      assert.equal(res.alreadyStagedCount, 1, 'Existing file on disk should be detected during pre-check');
      assert.equal(res.downloadedCount, 0);
      assert.ok(events.some((e) => e.phase === 'checking' && e.skippedExisting === true));
      assert.equal(events[events.length - 1]?.phase, 'done');
      assert.equal(events[events.length - 1]?.current, 2);
      assert.equal(events[events.length - 1]?.total, 2);
      assert.equal(
        queries.some((q) => q.toUpperCase().includes('KB5048100')),
        false,
        'Pre-existing KB must not trigger a catalog network lookup'
      );
      assert.ok(queries.length >= 1, 'Pending driver without local file still queries catalog');

      // Verify shared size & matching utilities
      const matched = findMatchingStagedPatch(db.stagedPatches ?? [], existingOsUpd);
      assert.ok(matched);
      assert.equal(matched.filename, 'windows11-kb5048100-x64.msu');
      assert.equal(
        resolvePatchSizeBytes({ stagedFile: matched, catalogUpdate: existingOsUpd }),
        matched.sizeBytes
      );
      assert.equal(
        resolvePatchSizeBytes({ maxDownloadSizeBytes: 700 * 1024 * 1024, catalogUpdate: existingOsUpd }),
        700 * 1024 * 1024
      );
      assert.equal(formatByteSize(0), '—');
      assert.equal(formatByteSize(700 * 1024 * 1024), '700.00 MB');
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });

  it('enforces directory containment (isPathWithinDir) and safely replaces existing files (replaceFileSafe)', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'patchpilot-path-safe-'));
    try {
      const parentDir = path.join(tmpBase, 'repo');
      fs.mkdirSync(parentDir, { recursive: true });

      assert.equal(isPathWithinDir(parentDir, path.join(parentDir, 'sub', 'patch.msu')), true);
      assert.equal(isPathWithinDir(parentDir, path.join(tmpBase, 'repo-evil', 'patch.msu')), false);
      assert.equal(isPathWithinDir(parentDir, path.join(parentDir, '..', 'outside.msu')), false);
      assert.equal(isPathWithinDir(parentDir, parentDir), false);
      assert.equal(isPathWithinDir(parentDir, parentDir, true), true);

      const src = path.join(parentDir, 'incoming.tmp');
      const dest = path.join(parentDir, 'target.msu');
      fs.writeFileSync(dest, Buffer.from('old-version'));
      fs.writeFileSync(src, Buffer.from('new-version'));

      replaceFileSafe(src, dest);
      assert.equal(fs.existsSync(src), false);
      assert.equal(fs.readFileSync(dest, 'utf8'), 'new-version');
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });
});

