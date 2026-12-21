import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  collectRequiredPatchesToRepo,
  findVerifiedStagedPatchForUpdate,
  getPatchRepoHealth,
  getUpdateFolderRelativePath,
  resolvePatchRepoDir,
  resolveSafeRepoRelativeFile,
  scanLocalPatchRepository,
  stagePatchBuffer,
  validateAndConfigurePatchRepoPath,
} from '../server/patchRepo.ts';
import { evaluatePromotionGate, rollbackDeployment } from '../server/engine.ts';
import { createLiveDatabase } from '../server/seed.ts';
import {
  makeAsset,
  makeAssetUpdate,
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

  it('blocks evaluatePromotionGate when requireCentralRepoOnly artifact is missing or SHA-256 tampered, and clears verifiedAt on rollback', () => {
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
        ringId: 'ring-broad',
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
      const missingGate = evaluatePromotionGate(db, upd.id, 'ring-pilot', 'ring-broad');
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
      const validGate = evaluatePromotionGate(db, upd.id, 'ring-pilot', 'ring-broad');
      assert.equal(validGate.blocked, false);
      assert.equal(validGate.missingStagedRepoArtifact, null);

      // 3. Tampered file on disk (SHA-256 mismatch) -> blocked
      fs.writeFileSync(path.join(tmpBase, staged.filename), Buffer.from('tampered-bytes'));
      const tamperedGate = evaluatePromotionGate(db, upd.id, 'ring-pilot', 'ring-broad');
      assert.equal(tamperedGate.blocked, true);
      assert.ok(tamperedGate.missingStagedRepoArtifact);

      // 4. Rollback clears verifiedAt and marks status 'Rolled back'
      db.deployments = [
        makeDeployment({
          id: 'dep-rb',
          name: 'Rollback Test',
          updateId: upd.id,
          ringId: 'ring-broad',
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

      // 5. 'Not assessed' pairs are excluded from promotion eligibility and flagged
      db.settings.requireCentralRepoOnly = false;
      db.assetUpdates[0].status = 'Not assessed';
      const unassessedGate = evaluatePromotionGate(db, upd.id, 'ring-pilot', 'ring-broad');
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
});
