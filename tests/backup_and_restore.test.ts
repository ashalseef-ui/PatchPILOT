import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

function runIsolatedBackupScript(
  script: string,
  extraEnv: Record<string, string>
): { status: number | null; stdout: string; stderr: string } {
  const result = spawnSync(process.execPath, ['--import', 'tsx', '-e', script], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PATCHPILOT_REQUIRE_AUTH: 'false',
      ...extraEnv,
    },
    encoding: 'utf8',
    timeout: 30_000,
  });
  return {
    status: result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
  };
}

describe('Encrypted Backup & Restore (.ppbackup)', () => {
  it('creates encrypted backups excluding patch binaries, verifies tamper/passphrase checks, mirrors to external dir, and rotates retention', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-backup-test-'));
    const dataDir = path.join(tmpRoot, 'data');
    const extDir = path.join(tmpRoot, 'external-backups');
    const repoDir = path.join(tmpRoot, 'patch-repo');
    fs.mkdirSync(repoDir, { recursive: true });

    try {
      const res = runIsolatedBackupScript(
        `
          import assert from 'node:assert/strict';
          import fs from 'node:fs';
          import path from 'node:path';
          import { getTenantDatabase, persistTenantDatabase, DEFAULT_TENANT_ID } from './server/storage/store.ts';
          import { storeVaultSecret, getVaultSecret } from './server/security/vault.ts';
          import {
            updateBackupConfig,
            createEncryptedBackup,
            listBackupArchives,
            previewEncryptedBackup,
            deleteLocalBackupArchive,
            resolveSafeBackupFile,
            validateExternalBackupDir,
          } from './server/services/backupService.ts';

          const db = getTenantDatabase(DEFAULT_TENANT_ID);
          db.assets.push({
            id: 'ast-bak-1',
            hostname: 'WS-BACKUP-01',
            ipAddresses: ['10.20.30.40'],
            macAddress: '00:11:22:33:44:55',
            assetType: 'Windows Workstation',
            osOrFirmwareVersion: 'Windows 11 23H2',
            site: 'HQ',
            department: 'IT',
            environment: 'Production',
            criticality: 'High',
            connectorHealth: 'Healthy',
            supportStatus: 'Supported',
            lastScanAt: new Date().toISOString(),
            tags: [],
          });
          db.stagedPatches = [
            {
              id: 'sp-1',
              filename: 'KB9999999.msu',
              relativePath: 'OS_Patches/KB9999999.msu',
              sizeBytes: 123456,
              sha256: 'abc123',
              stagedAt: new Date().toISOString(),
              updateId: 'upd-1',
            },
          ];
          db.credentialRefs.push({
            id: 'cred-bak-1',
            name: 'Backup Domain Cred',
            protocol: 'Domain User / Password',
            scope: 'All Windows',
            rotatedAt: new Date().toISOString(),
            vaultKeyId: 'vk-bak-1',
          });
          db.deployments.push({
            id: 'dep-bak-1',
            name: 'Test Rollout',
            updateId: 'upd-1',
            updateTitle: 'KB Test',
            targetAssetIds: ['ast-bak-1'],
            targetCount: 1,
            environment: 'Production',
            status: 'Scheduled',
            createdBy: 'Admin',
            createdAt: new Date().toISOString(),
            maintenanceWindowId: null,
            outsideWindowOverride: false,
            requiresSecondApproval: false,
            approvalsGranted: 0,
            failureThresholdPercent: 25,
            requirePreBackup: false,
            rollbackPlan: 'Revert',
          } as unknown as (typeof db.deployments)[number]);
          persistTenantDatabase(DEFAULT_TENANT_ID);

          // Store an encrypted secret inside SQLite vault_entries
          storeVaultSecret('vk-bak-1', 'super-secret-winrm-password', DEFAULT_TENANT_ID);
          assert.equal(getVaultSecret('vk-bak-1', DEFAULT_TENANT_ID), 'super-secret-winrm-password');

          // Reject forbidden system paths and internal data dir
          assert.throws(() => validateExternalBackupDir('/etc'), /system directory/i);
          assert.throws(() => validateExternalBackupDir(process.env.PATCHPILOT_DATA_DIR!), /internal data/i);

          // Configure auto backup + external folder + retention 3
          const cfg = updateBackupConfig({
            enabled: true,
            intervalHours: 24,
            retentionCount: 3,
            externalDir: process.env.TEST_EXT_DIR!,
            passphrase: 'CorrectHorseBatteryStaple!',
          });
          assert.equal(cfg.enabled, true);
          assert.equal(cfg.passphraseConfigured, true);
          assert.equal(cfg.passphraseSource, 'saved');

          // Create 4 backups to verify retention rotation keeps latest 3
          let lastBackup = createEncryptedBackup({ reason: 'manual' });
          for (let i = 0; i < 3; i++) {
            lastBackup = createEncryptedBackup({ reason: 'scheduled' });
          }

          const listed = listBackupArchives();
          assert.equal(listed.length, 3, 'Retention should keep latest 3 archives');
          assert.equal(lastBackup.externalCopyError, null);
          assert.equal(lastBackup.archive.location, 'both');
          assert.equal(lastBackup.archive.externalCopyVerified, true);

          // Ensure patch binary content is NOT stored inside backup
          const rawText = lastBackup.content.toString('utf8');
          assert.ok(!rawText.includes('super-secret-winrm-password'), 'Secret must be encrypted');

          // Wrong passphrase rejected
          assert.throws(
            () => previewEncryptedBackup({ backupId: lastBackup.archive.id, passphrase: 'WrongPassword123!' }),
            /Wrong Backup Passphrase/i
          );

          // Tampered ciphertext rejected
          const tampered = JSON.parse(rawText);
          tampered.ciphertext = tampered.ciphertext.slice(0, -4) + (tampered.ciphertext.endsWith('A') ? 'B' : 'A') + 'AAA';
          assert.throws(
            () =>
              previewEncryptedBackup({
                archiveContent: JSON.stringify(tampered),
                filename: 'tampered.ppbackup',
                passphrase: 'CorrectHorseBatteryStaple!',
              }),
            /integrity check failed/i
          );

          // Valid preview returns exact counts and excluded patch binary count
          const preview = previewEncryptedBackup({
            backupId: lastBackup.archive.id,
            passphrase: 'CorrectHorseBatteryStaple!',
          });
          assert.equal(preview.valid, true);
          assert.equal(preview.integrityOk, true);
          assert.equal(preview.includesKeys, true);
          assert.equal(preview.excludedPatchBinaries, 1);
          assert.ok(preview.counts.assets >= 1);
          assert.equal(preview.counts.vaultEntries, 1);
          assert.equal(preview.counts.credentials, 1, 'Preview must count credentialRefs from tenant_documents');
          assert.equal(preview.counts.deployments, 1, 'Preview must count deployments from tenant_documents');

          // Path traversal blocked
          assert.throws(() => resolveSafeBackupFile('../.patchpilot-keys.json'), /Invalid backup/i);
          assert.throws(() => deleteLocalBackupArchive('../../etc/passwd'), /Invalid backup/i);

          // Invalid scrypt KDF parameters rejected (non-power-of-two and > 65536)
          const badKdfNonPow2 = JSON.parse(rawText);
          badKdfNonPow2.kdf.N = 16385;
          assert.throws(
            () =>
              previewEncryptedBackup({
                archiveContent: JSON.stringify(badKdfNonPow2),
                filename: 'bad-kdf-pow2.ppbackup',
                passphrase: 'CorrectHorseBatteryStaple!',
              }),
            /encryption parameters are invalid/i
          );
          const badKdfTooLarge = JSON.parse(rawText);
          badKdfTooLarge.kdf.N = 131072;
          assert.throws(
            () =>
              previewEncryptedBackup({
                archiveContent: JSON.stringify(badKdfTooLarge),
                filename: 'bad-kdf-large.ppbackup',
                passphrase: 'CorrectHorseBatteryStaple!',
              }),
            /encryption parameters are invalid/i
          );

          // Invalid IV / tag lengths rejected
          const badIv = JSON.parse(rawText);
          badIv.iv = Buffer.alloc(8).toString('base64');
          assert.throws(
            () =>
              previewEncryptedBackup({
                archiveContent: JSON.stringify(badIv),
                filename: 'bad-iv.ppbackup',
                passphrase: 'CorrectHorseBatteryStaple!',
              }),
            /cryptographic header lengths are invalid/i
          );
          const badTag = JSON.parse(rawText);
          badTag.tag = Buffer.alloc(12).toString('base64');
          assert.throws(
            () =>
              previewEncryptedBackup({
                archiveContent: JSON.stringify(badTag),
                filename: 'bad-tag.ppbackup',
                passphrase: 'CorrectHorseBatteryStaple!',
              }),
            /cryptographic header lengths are invalid/i
          );

          // Symlink inside local backup folder is rejected by resolveSafeBackupFile & deleteLocalBackupArchive
          const localBackupDir = path.join(process.env.PATCHPILOT_DATA_DIR!, 'backups');
          const symlinkName = 'patchpilot-symlink-test.ppbackup';
          const symlinkPath = path.join(localBackupDir, symlinkName);
          let symlinkCreated = false;
          try {
            fs.symlinkSync(path.join(process.env.PATCHPILOT_DATA_DIR!, '.patchpilot-keys.json'), symlinkPath);
            symlinkCreated = true;
          } catch {
            // Windows without symlink privileges
          }
          if (symlinkCreated) {
            try {
              assert.throws(() => resolveSafeBackupFile(symlinkName), /not found/i);
              assert.throws(() => deleteLocalBackupArchive(symlinkName), /not found/i);
            } finally {
              fs.unlinkSync(symlinkPath);
            }
          }

          // Save backup path for cross-install full disaster restore test
          fs.writeFileSync(process.env.TEST_EXPORT_PATH!, lastBackup.content);
          console.log('BACKUP_CREATE_OK');
        `,
        {
          PATCHPILOT_DATA_DIR: dataDir,
          PATCHPILOT_SQLITE_FILE: path.join(dataDir, 'patchpilot.sqlite'),
          PATCHPILOT_KEYS_FILE: path.join(dataDir, '.patchpilot-keys.json'),
          TEST_EXT_DIR: extDir,
          TEST_EXPORT_PATH: path.join(tmpRoot, 'saved.ppbackup'),
        }
      );

      assert.equal(res.status, 0, `Backup script failed:\n${res.stdout}\n${res.stderr}`);
      assert.match(res.stdout, /BACKUP_CREATE_OK/);

      // Simulate brand-new empty install (fresh data dir & fresh master keys) and run Full Disaster Restore!
      const freshDataDir = path.join(tmpRoot, 'fresh-data');
      const backupFile = path.join(tmpRoot, 'saved.ppbackup');

      const restoreRes = runIsolatedBackupScript(
        `
          import assert from 'node:assert/strict';
          import fs from 'node:fs';
          import { getTenantDatabase, DEFAULT_TENANT_ID } from './server/storage/store.ts';
          import { getVaultSecret } from './server/security/vault.ts';
          import { restoreEncryptedBackup } from './server/services/backupService.ts';

          const content = fs.readFileSync(process.env.TEST_BACKUP_FILE!, 'utf8');
          const actor = {
            id: 'usr-admin',
            name: 'Admin',
            email: 'admin@test.local',
            role: 'Administrator' as const,
            department: 'IT',
            active: true,
          };

          const result = restoreEncryptedBackup({
            archiveContent: content,
            filename: 'saved.ppbackup',
            passphrase: 'CorrectHorseBatteryStaple!',
            mode: 'full',
            actor,
          });

          assert.equal(result.ok, true);
          assert.equal(result.mode, 'full');
          assert.equal(result.keysRestored, true);
          assert.equal(result.missingPatches.totalTracked, 1);
          assert.equal(result.missingPatches.missingCount, 1);

          // Restored endpoint exists
          const db = getTenantDatabase(DEFAULT_TENANT_ID);
          assert.ok(db.assets.some((a) => a.id === 'ast-bak-1' && a.hostname === 'WS-BACKUP-01'));
          // Restored audit event appended
          assert.ok(db.auditLog.some((e) => e.action === 'BACKUP_RESTORED'));
          // Vaulted secret decrypts seamlessly with restored master keys!
          assert.equal(getVaultSecret('vk-bak-1', DEFAULT_TENANT_ID), 'super-secret-winrm-password');
          console.log('FULL_DISASTER_RESTORE_OK');
        `,
        {
          PATCHPILOT_DATA_DIR: freshDataDir,
          PATCHPILOT_SQLITE_FILE: path.join(freshDataDir, 'patchpilot.sqlite'),
          PATCHPILOT_KEYS_FILE: path.join(freshDataDir, '.patchpilot-keys.json'),
          TEST_BACKUP_FILE: backupFile,
        }
      );

      assert.equal(
        restoreRes.status,
        0,
        `Disaster restore failed:\n${restoreRes.stdout}\n${restoreRes.stderr}`
      );
      assert.match(restoreRes.stdout, /FULL_DISASTER_RESTORE_OK/);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
