import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { APP_VERSION } from '../../../shared/buildInfo.ts';
import type {
  BackupArchiveSummary,
  BackupPreviewResult,
  BackupReason,
  BackupRestoreMode,
  BackupRestoreResult,
  UserAccount,
} from '../../../shared/types.ts';
import {
  getMasterKeyBundle,
  reloadVaultFromStorage,
  restoreMasterKeyBundle,
} from '../../security/vault.ts';
import {
  createSqliteSnapshotFile,
  getSqliteDatabasePath,
  inspectSqliteBackupFile,
} from '../../storage/sqliteDb.ts';
import {
  DEFAULT_TENANT_ID,
  getDataDirPath,
  getTenantDatabase,
  persistTenantDatabase,
  resetAllStoreCachesAfterRestore,
  runInTenantContext,
} from '../../storage/store.ts';
import { dispatchAlertWebhook } from '../alerts.ts';
import {
  countExcludedPatchBinaries,
  getMissingPatchBinariesReport,
  loadBackupContentFromInput,
  pruneOldBackups,
  pruneOldPreRestoreCopies,
} from './backupArchives.ts';
import {
  MIN_PASSPHRASE_LENGTH,
  atomicWriteFileRestricted,
  ensureDirRestricted,
  getLocalBackupDir,
  readBackupConfig,
  resolveConfiguredPassphrase,
  validateExternalBackupDir,
  writeBackupConfig,
} from './backupConfig.ts';
import {
  BACKUP_FORMAT_VERSION,
  decryptEnvelope,
  encryptBackupPayload,
  formatBackupStamp,
  parseEnvelope,
  sha256Hex,
  type BackupPlainPayload,
} from './backupCrypto.ts';

function cleanupTempFile(filePath: string): void {
  try {
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
    // Best-effort temp cleanup
  }
}

export function createEncryptedBackup(options: {
  reason: BackupReason;
  passphraseOverride?: string;
  includeKeys?: boolean;
  persistToDisk?: boolean;
}): {
  archive: BackupArchiveSummary;
  content: Buffer;
  externalCopyError: string | null;
} {
  const cfg = readBackupConfig();
  const passphrase =
    options.passphraseOverride?.trim() || resolveConfiguredPassphrase(cfg).passphrase;
  if (!passphrase || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(
      `A Backup Passphrase of at least ${MIN_PASSPHRASE_LENGTH} characters is required to encrypt this backup.`
    );
  }

  const now = new Date();
  const createdAt = now.toISOString();
  const includeKeys = options.includeKeys !== false;
  const tempSqlite = path.join(
    getDataDirPath(),
    `.tmp-backup-${process.pid}-${crypto.randomBytes(4).toString('hex')}.sqlite`
  );

  try {
    createSqliteSnapshotFile(getDataDirPath(), tempSqlite);
    const inspection = inspectSqliteBackupFile(tempSqlite);
    if (!inspection.integrityOk) {
      throw new Error(`Database integrity check failed before backup: ${inspection.integrityDetails.join('; ')}`);
    }
    const dbBytes = fs.readFileSync(tempSqlite);
    const payload: BackupPlainPayload = {
      manifest: {
        formatVersion: BACKUP_FORMAT_VERSION,
        appVersion: APP_VERSION,
        createdAt,
        reason: options.reason,
        dbSha256: sha256Hex(dbBytes),
        sqliteBytes: dbBytes.byteLength,
        counts: inspection.counts,
        excludedPatchBinaries: countExcludedPatchBinaries(),
      },
      sqliteBase64: dbBytes.toString('base64'),
      keys: includeKeys ? getMasterKeyBundle() : null,
    };

    const { envelope, content } = encryptBackupPayload(payload, passphrase, {
      createdAt,
      reason: options.reason,
      includesKeys: includeKeys,
    });
    const filename = `patchpilot-backup-${options.reason}-${formatBackupStamp(now)}-${crypto
      .randomBytes(3)
      .toString('hex')}.ppbackup`;

    let location: BackupArchiveSummary['location'] = 'local';
    let externalCopyVerified = false;
    let externalCopyError: string | null = null;

    if (options.persistToDisk !== false) {
      const localDir = getLocalBackupDir();
      ensureDirRestricted(localDir);
      atomicWriteFileRestricted(path.join(localDir, filename), content);
      pruneOldBackups(localDir, cfg.retentionCount);

      if (cfg.externalDir) {
        try {
          const validExt = validateExternalBackupDir(cfg.externalDir);
          const extFile = path.join(validExt, filename);
          atomicWriteFileRestricted(extFile, content);
          if (sha256Hex(fs.readFileSync(extFile)) !== sha256Hex(content)) {
            throw new Error('External copy checksum verification failed.');
          }
          externalCopyVerified = true;
          location = 'both';
          pruneOldBackups(validExt, cfg.retentionCount);
        } catch (err) {
          externalCopyError =
            err instanceof Error ? err.message : 'Could not copy backup to external folder.';
        }
      }

      cfg.lastRunAt = createdAt;
      cfg.lastStatus = externalCopyError ? 'warning' : 'ok';
      cfg.lastError = externalCopyError;
      cfg.lastBackupId = filename;
      writeBackupConfig(cfg);
    }

    return {
      archive: {
        id: filename,
        filename,
        reason: options.reason,
        appVersion: APP_VERSION,
        createdAt,
        sizeBytes: content.byteLength,
        includesKeys: includeKeys,
        payloadSha256: envelope.payloadSha256,
        location,
        externalCopyVerified,
      },
      content,
      externalCopyError,
    };
  } finally {
    cleanupTempFile(tempSqlite);
  }
}

export function previewEncryptedBackup(input: {
  backupId?: string;
  archiveContent?: string;
  filename?: string;
  passphrase: string;
}): BackupPreviewResult {
  const { raw, filename } = loadBackupContentFromInput(input);
  const env = parseEnvelope(raw);
  const payload = decryptEnvelope(env, input.passphrase);
  const tempSqlite = path.join(
    getDataDirPath(),
    `.tmp-preview-${process.pid}-${crypto.randomBytes(4).toString('hex')}.sqlite`
  );
  try {
    atomicWriteFileRestricted(tempSqlite, Buffer.from(payload.sqliteBase64, 'base64'));
    const inspection = inspectSqliteBackupFile(tempSqlite);
    if (!inspection.integrityOk) {
      throw new Error(
        `Database integrity check failed inside backup: ${inspection.integrityDetails.join('; ')}`
      );
    }
    return {
      valid: true,
      filename,
      appVersion: payload.manifest.appVersion || env.appVersion,
      formatVersion: env.formatVersion,
      createdAt: payload.manifest.createdAt || env.createdAt,
      reason: payload.manifest.reason || env.reason,
      includesKeys: Boolean(payload.keys),
      sqliteBytes: payload.manifest.sqliteBytes,
      dbSha256: payload.manifest.dbSha256,
      integrityOk: inspection.integrityOk,
      excludedPatchBinaries: payload.manifest.excludedPatchBinaries || 0,
      counts: inspection.counts,
    };
  } finally {
    cleanupTempFile(tempSqlite);
  }
}

export function restoreEncryptedBackup(input: {
  backupId?: string;
  archiveContent?: string;
  filename?: string;
  passphrase: string;
  mode: BackupRestoreMode;
  actor: UserAccount;
}): BackupRestoreResult {
  const { raw, filename } = loadBackupContentFromInput(input);
  const env = parseEnvelope(raw);
  const payload = decryptEnvelope(env, input.passphrase);

  const mode: BackupRestoreMode = input.mode === 'data-only' ? 'data-only' : 'full';
  if (mode === 'full' && !payload.keys) {
    throw new Error(
      'This backup does not include master encryption keys. Choose "Data Only" restore instead.'
    );
  }

  const dataDir = getDataDirPath();
  const tempSqlite = path.join(
    dataDir,
    `.tmp-restore-${process.pid}-${crypto.randomBytes(4).toString('hex')}.sqlite`
  );

  let safetyBackupId: string | null = null;
  let safetyBackupError: string | null = null;

  try {
    atomicWriteFileRestricted(tempSqlite, Buffer.from(payload.sqliteBase64, 'base64'));
    const inspection = inspectSqliteBackupFile(tempSqlite);
    if (!inspection.integrityOk) {
      throw new Error(
        `Database integrity check failed inside backup: ${inspection.integrityDetails.join('; ')}`
      );
    }

    const liveDbPath = getSqliteDatabasePath(dataDir);
    const liveDbExisted = fs.existsSync(liveDbPath);
    if (liveDbExisted) {
      try {
        const safetyPass = resolveConfiguredPassphrase(readBackupConfig()).passphrase || input.passphrase;
        const safety = createEncryptedBackup({
          reason: 'pre-restore',
          passphraseOverride: safetyPass,
          includeKeys: true,
          persistToDisk: true,
        });
        safetyBackupId = safety.archive.id;
      } catch (err) {
        safetyBackupError =
          err instanceof Error ? err.message : 'Pre-restore safety backup could not be created.';
        throw new Error(
          `Restore aborted because pre-restore safety backup failed: ${safetyBackupError}`
        );
      }
    }

    const previousKeys = mode === 'full' && payload.keys ? getMasterKeyBundle() : null;
    resetAllStoreCachesAfterRestore();
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const rawFallbackPath = `${liveDbPath}.pre-restore.${stamp}.bak`;
    if (liveDbExisted) {
      fs.copyFileSync(liveDbPath, rawFallbackPath);
      try {
        fs.chmodSync(rawFallbackPath, 0o600);
      } catch {
        // Windows filesystems ignore POSIX chmod
      }
      pruneOldPreRestoreCopies(dataDir, 3);
    }

    let keysRestored = false;
    let reauthRecommended = false;
    if (mode === 'full' && payload.keys) {
      const keyResult = restoreMasterKeyBundle(payload.keys);
      keysRestored = true;
      reauthRecommended = keyResult.sessionSecretChanged;
    }

    const stashedSidecars: Array<{ orig: string; stash: string }> = [];
    for (const sidecar of [`${liveDbPath}-wal`, `${liveDbPath}-shm`]) {
      if (fs.existsSync(sidecar)) {
        const stash = `${sidecar}.stash.${stamp}`;
        try {
          fs.renameSync(sidecar, stash);
          stashedSidecars.push({ orig: sidecar, stash });
        } catch {
          // Ignore locked/missing sidecars
        }
      }
    }

    try {
      fs.renameSync(tempSqlite, liveDbPath);
    } catch (renameErr) {
      for (const item of stashedSidecars) {
        try {
          if (fs.existsSync(item.stash) && !fs.existsSync(item.orig)) {
            fs.renameSync(item.stash, item.orig);
          }
        } catch {
          // Best-effort sidecar rollback
        }
      }
      if (keysRestored && previousKeys) {
        try {
          restoreMasterKeyBundle(previousKeys);
        } catch {
          // Best-effort key bundle rollback
        }
      }
      resetAllStoreCachesAfterRestore();
      reloadVaultFromStorage();
      throw renameErr;
    }
    for (const item of stashedSidecars) {
      cleanupTempFile(item.stash);
    }
    try {
      fs.chmodSync(liveDbPath, 0o600);
    } catch {
      // Windows ignores POSIX chmod
    }

    resetAllStoreCachesAfterRestore();
    reloadVaultFromStorage();

    const restoredAt = new Date().toISOString();
    runInTenantContext(DEFAULT_TENANT_ID, () => {
      const db = getTenantDatabase(DEFAULT_TENANT_ID);
      db.auditLog.unshift({
        id: `aud-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: restoredAt,
        actorUserId: input.actor.id,
        actorName: input.actor.name,
        actorRole: input.actor.role,
        action: 'BACKUP_RESTORED',
        targetType: 'Database',
        targetId: 'global',
        targetLabel: filename,
        previousValue: safetyBackupId ? `Safety backup: ${safetyBackupId}` : 'Live database',
        newValue: `${inspection.counts.assets} endpoints, ${inspection.counts.vaultEntries} vaulted secrets (${mode})`,
        reason: `Restored backup created ${payload.manifest.createdAt || env.createdAt}`,
        correlationId: `restore-${crypto.randomUUID().slice(0, 8)}`,
      });
      persistTenantDatabase(DEFAULT_TENANT_ID);
    });

    return {
      ok: true,
      mode,
      restoredAt,
      safetyBackupId,
      safetyBackupError,
      keysRestored,
      reauthRecommended,
      counts: inspection.counts,
      missingPatches: getMissingPatchBinariesReport(DEFAULT_TENANT_ID),
    };
  } finally {
    cleanupTempFile(tempSqlite);
  }
}

export function tryCreatePreClearSafetyBackup(): {
  backupId: string | null;
  error: string | null;
} {
  try {
    const cfg = readBackupConfig();
    if (!resolveConfiguredPassphrase(cfg).passphrase) {
      return { backupId: null, error: 'No backup passphrase configured yet.' };
    }
    const created = createEncryptedBackup({
      reason: 'pre-clear',
      includeKeys: true,
      persistToDisk: true,
    });
    return { backupId: created.archive.id, error: created.externalCopyError };
  } catch (err) {
    return {
      backupId: null,
      error: err instanceof Error ? err.message : 'Pre-clear safety backup failed.',
    };
  }
}

export function startBackupScheduler(): void {
  let running = false;
  const checkAndRun = () => {
    if (running) return;
    const cfg = readBackupConfig();
    if (!cfg.enabled || !resolveConfiguredPassphrase(cfg).passphrase) return;

    const lastMs = cfg.lastRunAt ? Date.parse(cfg.lastRunAt) : NaN;
    // Retry failed backups after 1 hour instead of waiting an entire intervalHours cycle.
    const effectiveWaitMs =
      cfg.lastStatus === 'failed'
        ? Math.min(3_600_000, cfg.intervalHours * 3_600_000)
        : cfg.intervalHours * 3_600_000;
    if (Number.isFinite(lastMs) && Date.now() - lastMs < effectiveWaitMs) return;

    running = true;
    try {
      const result = createEncryptedBackup({
        reason: 'scheduled',
        includeKeys: true,
        persistToDisk: true,
      });
      runInTenantContext(DEFAULT_TENANT_ID, () => {
        const db = getTenantDatabase(DEFAULT_TENANT_ID);
        db.auditLog.unshift({
          id: `aud-${crypto.randomUUID().slice(0, 8)}`,
          timestamp: new Date().toISOString(),
          actorUserId: 'usr-backup-scheduler',
          actorName: 'Scheduled Backup',
          actorRole: 'Administrator',
          action: result.externalCopyError ? 'SCHEDULED_BACKUP_WARNING' : 'SCHEDULED_BACKUP_CREATED',
          targetType: 'Database',
          targetId: 'global',
          targetLabel: result.archive.filename,
          previousValue: `${cfg.intervalHours}h schedule`,
          newValue: `${result.archive.sizeBytes} bytes (${result.archive.location})`,
          reason: result.externalCopyError
            ? `Saved locally, external copy failed: ${result.externalCopyError}`
            : 'Automatic encrypted database backup completed',
          correlationId: `bak-sched-${crypto.randomUUID().slice(0, 8)}`,
        });
        persistTenantDatabase(DEFAULT_TENANT_ID);
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Scheduled backup failed.';
      const nextCfg = readBackupConfig();
      nextCfg.lastRunAt = new Date().toISOString();
      nextCfg.lastStatus = 'failed';
      nextCfg.lastError = message;
      writeBackupConfig(nextCfg);
      console.error('[backup] Scheduled backup failed:', message);
      if (nextCfg.alertOnFailure) {
        runInTenantContext(DEFAULT_TENANT_ID, () => {
          const db = getTenantDatabase(DEFAULT_TENANT_ID);
          if (!db.settings.alertWebhookEnabled || !db.settings.alertWebhookUrl?.trim()) return;
          void dispatchAlertWebhook(db, 'Scheduled Backup Failed', [
            {
              id: `backup-fail-${Date.now()}`,
              severity: 'Critical',
              category: 'Deployment',
              title: 'Scheduled encrypted backup failed',
              detail: message,
              targetView: 'settings',
              timestamp: new Date().toISOString(),
              acknowledged: false,
            },
          ]).catch(() => {
            // Webhook delivery is best-effort
          });
        });
      }
    } finally {
      running = false;
    }
  };

  setInterval(checkAndRun, 15 * 60_000).unref();
}
