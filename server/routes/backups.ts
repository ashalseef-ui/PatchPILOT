import express from 'express';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import {
  asyncHandler,
  checkAuthRateLimit,
  requireAuth,
  requireRole,
  type AuthedRequest,
} from '../security/middleware.ts';
import {
  createEncryptedBackup,
  deleteLocalBackupArchive,
  getBackupConfigSummary,
  getMissingPatchBinariesReport,
  listBackupArchives,
  previewEncryptedBackup,
  resolveSafeBackupFile,
  restoreEncryptedBackup,
  updateBackupConfig,
} from '../services/backup/index.ts';
import { addActivityStep, finishActivity, startActivity, updateActivityStep } from '../logging-audit/index.ts';
import { DEFAULT_TENANT_ID } from '../storage/store.ts';
import type { BackupRestoreMode } from '../../shared/types/index.ts';

function ensurePrimaryTenantForInstanceBackup(req: AuthedRequest, res: express.Response): boolean {
  if (req.tenantId && req.tenantId !== DEFAULT_TENANT_ID) {
    res.status(403).json({
      error: 'Instance-wide backups and restores can only be managed by the primary workspace Administrator.',
    });
    return false;
  }
  return true;
}

export function createBackupsRouter(): express.Router {
  const router = express.Router();
  const requireAdmin = requireRole(['Administrator']);
  router.use(requireAuth);

  router.get('/admin/backups', requireAdmin, (req: AuthedRequest, res) => {
    if (!ensurePrimaryTenantForInstanceBackup(req, res)) return;
    const tenantId = req.tenantId || DEFAULT_TENANT_ID;
    res.json({
      config: getBackupConfigSummary(),
      archives: listBackupArchives(),
      missingPatches: getMissingPatchBinariesReport(tenantId),
    });
  });

  router.put('/admin/backups/config', requireAdmin, (req: AuthedRequest, res) => {
    if (!ensurePrimaryTenantForInstanceBackup(req, res)) return;
    const body = (req.body || {}) as {
      enabled?: boolean;
      intervalHours?: number;
      retentionCount?: number;
      externalDir?: string;
      alertOnFailure?: boolean;
      passphrase?: string;
      clearSavedPassphrase?: boolean;
    };
    const config = updateBackupConfig({
      enabled: false,
      intervalHours: body.intervalHours,
      retentionCount: body.retentionCount,
      externalDir: body.externalDir,
      alertOnFailure: body.alertOnFailure,
      passphrase: body.passphrase,
      clearSavedPassphrase: body.clearSavedPassphrase,
    });
    const db = getDatabase();
    appendAudit(
      db,
      req.user!,
      'BACKUP_CONFIG_UPDATED',
      'Database',
      'global',
      'Backup & Restore Settings',
      'Prior schedule',
      `Auto: ${config.enabled ? `every ${config.intervalHours}h` : 'off'}, keep ${config.retentionCount}, external: ${config.externalDir ? 'configured' : 'none'}`,
      body.passphrase ? 'Updated backup schedule and encrypted backup passphrase' : 'Updated backup schedule settings'
    );
    persistDatabase();
    res.json({ config });
  });

  router.post(
    '/admin/backups/run',
    requireAdmin,
    asyncHandler(async (req: AuthedRequest, res) => {
      if (!ensurePrimaryTenantForInstanceBackup(req, res)) return;
      const body = (req.body || {}) as {
        passphrase?: string;
        download?: boolean;
        persistToDisk?: boolean;
      };
      const passphraseOverride =
        typeof body.passphrase === 'string' && body.passphrase.trim().length > 0
          ? body.passphrase.trim()
          : undefined;

      const tenantId = req.tenantId || DEFAULT_TENANT_ID;
      const actId = startActivity(tenantId, {
        kind: 'backup',
        title: 'Encrypted Backup',
        targetView: 'settings',
        targetLabel: 'SQLite & Credential Vault',
        currentStep: 'Creating encrypted .ppbackup archive',
        totalCount: 1,
      });
      const stepId = addActivityStep(tenantId, actId, {
        label: 'Snapshotting SQLite database & encrypting archive',
        status: 'running',
      });
      let result: ReturnType<typeof createEncryptedBackup>;
      try {
        result = createEncryptedBackup({
          reason: 'manual',
          passphraseOverride,
          includeKeys: true,
          persistToDisk: body.persistToDisk !== false,
        });
        updateActivityStep(tenantId, actId, stepId, {
          status: result.externalCopyError ? 'warning' : 'completed',
          detail: result.externalCopyError
            ? `Created ${result.archive.filename} (external copy warning: ${result.externalCopyError})`
            : `Created ${result.archive.filename} (${result.archive.sizeBytes} bytes)`,
        });
        finishActivity(
          tenantId,
          actId,
          result.externalCopyError ? 'warning' : 'completed',
          `Backup saved: ${result.archive.filename}`
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Backup creation failed.';
        updateActivityStep(tenantId, actId, stepId, { status: 'failed', detail: msg });
        finishActivity(tenantId, actId, 'failed', msg);
        throw err;
      }

      const db = getDatabase();
      appendAudit(
        db,
        req.user!,
        'BACKUP_CREATED',
        'Database',
        'global',
        result.archive.filename,
        'Live SQLite + vaulted keys',
        `${result.archive.sizeBytes} bytes (${result.archive.location})`,
        result.externalCopyError
          ? `Backup created locally; external copy warning: ${result.externalCopyError}`
          : 'Manual encrypted .ppbackup archive created (patch binaries excluded)'
      );
      persistDatabase();

      if (body.download) {
        res.setHeader('Content-Type', 'application/octet-stream');
        res.setHeader('Content-Disposition', `attachment; filename="${result.archive.filename}"`);
        res.setHeader('X-Backup-Filename', result.archive.filename);
        res.setHeader('X-Backup-Sha256', result.archive.payloadSha256);
        if (result.externalCopyError) {
          res.setHeader('X-Backup-Warning', encodeURIComponent(result.externalCopyError));
        }
        res.send(result.content);
        return;
      }

      res.json({
        archive: result.archive,
        externalCopyError: result.externalCopyError,
        config: getBackupConfigSummary(),
        archives: listBackupArchives(),
      });
    })
  );

  router.get('/admin/backups/:id/download', requireAdmin, (req: AuthedRequest, res) => {
    if (!ensurePrimaryTenantForInstanceBackup(req, res)) return;
    const id = String(req.params.id || '');
    const resolved = resolveSafeBackupFile(id);
    const db = getDatabase();
    appendAudit(
      db,
      req.user!,
      'BACKUP_DOWNLOADED',
      'Database',
      'global',
      resolved.filename,
      resolved.source,
      'Downloaded',
      'Administrator downloaded encrypted .ppbackup archive'
    );
    persistDatabase();
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${resolved.filename}"`);
    res.sendFile(resolved.filePath);
  });

  router.delete('/admin/backups/:id', requireAdmin, (req: AuthedRequest, res) => {
    if (!ensurePrimaryTenantForInstanceBackup(req, res)) return;
    const id = String(req.params.id || '');
    const removed = deleteLocalBackupArchive(id);
    const db = getDatabase();
    appendAudit(
      db,
      req.user!,
      'BACKUP_DELETED',
      'Database',
      'global',
      removed.filename,
      'Local backup archive',
      'Deleted',
      'Administrator removed local backup archive'
    );
    persistDatabase();
    res.json({ ok: true, filename: removed.filename, archives: listBackupArchives() });
  });

  router.post(
    '/admin/backups/preview',
    requireAdmin,
    asyncHandler(async (req: AuthedRequest, res) => {
      if (!ensurePrimaryTenantForInstanceBackup(req, res)) return;
      if (!checkAuthRateLimit(`backup-preview:${req.ip || 'local'}`, 20, 15 * 60_000)) {
        res.status(429).json({ error: 'Too many backup unlock attempts. Wait a few minutes and retry.' });
        return;
      }
      const body = (req.body || {}) as {
        backupId?: string;
        archiveContent?: string;
        filename?: string;
        passphrase?: string;
      };
      if (typeof body.passphrase !== 'string' || !body.passphrase) {
        res.status(400).json({ error: 'Enter the Backup Passphrase to preview this archive.' });
        return;
      }
      const preview = previewEncryptedBackup({
        backupId: typeof body.backupId === 'string' ? body.backupId : undefined,
        archiveContent: typeof body.archiveContent === 'string' ? body.archiveContent : undefined,
        filename: typeof body.filename === 'string' ? body.filename : undefined,
        passphrase: body.passphrase,
      });
      res.json({ preview });
    })
  );

  router.post(
    '/admin/backups/restore',
    requireAdmin,
    asyncHandler(async (req: AuthedRequest, res) => {
      if (!ensurePrimaryTenantForInstanceBackup(req, res)) return;
      if (!checkAuthRateLimit(`backup-restore:${req.ip || 'local'}`, 10, 15 * 60_000)) {
        res.status(429).json({ error: 'Too many backup restore attempts. Wait a few minutes and retry.' });
        return;
      }
      const body = (req.body || {}) as {
        backupId?: string;
        archiveContent?: string;
        filename?: string;
        passphrase?: string;
        mode?: BackupRestoreMode;
        confirmText?: string;
      };
      if (body.confirmText !== 'RESTORE') {
        res.status(400).json({ error: 'Type RESTORE in capital letters to confirm restoring this backup.' });
        return;
      }
      if (typeof body.passphrase !== 'string' || !body.passphrase) {
        res.status(400).json({ error: 'Enter the Backup Passphrase to unlock this archive.' });
        return;
      }
      const mode: BackupRestoreMode = body.mode === 'data-only' ? 'data-only' : 'full';
      const tenantId = req.tenantId || DEFAULT_TENANT_ID;
      const actId = startActivity(tenantId, {
        kind: 'backup',
        title: 'Backup Restore',
        targetView: 'settings',
        targetLabel: body.filename || body.backupId || 'Uploaded Archive',
        currentStep: 'Verifying and restoring encrypted archive',
        totalCount: 1,
      });
      const stepId = addActivityStep(tenantId, actId, {
        label: `Restoring ${mode} archive`,
        status: 'running',
      });
      try {
        const result = restoreEncryptedBackup({
          backupId: typeof body.backupId === 'string' ? body.backupId : undefined,
          archiveContent: typeof body.archiveContent === 'string' ? body.archiveContent : undefined,
          filename: typeof body.filename === 'string' ? body.filename : undefined,
          passphrase: body.passphrase,
          mode,
          actor: req.user!,
        });
        updateActivityStep(tenantId, actId, stepId, {
          status: 'completed',
          detail: 'Restore completed and verified',
        });
        finishActivity(tenantId, actId, 'completed', 'Backup restore complete');
        res.json({ result });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Backup restore failed.';
        updateActivityStep(tenantId, actId, stepId, { status: 'failed', detail: msg });
        finishActivity(tenantId, actId, 'failed', msg);
        throw err;
      }
    })
  );

  router.get('/admin/backups/missing-patches', requireAdmin, (req: AuthedRequest, res) => {
    const tenantId = req.tenantId || DEFAULT_TENANT_ID;
    res.json({ missingPatches: getMissingPatchBinariesReport(tenantId) });
  });

  return router;
}
