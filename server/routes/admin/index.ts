import crypto from 'node:crypto';
import fs from 'node:fs';
import { Router } from 'express';
import { dispatchAlertWebhook, redactWebhookUrl, validateAlertWebhookUrl } from '../../services/alerts.ts';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import { computeAlerts, resetDatabase, sanitizeForExport } from '../../engine/reporting.ts';
import { resetAuditChainLedger } from '../../logging-audit/index.ts';
import { tryCreatePreClearSafetyBackup } from '../../services/backup/index.ts';
import { buildFullDatabaseExcelBuffer } from '../../services/exportExcel.ts';
import { diffGovernanceSettings } from './settingsHelpers.ts';
import {
  type AuthedRequest,
  abortTenantDomainScans,
  asyncHandler,
  exportReceipts,
  pruneExportReceipts,
  requireAuth,
  requireRole,
} from '../../security/middleware.ts';
import { getVaultDiagnostics, rotateVaultMasterKey } from '../../security/vault.ts';
import {
  resolvePatchRepoDir,
  resolveSafeRepoRelativeFile,
  validateAndConfigurePatchRepoPath,
} from '../../patch-repo/index.ts';
import {
  DEFAULT_TENANT_ID,
  createSqliteBackup,
  getCurrentTenant,
  persistPlatformState,
} from '../../storage/index.ts';
import { buildReportCsvData } from './reportExport.ts';
import { normalizeSettingsPatch } from './settingsHelpers.ts';
import { registerAdminUserRoutes } from './userRoutes.ts';

export function createAdminRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  const requireAdmin = requireRole(['Administrator']);

  router.post(
    '/alerts/:id/acknowledge',
    requireRole(['Administrator', 'Operator', 'Approver', 'Auditor']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const alertId = String(req.params.id || '').trim();
      if (!alertId || alertId.length > 128 || !/^[a-zA-Z0-9._:-]+$/.test(alertId)) {
        res.status(400).json({ error: 'Invalid alert identifier.' });
        return;
      }
      const activeAlerts = computeAlerts(db);
      if (!activeAlerts.some((a) => a.id === alertId)) {
        res.status(404).json({ error: 'Alert not found or no longer active.' });
        return;
      }
      db.acknowledgedAlerts = db.acknowledgedAlerts ?? {};
      db.acknowledgedAlerts[alertId] = {
        by: `${actor.name} (${actor.role})`,
        at: new Date().toISOString(),
      };
      const ackEntries = Object.entries(db.acknowledgedAlerts);
      if (ackEntries.length > 500) {
        ackEntries.sort((a, b) => Date.parse(b[1].at) - Date.parse(a[1].at));
        db.acknowledgedAlerts = Object.fromEntries(ackEntries.slice(0, 500));
      }
      appendAudit(
        db,
        actor,
        'ALERT_ACKNOWLEDGED',
        'Alert',
        alertId,
        alertId,
        'Unacknowledged',
        'Acknowledged',
        'Operational alert acknowledged in SeefPatchPulse console'
      );
      persistDatabase();
      res.json({ ok: true, alerts: computeAlerts(db) });
    }
  );

  router.post(
    '/reports/export-csv',
    requireRole(['Administrator', 'Operator', 'Approver', 'Auditor', 'Read-only user']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const body = (req.body || {}) as {
        reportType?: unknown;
        filters?: Record<string, string>;
      };
      const reportType =
        typeof body.reportType === 'string'
          ? body.reportType.trim().replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64)
          : '';
      if (!reportType) {
        res.status(400).json({ error: 'A valid reportType is required.' });
        return;
      }
      const filters =
        body.filters && typeof body.filters === 'object' && !Array.isArray(body.filters)
          ? body.filters
          : undefined;
      const { headers, rows } = buildReportCsvData(db, reportType, filters);
      const csvContent = [
        headers.map(sanitizeForExport).join(','),
        ...rows.map((r) => r.map(sanitizeForExport).join(',')),
      ].join('\n');

      appendAudit(
        db,
        actor,
        'REPORT_EXPORTED_CSV',
        'Report',
        reportType,
        `CSV Export: ${reportType}`,
        'N/A',
        `${rows.length} rows exported`,
        `Filters: ${JSON.stringify(filters || {})}`
      );
      persistDatabase();

      res.json({
        filename: `seefpatchpulse-${reportType}-${new Date().toISOString().slice(0, 10)}.csv`,
        csv: csvContent,
        rowCount: rows.length,
      });
    }
  );

  router.put('/settings', requireAdmin, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const patch = (req.body || {}) as Partial<typeof db.settings>;

    if (typeof patch.alertWebhookUrl === 'string' && patch.alertWebhookUrl.trim()) {
      try {
        patch.alertWebhookUrl = await validateAlertWebhookUrl(patch.alertWebhookUrl);
      } catch (err) {
        res.status(400).json({
          error:
            err instanceof Error
              ? err.message
              : 'Alert webhook URL must be a valid public HTTPS endpoint.',
        });
        return;
      }
    }
    if (patch.alertWebhookEnabled && !(patch.alertWebhookUrl ?? db.settings.alertWebhookUrl)?.trim()) {
      res.status(400).json({
        error: 'Enter a valid HTTPS webhook URL before enabling webhook alerting.',
      });
      return;
    }
    if (typeof patch.orgName === 'string' && !patch.orgName.trim()) {
      res.status(400).json({ error: 'Organization name cannot be blank.' });
      return;
    }
    if (typeof patch.localPatchRepoPath === 'string') {
      try {
        validateAndConfigurePatchRepoPath(db, patch.localPatchRepoPath, req.tenantId);
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Invalid local patch storage path.',
        });
        return;
      }
    }

    const prevSettings = { ...db.settings };
    const safePatch = normalizeSettingsPatch(patch, db.settings);
    db.settings = { ...db.settings, ...safePatch };
    if (db.settings.requireCentralRepoOnly) {
      db.settings.preferLocalPatchRepo = true;
    }
    if (db.settings.orgName !== prevSettings.orgName && db.settings.orgName.trim()) {
      const tenant = getCurrentTenant();
      if (tenant.name !== db.settings.orgName) {
        tenant.name = db.settings.orgName;
        tenant.updatedAt = new Date().toISOString();
        persistPlatformState();
      }
    }

    const diff = diffGovernanceSettings(prevSettings, db.settings);
    appendAudit(
      db,
      actor,
      'GOVERNANCE_SETTINGS_UPDATED',
      'Settings',
      'global',
      'Governance Policy',
      diff.previousSummary,
      diff.newSummary,
      `Administrator updated ${diff.changedCount} governance setting(s)`
    );
    persistDatabase();
    res.json({ settings: db.settings });
  }));

  router.post('/alerts/test-webhook', requireAdmin, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const { webhookUrl } = (req.body || {}) as { webhookUrl?: string };
    const targetUrl = (webhookUrl ?? db.settings.alertWebhookUrl ?? '').trim();
    if (!targetUrl) {
      res.status(400).json({ error: 'Provide an HTTPS webhook URL to test.' });
      return;
    }
    const result = await dispatchAlertWebhook(db, 'Test Connectivity Check', computeAlerts(db), {
      isTest: true,
      overrideUrl: targetUrl,
    });
    appendAudit(
      db,
      actor,
      result.ok ? 'ALERT_WEBHOOK_TEST_OK' : 'ALERT_WEBHOOK_TEST_FAILED',
      'Alerting',
      'webhook',
      'Test Webhook',
      redactWebhookUrl(targetUrl),
      result.ok ? `Delivered (HTTP ${result.statusCode})` : result.error || 'Failed',
      'Administrator triggered manual alerting webhook connectivity test'
    );
    persistDatabase();
    if (!result.ok) {
      res.status(400).json({ error: result.error || 'Webhook delivery failed.', result });
      return;
    }
    res.json({ ok: true, result, settings: db.settings });
  }));

  router.get('/admin/export-all-excel', requireAdmin, (req: AuthedRequest, res) => {
    pruneExportReceipts();
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const { buffer, filename, sheetCount } = buildFullDatabaseExcelBuffer(
      db,
      `${actor.name} (${actor.email})`
    );
    const receiptToken = crypto.randomBytes(24).toString('base64url');
    exportReceipts.set(receiptToken, {
      tenantId,
      userId: actor.id,
      filename,
      expiresAt: Date.now() + 10 * 60_000,
    });
    appendAudit(
      db,
      actor,
      'DATABASE_FULL_EXCEL_EXPORTED',
      'Database',
      'global',
      filename,
      `${db.assets.length} assets, ${db.installedSoftware.length} software`,
      `${sheetCount} worksheets (${buffer.byteLength} bytes)`,
      'Administrator exported full database Excel backup (single-use reset receipt issued)'
    );
    persistDatabase();
    res.setHeader(
      'Content-Type',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    );
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.setHeader('X-Export-Filename', filename);
    res.setHeader('X-Export-Sheets', String(sheetCount));
    res.setHeader('X-Export-Receipt', receiptToken);
    res.send(buffer);
  });

  router.post('/admin/clear-all', requireAdmin, (req: AuthedRequest, res) => {
    pruneExportReceipts();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const body = (req.body || {}) as { confirmText?: string; exportReceipt?: string };
    if (body.confirmText !== 'CLEAR ALL') {
      res.status(400).json({ error: 'Confirmation phrase must equal "CLEAR ALL".' });
      return;
    }
    const receiptToken = typeof body.exportReceipt === 'string' ? body.exportReceipt.trim() : '';
    const receipt = receiptToken ? exportReceipts.get(receiptToken) : undefined;
    if (
      !receipt ||
      receipt.tenantId !== tenantId ||
      receipt.userId !== actor.id ||
      receipt.expiresAt < Date.now()
    ) {
      res.status(400).json({
        error:
          'A valid, single-use server export receipt is required. Run a full Excel export first.',
      });
      return;
    }
    exportReceipts.delete(receiptToken);
    abortTenantDomainScans(tenantId);

    const existingDb = getDatabase();
    let cleanedPatchFiles = 0;
    try {
      const repoDir = resolvePatchRepoDir(existingDb.settings.localPatchRepoPath, tenantId);
      for (const patchFile of existingDb.stagedPatches ?? []) {
        try {
          const safePath = resolveSafeRepoRelativeFile(
            repoDir,
            patchFile.relativePath || patchFile.filename
          );
          if (fs.existsSync(safePath)) {
            fs.unlinkSync(safePath);
            cleanedPatchFiles++;
          }
        } catch {
          // Skip symlinks or files outside the confined patch repository
        }
      }
    } catch {
      // Ignore invalid legacy repo path while still completing database reset
    }

    const safetyBackup = tryCreatePreClearSafetyBackup();
    resetAuditChainLedger(existingDb, tenantId);
    const fresh = resetDatabase(actor);
    appendAudit(
      fresh,
      actor,
      'STAGED_PATCHES_CLEANED_ON_RESET',
      'PatchRepository',
      'local-repo',
      'Local Patch Storage',
      `${(existingDb.stagedPatches ?? []).length} tracked file(s)`,
      `${cleanedPatchFiles} file(s) deleted from disk`,
      safetyBackup.backupId
        ? `Export receipt consumed for ${receipt.filename}; pre-clear safety backup: ${safetyBackup.backupId}`
        : `Export receipt consumed for ${receipt.filename}`
    );
    persistDatabase();

    res.json({
      ok: true,
      clearedAt: new Date().toISOString(),
      preservedAdminId: actor.id,
      cleanedPatchFiles,
      safetyBackupId: safetyBackup.backupId,
    });
  });

  router.post('/admin/sqlite-backup', requireAdmin, (req: AuthedRequest, res) => {
    if (req.tenantId !== DEFAULT_TENANT_ID) {
      res.status(403).json({
        error: 'Instance-wide SQLite backups can only be created by the primary workspace Administrator.',
      });
      return;
    }
    const actor = req.user!;
    const db = getDatabase();
    try {
      const backup = createSqliteBackup();
      appendAudit(
        db,
        actor,
        'SQLITE_BACKUP_CREATED',
        'Database',
        backup.filename,
        backup.filename,
        'WAL live database',
        `${backup.sizeBytes} bytes`,
        'Administrator created a WAL-safe SQLite backup using VACUUM INTO'
      );
      persistDatabase();
      res.status(201).json({ ok: true, backup });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to create WAL-safe SQLite backup.',
      });
    }
  });

  router.post('/admin/vault/rotate-key', requireAdmin, (req: AuthedRequest, res) => {
    if (req.tenantId !== DEFAULT_TENANT_ID) {
      res.status(403).json({
        error: 'Instance-wide vault master key rotation can only be executed by the primary workspace Administrator.',
      });
      return;
    }
    const actor = req.user!;
    const db = getDatabase();
    const { rotateSessionSecret, rotateConnectorSecret } = (req.body || {}) as {
      rotateSessionSecret?: boolean;
      rotateConnectorSecret?: boolean;
    };
    try {
      const result = rotateVaultMasterKey({
        rotateSessionSecret: Boolean(rotateSessionSecret),
        rotateConnectorSecret: Boolean(rotateConnectorSecret),
      });
      appendAudit(
        db,
        actor,
        'VAULT_MASTER_KEY_ROTATED',
        'Security',
        'vault',
        'Master Key Rotation',
        'Previous vault key version',
        `Rotated ${result.rotatedCount} encrypted secret(s)`,
        `sessionRotated=${result.sessionSecretRotated}, connectorRotated=${result.connectorSecretRotated}`
      );
      persistDatabase();
      res.json({
        ok: true,
        rotatedCount: result.rotatedCount,
        rotatedAt: result.rotatedAt,
        sessionSecretRotated: result.sessionSecretRotated,
        connectorSecretRotated: result.connectorSecretRotated,
        diagnostics: getVaultDiagnostics(),
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Vault master key rotation failed.',
      });
    }
  });

  registerAdminUserRoutes(router, requireAdmin);

  return router;
}
