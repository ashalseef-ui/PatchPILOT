import crypto from 'node:crypto';
import fs from 'node:fs';
import { Router } from 'express';
import { resolveRiskSlaTargets } from '../../shared/risk.ts';
import type { Asset, UserAccount, UserRole } from '../../shared/types.ts';
import { dispatchAlertWebhook, validateAlertWebhookUrl } from '../alerts.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import {
  computeAlerts,
  computeDashboardSummary,
  resetDatabase,
  sanitizeForExport,
} from '../engine/reporting.ts';
import { buildFullDatabaseExcelBuffer } from '../exportExcel.ts';
import { diffGovernanceSettings } from '../groupRules.ts';
import {
  type AuthedRequest,
  EMAIL_PATTERN,
  VALID_USER_ROLES,
  abortTenantDomainScans,
  activeDomainScanControllers,
  exportReceipts,
  pruneExportReceipts,
  requireAuth,
  requireRole,
} from '../middleware.ts';
import {
  resolvePatchRepoDir,
  resolveSafeRepoFile,
  validateAndConfigurePatchRepoPath,
} from '../patchRepo.ts';
import {
  bumpUserTokenVersion,
  checkSeatQuota,
  getCurrentTenant,
  getPlatformState,
  persistPlatformState,
  sanitizeUserForClient,
  setUserCredential,
} from '../storage.ts';
import {
  deleteVaultSecret,
  getVaultSecret,
  hashPassword,
  storeVaultSecret,
} from '../vault.ts';

export function createAdminRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  // Alerts & Reports
  router.post(
    '/alerts/:id/acknowledge',
    requireRole(['Administrator', 'Operator', 'Approver', 'Auditor']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const alertId = req.params.id;
      db.acknowledgedAlerts = db.acknowledgedAlerts ?? {};
      const now = new Date().toISOString();
      db.acknowledgedAlerts[alertId] = { by: `${actor.name} (${actor.role})`, at: now };
      appendAudit(
        db,
        actor,
        'ALERT_ACKNOWLEDGED',
        'Alert',
        alertId,
        alertId,
        'Unacknowledged',
        'Acknowledged',
        'Operational alert acknowledged in PatchPilot console'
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
      const { reportType, filters } = req.body as {
        reportType: string;
        filters?: Record<string, string>;
      };

      let headers: string[] = [];
      let rows: Array<Array<string | number>> = [];

      const filterSite = filters?.site && filters.site !== 'ALL' ? filters.site : null;
      const filterDept = filters?.department && filters.department !== 'ALL' ? filters.department : null;
      const filterType = filters?.assetType && filters.assetType !== 'ALL' ? filters.assetType : null;
      const filterSeverity = filters?.severity && filters.severity !== 'ALL' ? filters.severity : null;
      const filterUpdateType = filters?.updateType && filters.updateType !== 'ALL' ? filters.updateType : null;
      const filterRing = filters?.ringId && filters.ringId !== 'ALL' ? filters.ringId : null;
      const filterStatus = filters?.status && filters.status !== 'ALL' ? filters.status : null;
      const filterFrom = filters?.dateFrom ? new Date(filters.dateFrom).getTime() : null;
      const filterTo = filters?.dateTo ? new Date(`${filters.dateTo}T23:59:59Z`).getTime() : null;

      const matchesDateRange = (iso: string | null | undefined) => {
        if (!iso) return true;
        const ts = new Date(iso).getTime();
        if (filterFrom && ts < filterFrom) return false;
        if (filterTo && ts > filterTo) return false;
        return true;
      };

      const matchesAssetFilter = (a: Asset) => {
        if (filterSite && a.site !== filterSite) return false;
        if (filterDept && a.department !== filterDept) return false;
        if (filterType && a.assetType !== filterType) return false;
        if (filterRing && a.ringId !== filterRing) return false;
        return true;
      };

      const assetById = new Map(db.assets.map((x) => [x.id, x]));
      const updateById = new Map(db.updates.map((x) => [x.id, x]));
      const ringById = new Map(db.rings.map((r) => [r.id, r]));
      const deploymentById = new Map(db.deployments.map((d) => [d.id, d]));

      if (reportType === 'missing-updates') {
        headers = ['Hostname', 'Site', 'Department', 'Asset Type', 'Ring', 'Update ID', 'Type', 'Severity', 'KEV', 'Status', 'Evidence'];
        for (const au of db.assetUpdates) {
          if (au.status === 'Compliant' || au.status === 'Not applicable') continue;
          const a = assetById.get(au.assetId);
          const u = updateById.get(au.updateId);
          if (!a || !u || !matchesAssetFilter(a)) continue;
          if (filterSeverity && u.severity !== filterSeverity) continue;
          if (filterUpdateType && u.updateType !== filterUpdateType) continue;
          if (filterStatus && au.status !== filterStatus) continue;
          if (!matchesDateRange(au.updatedAt)) continue;
          const ringName = ringById.get(a.ringId)?.name ?? a.ringId;
          rows.push([
            a.hostname,
            a.site,
            a.department,
            a.assetType,
            ringName,
            u.externalId,
            u.updateType,
            u.severity,
            u.knownExploited ? 'Yes' : 'No',
            au.status,
            au.evidence,
          ]);
        }
      } else if (reportType === 'failed-unreachable') {
        headers = ['Hostname', 'IP Address', 'Site', 'Asset Type', 'Health', 'Last Check-in', 'Discovery Error'];
        for (const a of db.assets) {
          if (!matchesAssetFilter(a)) continue;
          if (a.connectorHealth === 'Healthy') continue;
          rows.push([
            a.hostname,
            a.ipAddresses[0] || '',
            a.site,
            a.assetType,
            a.connectorHealth,
            a.lastCheckInAt || 'Never',
            a.discoveryError || 'Unhealthy connector',
          ]);
        }
      } else if (reportType === 'exclusions') {
        headers = ['Exclusion ID', 'Hostname', 'Update', 'Reason', 'Owner', 'Approved By', 'Expires At', 'Active'];
        for (const e of db.exclusions) {
          const a = assetById.get(e.assetId);
          const u = updateById.get(e.updateId);
          if (a && !matchesAssetFilter(a)) continue;
          rows.push([
            e.id,
            a?.hostname || e.assetId,
            u?.externalId || e.updateId,
            e.reason,
            e.owner,
            e.approvedBy,
            e.expiresAt.slice(0, 10),
            e.active ? 'Active' : 'Revoked',
          ]);
        }
      } else if (reportType === 'approvals') {
        headers = ['Approval ID', 'Deployment', 'Risk Level', 'Status', 'Requester', 'Decisions', 'Maintenance Window'];
        for (const ap of db.approvals) {
          const dep = deploymentById.get(ap.deploymentId);
          rows.push([
            ap.id,
            dep?.name || ap.deploymentId,
            ap.riskLevel,
            ap.status,
            ap.requestedByName,
            ap.decisions.map((d) => `${d.approverName}:${d.decision}`).join(' | '),
            ap.maintenanceWindowSummary,
          ]);
        }
      } else if (reportType === 'eol-inventory') {
        headers = ['Hostname', 'Asset Type', 'Model', 'OS / Firmware', 'Site', 'Support Status', 'EOL Date'];
        for (const a of db.assets) {
          if (!matchesAssetFilter(a)) continue;
          if (a.supportStatus === 'Supported') continue;
          rows.push([
            a.hostname,
            a.assetType,
            a.model,
            a.osOrFirmwareVersion,
            a.site,
            a.supportStatus,
            a.eolDate || 'Unknown',
          ]);
        }
      } else if (reportType === 'deployments') {
        headers = ['Deployment ID', 'Name', 'Status', 'Mode', 'Verified Targets', 'Failed Targets', 'Requester', 'Summary'];
        for (const d of db.deployments) {
          rows.push([
            d.id,
            d.name,
            d.status,
            d.adapterMode,
            d.successCount,
            d.failureCount,
            d.requestedByName,
            d.pausedReason || d.validationSummary,
          ]);
        }
      } else {
        const summary = computeDashboardSummary(db);
        headers = ['Metric', 'Value', 'Context'];
        rows = [
          ['Organization', db.settings.orgName, 'PatchPilot Enterprise'],
          ['Total Assets', summary.totalAssets, `${summary.reachableAssets} reachable, ${summary.unreachableAssets} unreachable, ${summary.staleAssets} stale`],
          ['Overall Compliance %', `${summary.overallCompliancePercent}%`, `${summary.compliantPairs}/${summary.applicableNonExcludedPairs} verified pairs (excludes ${summary.excludedPairs} exclusions)`],
          ['Missing Critical Pairs', summary.missingCriticalCount, `${summary.missingKevCount} known-exploited`],
          ['EOL / Support Ending Soon', summary.eolAssets, 'Assets requiring lifecycle replacement'],
        ];
      }

      const csvLines = [
        headers.map(sanitizeForExport).join(','),
        ...rows.map((r) => r.map(sanitizeForExport).join(',')),
      ];
      const csvContent = csvLines.join('\n');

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
        filename: `patchpilot-${reportType}-${new Date().toISOString().slice(0, 10)}.csv`,
        csv: csvContent,
        rowCount: rows.length,
      });
    }
  );

  // Administrator-only endpoints
  const requireAdmin = requireRole(['Administrator']);

  router.put('/settings', requireAdmin, async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const patch = (req.body || {}) as Partial<typeof db.settings>;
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
    const prevSettings = { ...db.settings };
    if (typeof patch.orgName === 'string' && !patch.orgName.trim()) {
      res.status(400).json({ error: 'Organization name cannot be blank.' });
      return;
    }
    const {
      alertLastDispatchAt: _a,
      alertLastDispatchStatus: _b,
      lastFeedSyncAt: _c,
      ...safePatch
    } = patch;
    if (typeof safePatch.orgName === 'string') {
      safePatch.orgName = safePatch.orgName.trim().slice(0, 120);
    }
    if (typeof safePatch.localPatchRepoPath === 'string') {
      safePatch.localPatchRepoPath = safePatch.localPatchRepoPath.trim();
    }
    if (safePatch.autoSyncFeedsHours !== undefined) {
      const hrs = Number(safePatch.autoSyncFeedsHours);
      safePatch.autoSyncFeedsHours =
        Number.isFinite(hrs) && hrs > 0 ? Math.min(168, Math.round(hrs)) : 0;
    }
    if (safePatch.riskSlaDays !== undefined) {
      safePatch.riskSlaDays = resolveRiskSlaTargets({
        ...db.settings.riskSlaDays,
        ...safePatch.riskSlaDays,
      });
    }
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
  });

  router.post('/alerts/test-webhook', requireAdmin, async (req: AuthedRequest, res) => {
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
      targetUrl,
      result.ok ? `Delivered (HTTP ${result.statusCode})` : result.error || 'Failed',
      'Administrator triggered manual alerting webhook connectivity test'
    );
    persistDatabase();
    if (!result.ok) {
      res.status(400).json({ error: result.error || 'Webhook delivery failed.', result });
      return;
    }
    res.json({ ok: true, result, settings: db.settings });
  });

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
    void activeDomainScanControllers;

    const existingDb = getDatabase();
    let cleanedPatchFiles = 0;
    try {
      const repoDir = resolvePatchRepoDir(existingDb.settings.localPatchRepoPath, tenantId);
      for (const patchFile of existingDb.stagedPatches ?? []) {
        try {
          const safePath = resolveSafeRepoFile(repoDir, patchFile.filename);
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
      `Export receipt consumed for ${receipt.filename}`
    );
    persistDatabase();

    res.json({
      ok: true,
      clearedAt: new Date().toISOString(),
      preservedAdminId: actor.id,
      cleanedPatchFiles,
    });
  });

  // RBAC Users
  router.post('/users', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const { name, email, role, department, password } = (req.body || {}) as Partial<UserAccount> & {
      password?: string;
    };
    if (!name?.trim() || !email?.trim() || !role) {
      res.status(400).json({ error: 'name, email, and role are required.' });
      return;
    }
    if (!VALID_USER_ROLES.includes(role)) {
      res.status(400).json({ error: 'Invalid user role.' });
      return;
    }
    if (!EMAIL_PATTERN.test(email.trim())) {
      res.status(400).json({ error: 'Provide a valid email address.' });
      return;
    }
    if (!password || password.length < 8) {
      res.status(400).json({ error: 'Initial password must be at least 8 characters.' });
      return;
    }
    const quota = checkSeatQuota(tenantId, 1);
    if (!quota.allowed) {
      res.status(402).json({ error: quota.message });
      return;
    }
    const cleanEmail = email.trim().toLowerCase();
    const p = getPlatformState();
    if (db.users.some((u) => u.email.toLowerCase() === cleanEmail) || p.emailIndex[cleanEmail]) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }
    const user: UserAccount = {
      id: `usr-${crypto.randomUUID().slice(0, 8)}`,
      tenantId,
      name: name.trim(),
      email: cleanEmail,
      role,
      department: department?.trim() || 'Operations',
      active: true,
      passwordSet: true,
      lastLoginAt: null,
    };
    db.users.push(user);
    setUserCredential(tenantId, user, hashPassword(password), false);
    appendAudit(
      db,
      actor,
      'USER_CREATED',
      'User',
      user.id,
      `${user.name} (${user.role})`,
      'None',
      `${user.email} (${user.role})`,
      'Administrator provisioned authorized console account with password'
    );
    persistDatabase();
    res.status(201).json({ user: sanitizeUserForClient(user, tenantId) });
  });

  router.patch('/users/:id', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const target = db.users.find((u) => u.id === req.params.id);
    if (!target) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    const { active, role, name, department } = (req.body || {}) as {
      active?: boolean;
      role?: UserRole;
      name?: string;
      department?: string;
    };
    if (typeof role !== 'undefined' && !VALID_USER_ROLES.includes(role)) {
      res.status(400).json({ error: 'Invalid user role.' });
      return;
    }
    if (
      (active === false || (role && role !== 'Administrator')) &&
      target.role === 'Administrator'
    ) {
      const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator').length;
      if (activeAdmins <= 1) {
        res
          .status(400)
          .json({ error: 'Cannot deactivate or demote the last active Administrator account.' });
        return;
      }
    }
    if (active === true && !target.active) {
      const quota = checkSeatQuota(tenantId, 1);
      if (!quota.allowed) {
        res.status(402).json({ error: quota.message });
        return;
      }
    }
    const prev = `${target.name} (${target.department}) · ${target.role}, active=${target.active}`;
    if (typeof name === 'string' && name.trim()) target.name = name.trim().slice(0, 80);
    if (typeof department === 'string' && department.trim()) {
      target.department = department.trim().slice(0, 80);
    }
    const securityChanged =
      (typeof active === 'boolean' && active !== target.active) ||
      Boolean(role && role !== target.role);
    if (typeof active === 'boolean') target.active = active;
    if (role) target.role = role;
    if (securityChanged) {
      bumpUserTokenVersion(tenantId, target.id);
    }
    appendAudit(
      db,
      actor,
      'USER_UPDATED',
      'User',
      target.id,
      target.name,
      prev,
      `${target.name} (${target.department}) · ${target.role}, active=${target.active}`,
      securityChanged
        ? 'Administrator updated user role/status (active sessions revoked)'
        : 'Administrator updated user profile'
    );
    persistDatabase();
    res.json({ user: sanitizeUserForClient(target, tenantId) });
  });

  router.delete('/users/:id', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    if (req.params.id === actor.id) {
      res.status(400).json({ error: 'Cannot delete your own active Administrator account.' });
      return;
    }
    const idx = db.users.findIndex((u) => u.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    const target = db.users[idx];
    if (target.role === 'Administrator' && target.active) {
      const activeAdmins = db.users.filter((u) => u.active && u.role === 'Administrator').length;
      if (activeAdmins <= 1) {
        res.status(400).json({ error: 'Cannot delete the last active Administrator account.' });
        return;
      }
    }
    db.users.splice(idx, 1);
    bumpUserTokenVersion(tenantId, target.id);
    const p = getPlatformState();
    delete p.emailIndex[target.email.trim().toLowerCase()];
    delete p.userCredentials[`${tenantId}:${target.id}`];
    persistPlatformState();
    appendAudit(
      db,
      actor,
      'USER_DELETED',
      'User',
      target.id,
      target.email,
      `${target.name} (${target.role})`,
      'Deleted',
      'Administrator permanently deleted console account'
    );
    persistDatabase();
    res.json({ ok: true });
  });

  // Encrypted Vault Credential References
  router.post('/credentials', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const { name, protocol, scope, secretMaterial } = req.body as {
      name: string;
      protocol: (typeof db.credentialRefs)[number]['protocol'];
      scope: string;
      secretMaterial: string;
    };
    if (!name || !protocol || !secretMaterial) {
      res.status(400).json({ error: 'name, protocol, and secretMaterial are required.' });
      return;
    }
    const vaultKeyId = `vault-${crypto.randomUUID().slice(0, 8)}`;
    const { keyVersion } = storeVaultSecret(vaultKeyId, secretMaterial, tenantId);
    const ref = {
      id: `cred-${crypto.randomUUID().slice(0, 8)}`,
      name: name.trim(),
      protocol,
      scope: scope?.trim() || 'Assigned Site Assets',
      rotatedAt: new Date().toISOString(),
      vaultKeyId,
      secretPresent: true,
      keyVersion,
    };
    db.credentialRefs.unshift(ref);
    appendAudit(
      db,
      actor,
      'CREDENTIAL_REF_CREATED',
      'CredentialRef',
      ref.id,
      ref.name,
      'None',
      `${ref.protocol} (${ref.vaultKeyId} v${keyVersion})`,
      'Encrypted credential reference persisted in server-side vault'
    );
    persistDatabase();
    res.status(201).json({ credentialRef: ref });
  });

  router.post('/credentials/:id/rotate', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const ref = db.credentialRefs.find((c) => c.id === req.params.id);
    if (!ref) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }
    const { secretMaterial } = (req.body || {}) as { secretMaterial?: string };
    if (!secretMaterial || !secretMaterial.trim()) {
      res.status(400).json({ error: 'New secretMaterial is required.' });
      return;
    }
    const { keyVersion } = storeVaultSecret(ref.vaultKeyId, secretMaterial.trim(), tenantId);
    ref.rotatedAt = new Date().toISOString();
    ref.secretPresent = true;
    ref.keyVersion = keyVersion;
    appendAudit(
      db,
      actor,
      'CREDENTIAL_REF_ROTATED',
      'CredentialRef',
      ref.id,
      ref.name,
      'Previous secret version',
      `Vault v${keyVersion}`,
      'Administrator rotated encrypted credential secret'
    );
    persistDatabase();
    res.json({ credentialRef: ref });
  });

  router.delete('/credentials/:id', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const idx = db.credentialRefs.findIndex((c) => c.id === req.params.id);
    if (idx === -1) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }
    const [removed] = db.credentialRefs.splice(idx, 1);
    deleteVaultSecret(removed.vaultKeyId, tenantId);
    for (const a of db.assets) {
      if (a.credentialRefId === removed.id) a.credentialRefId = null;
    }
    appendAudit(
      db,
      actor,
      'CREDENTIAL_REF_DELETED',
      'CredentialRef',
      removed.id,
      removed.name,
      removed.vaultKeyId,
      'Deleted from vault',
      'Administrator removed vaulted credential profile'
    );
    persistDatabase();
    res.json({ ok: true });
  });

  router.patch('/credentials/:id', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const ref = db.credentialRefs.find((c) => c.id === req.params.id);
    if (!ref) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }
    const { name, protocol, scope } = (req.body || {}) as {
      name?: string;
      protocol?: (typeof db.credentialRefs)[number]['protocol'];
      scope?: string;
    };
    const prev = `${ref.name} · ${ref.protocol} · ${ref.scope}`;
    if (name?.trim()) ref.name = name.trim().slice(0, 80);
    if (protocol) ref.protocol = protocol;
    if (typeof scope === 'string' && scope.trim()) ref.scope = scope.trim().slice(0, 120);
    appendAudit(
      db,
      actor,
      'CREDENTIAL_REF_UPDATED',
      'CredentialRef',
      ref.id,
      ref.name,
      prev,
      `${ref.name} · ${ref.protocol} · ${ref.scope}`,
      'Administrator updated credential profile metadata'
    );
    persistDatabase();
    res.json({ credentialRef: ref });
  });

  router.post('/credentials/:id/test', requireAdmin, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const tenantId = req.tenantId!;
    const ref = db.credentialRefs.find((c) => c.id === req.params.id);
    if (!ref) {
      res.status(404).json({ error: 'Credential reference not found.' });
      return;
    }
    const secret = getVaultSecret(ref.vaultKeyId, tenantId);
    const ok = Boolean(secret && secret.length > 0);
    appendAudit(
      db,
      actor,
      ok ? 'CREDENTIAL_REF_TEST_OK' : 'CREDENTIAL_REF_TEST_FAILED',
      'CredentialRef',
      ref.id,
      ref.name,
      ref.vaultKeyId,
      ok ? 'AES-256-GCM decrypt verified (secret withheld)' : 'Vault entry missing or unreadable',
      'Administrator verified vaulted credential integrity'
    );
    persistDatabase();
    if (!ok) {
      res.status(400).json({ error: 'Vaulted secret is missing or cannot be decrypted.' });
      return;
    }
    res.json({
      ok: true,
      keyVersion: ref.keyVersion ?? 1,
      byteLength: Buffer.byteLength(secret!, 'utf8'),
      verifiedAt: new Date().toISOString(),
    });
  });

  return router;
}
