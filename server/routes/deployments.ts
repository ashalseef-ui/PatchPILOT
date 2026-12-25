import crypto from 'node:crypto';
import { Router } from 'express';
import { isValidIanaTimeZone } from '../../shared/maintenance.ts';
import type { ApprovalRequest, DeploymentTarget } from '../../shared/types.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters.ts';
import {
  appendAudit,
  getDatabase,
  persistDatabase,
  requireVaultCredentials,
} from '../engine/context.ts';
import {
  cancelDeferredInstallRetries,
  executeDeploymentRollback,
  isDeploymentCredentialReentryRequired,
  isTransportSupportedForAsset,
  markDeploymentEphemeralCredentials,
  orchestratePostPatchReboots,
  retrySaveDeployment,
  runDeploymentExecution,
  verifyRebootedDeployment,
} from '../engine/deployments.ts';
import { sendWakeOnLanPacket } from '../services/wol.ts';
import { WORKFLOW_LIMITS } from '../../shared/workflowLimits.ts';
import {
  applyApprovalDecision,
  countActiveEligibleApprovers,
  determineApprovalRequirement,
  evaluateDeploymentReadiness,
  hasRecentVerifiedBackup,
  validateMaintenanceWindowEligibility,
} from '../engine/gates.ts';
import {
  type AuthedRequest,
  asyncHandler,
  requireAuth,
  requireRole,
  triggerAlertWebhookAsync,
} from '../security/middleware.ts';
import { findVerifiedStagedPatchForUpdate } from '../patchRepo.ts';
import { parseOptionalTargetAssetIds, resolveActionCredentials } from './actionHelpers.ts';

export function createDeploymentsRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  // Deployment Readiness Check
  router.get('/deployments/readiness-check', (req, res) => {
    const db = getDatabase();
    const { updateId, assetIds } = req.query as {
      updateId?: string;
      assetIds?: string;
    };
    if (!updateId) {
      res.status(400).json({ error: 'updateId is required.' });
      return;
    }
    const parsedIds =
      typeof assetIds === 'string' && assetIds.trim()
        ? assetIds
            .split(',')
            .map((id) => id.trim())
            .filter(Boolean)
        : undefined;
    const report = evaluateDeploymentReadiness(db, updateId, parsedIds);
    res.json(report);
  });

  // Pre-credential transport & reachability check (Fix #18, #20, #6)
  router.post('/deployments/:id/preflight-targets', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const dep = db.deployments.find((d) => d.id === req.params.id);
    if (!dep) {
      res.status(404).json({ error: 'Deployment not found.' });
      return;
    }
    const targets = db.deploymentTargets.filter((t) => t.deploymentId === dep.id);
    const results = targets.map((t) => {
      const asset = db.assets.find((a) => a.id === t.assetId);
      if (!asset) {
        return {
          assetId: t.assetId,
          hostname: t.assetId,
          state: 'unsupported' as const,
          reason: 'Asset record no longer exists.',
          macAddress: null,
          canWol: false,
        };
      }
      const tr = isTransportSupportedForAsset(db, asset);
      if (!tr.supported) {
        return {
          assetId: asset.id,
          hostname: asset.hostname,
          state: 'unsupported' as const,
          reason: tr.reason || 'Unsupported transport',
          macAddress: asset.macAddress || null,
          canWol: false,
        };
      }
      const isOffline = asset.connectorHealth === 'Unreachable' || asset.connectorHealth === 'Stale';
      if (isOffline) {
        return {
          assetId: asset.id,
          hostname: asset.hostname,
          state: 'offline' as const,
          reason: `Device is currently ${asset.connectorHealth}.`,
          macAddress: asset.macAddress || null,
          canWol: Boolean(asset.macAddress?.trim()),
        };
      }
      return {
        assetId: asset.id,
        hostname: asset.hostname,
        state: 'online' as const,
        reason: null,
        macAddress: asset.macAddress || null,
        canWol: false,
      };
    });
    res.json({
      deploymentId: dep.id,
      requiresCredentialReentry: isDeploymentCredentialReentryRequired(dep),
      targets: results,
    });
  });

  // Wake-on-LAN trigger for offline targets (Fix #20)
  router.post(
    '/deployments/:id/wol',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const dep = db.deployments.find((d) => d.id === req.params.id);
      if (!dep) {
        res.status(404).json({ error: 'Deployment not found.' });
        return;
      }
      const { assetIds } = (req.body || {}) as { assetIds?: string[] };
      const targetFilter = Array.isArray(assetIds) && assetIds.length > 0 ? new Set(assetIds) : null;
      const targets = db.deploymentTargets.filter(
        (t) => t.deploymentId === dep.id && (!targetFilter || targetFilter.has(t.assetId))
      );
      const nowMs = Date.now();
      const deadlineIso = new Date(nowMs + WORKFLOW_LIMITS.WOL_WAIT_TIMEOUT_MS).toISOString();
      const results: Array<{ assetId: string; hostname: string; mac: string; success: boolean; error?: string; deadlineAt: string }> = [];

      for (const t of targets) {
        const asset = db.assets.find((a) => a.id === t.assetId);
        if (!asset || !asset.macAddress?.trim()) continue;
        const wolRes = await sendWakeOnLanPacket(asset.macAddress);
        t.status = wolRes.success ? 'Waiting WoL' : 'Failed';
        t.wolAttemptedAt = new Date(nowMs).toISOString();
        t.wolDeadlineAt = wolRes.success ? deadlineIso : null;
        t.lastError = wolRes.success ? `Waiting up to 3 min for ${asset.hostname} to wake.` : wolRes.error || 'WoL failed';
        results.push({
          assetId: asset.id,
          hostname: asset.hostname,
          mac: asset.macAddress,
          success: wolRes.success,
          error: wolRes.error,
          deadlineAt: deadlineIso,
        });
      }
      appendAudit(
        db,
        actor,
        'DEPLOYMENT_WOL_SENT',
        'Deployment',
        dep.id,
        dep.name,
        'Offline targets',
        `${results.filter((r) => r.success).length}/${results.length} WoL packet(s) sent`,
        'Wake-on-LAN triggered with 3-minute wait window'
      );
      persistDatabase();
      res.json({ ok: true, results, timeoutMs: WORKFLOW_LIMITS.WOL_WAIT_TIMEOUT_MS });
    })
  );

  // Immediate audit when user cancels confirm or credential popup (Fix #16)
  router.post(
    '/deployments/:id/cancel-confirm',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const dep = db.deployments.find((d) => d.id === req.params.id);
      if (!dep) {
        res.status(404).json({ error: 'Deployment not found.' });
        return;
      }
      const { stage } = (req.body || {}) as { stage?: string };
      appendAudit(
        db,
        actor,
        'DEPLOYMENT_CONFIRM_CANCELLED',
        'Deployment',
        dep.id,
        dep.name,
        dep.status,
        'Cancelled before execution',
        `User cancelled at ${stage || 'confirmation'} step; nothing executed and selections kept`
      );
      persistDatabase();
      res.json({ ok: true });
    }
  );

  // Save-only retry for Unsaved deployment results (Fix #19)
  router.post(
    '/deployments/:id/retry-save',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const outcome = retrySaveDeployment(req.tenantId!, req.params.id, req.user!);
      if (!outcome.ok) {
        res.status(outcome.status).json({ error: outcome.error });
        return;
      }
      res.json({ ok: true, deployment: outcome.deployment });
    }
  );

  // Approvals
  router.post(
    '/approvals/:id/decide',
    requireRole(['Administrator', 'Approver']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { decision, comment } = (req.body || {}) as {
        decision?: 'Approved' | 'Rejected';
        comment?: string;
      };
      if (decision !== 'Approved' && decision !== 'Rejected') {
        res.status(400).json({ error: 'decision must be "Approved" or "Rejected".' });
        return;
      }
      const approval = db.approvals.find((a) => a.id === req.params.id);
      if (!approval) {
        res.status(404).json({ error: 'Approval request not found.' });
        return;
      }
      const outcome = applyApprovalDecision(db, approval, actor, decision, comment);
      if (!outcome.ok) {
        res.status(outcome.statusCode).json({ error: outcome.error });
        return;
      }
      persistDatabase();

      res.json({ approval: outcome.approval, deployment: outcome.deployment });
    }
  );

  // Cancel queued deployment
  router.post(
    '/deployments/:id/cancel',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const deployment = db.deployments.find((d) => d.id === req.params.id);
      if (!deployment) {
        res.status(404).json({ error: 'Deployment not found.' });
        return;
      }
      const prevStatus = deployment.status;
      const nowCancel = new Date().toISOString();
      deployment.status = 'Cancelled';
      deployment.completedAt = nowCancel;
      deployment.pausedReason = `Cancelled by ${actor.name} without marking pending targets successful.`;
      cancelDeferredInstallRetries(deployment.id);

      for (const j of db.jobs) {
        if (j.deploymentId === deployment.id && (j.state === 'Queued' || j.state === 'Running')) {
          j.state = 'Cancelled';
          j.updatedAt = nowCancel;
        }
      }
      for (const t of db.deploymentTargets.filter((x) => x.deploymentId === deployment.id)) {
        if (t.status === 'Queued' || t.status === 'Paused' || t.status === 'Installing') {
          t.status = 'Cancelled';
          t.lastError = 'Cancelled before verified completion';
          const au = db.assetUpdates.find(
            (x) => x.assetId === t.assetId && x.updateId === deployment.updateId
          );
          if (au && au.status === 'Scheduled') {
            au.status = 'Pending';
            au.updatedAt = nowCancel;
          }
        }
      }

      appendAudit(
        db,
        actor,
        'DEPLOYMENT_CANCELLED',
        'Deployment',
        deployment.id,
        deployment.name,
        prevStatus,
        'Cancelled',
        'Pending jobs cancelled without marking targets compliant'
      );
      persistDatabase();
      res.json({ deployment });
    }
  );

  // Deployment, backup, and maintenance-window mutations
  const requireWritableOp = [requireRole(['Administrator', 'Operator'])];

  router.post('/backups/capture', ...requireWritableOp, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    if (!requireVaultCredentials(db, req.tenantId!, res)) return;
    const { assetIds } = (req.body || {}) as { assetIds?: string[] };
    if (!Array.isArray(assetIds) || assetIds.length === 0) {
      res.status(400).json({ error: 'assetIds required.' });
      return;
    }
    const created = [];
    const errors: string[] = [];

    for (const aid of assetIds) {
      const asset = db.assets.find((a) => a.id === aid);
      if (!asset) continue;
      const adapter = resolveAdapterForAsset(asset);
      if (!adapter.captureBackup) {
        errors.push(`${asset.hostname}: adapter does not support config backup`);
        continue;
      }
      const bRes = await adapter.captureBackup(asset, actor.name);
      if (bRes.success && bRes.backup) {
        const rec = { id: `bak-${crypto.randomUUID().slice(0, 8)}`, ...bRes.backup };
        db.configurationBackups.unshift(rec);
        created.push(rec);
        appendAudit(
          db,
          actor,
          'CONFIG_BACKUP_CAPTURED',
          'Asset',
          asset.id,
          asset.hostname,
          'Missing / Aged',
          `Verified (${rec.id})`,
          'Pre-change configuration backup captured and SHA-256 verified'
        );
      } else {
        errors.push(bRes.error ?? `${asset.hostname}: backup failed`);
      }
    }
    persistDatabase();
    res.status(201).json({ created, errors });
  }));

  router.post('/maintenance-windows', ...requireWritableOp, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const body = (req.body || {}) as Partial<(typeof db.maintenanceWindows)[number]>;
    if (!body.name || !body.assetGroup || !body.startTime || !body.endTime) {
      res.status(400).json({ error: 'name, assetGroup, startTime, and endTime are required.' });
      return;
    }
    const isValidTime = (v: string): boolean => {
      const m = /^(\d{1,2}):(\d{2})$/.exec(v.trim());
      if (!m) return false;
      const hh = Number(m[1]);
      const mm = Number(m[2]);
      return Number.isInteger(hh) && Number.isInteger(mm) && hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59;
    };
    if (!isValidTime(body.startTime) || !isValidTime(body.endTime)) {
      res.status(400).json({ error: 'startTime and endTime must use 24-hour HH:MM format.' });
      return;
    }
    const timezone = (body.timezone || 'America/New_York').trim();
    if (!isValidIanaTimeZone(timezone)) {
      res.status(400).json({ error: `Unrecognized IANA timezone "${timezone}".` });
      return;
    }
    const maxConcRaw = Number(body.maxConcurrentJobs ?? 5);
    const maxConcurrentJobs = Number.isFinite(maxConcRaw)
      ? Math.max(1, Math.min(50, Math.round(maxConcRaw)))
      : 5;
    const failPctRaw = Number(body.failureThresholdPercent ?? 20);
    const failureThresholdPercent = Number.isFinite(failPctRaw)
      ? Math.max(1, Math.min(100, Math.round(failPctRaw)))
      : 20;
    const blackoutDates = Array.isArray(body.blackoutDates)
      ? body.blackoutDates.map((d) => String(d).trim()).filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d))
      : [];

    const win = {
      id: `mw-${crypto.randomUUID().slice(0, 8)}`,
      name: body.name.trim().slice(0, 120),
      assetGroup: body.assetGroup.trim().slice(0, 120),
      recurrence: body.recurrence || 'Weekly',
      dayOfWeek: (body.dayOfWeek || 'Sunday').trim().slice(0, 64),
      startTime: body.startTime.trim(),
      endTime: body.endTime.trim(),
      nextRunAt: body.nextRunAt || new Date(Date.now() + 86400_000).toISOString(),
      timezone,
      blackoutDates,
      maxConcurrentJobs,
      preHealthChecks: body.preHealthChecks || ['Connector reachable', 'Disk space check'],
      postHealthChecks: body.postHealthChecks || ['Verification scan'],
      failureThresholdPercent,
      rebootCoordination: body.rebootCoordination || 'Staggered',
      sequencingStrategy: body.sequencingStrategy || 'Rolling',
      active: true,
    };
    db.maintenanceWindows.unshift(win);
    appendAudit(
      db,
      actor,
      'MAINTENANCE_WINDOW_CREATED',
      'MaintenanceWindow',
      win.id,
      win.name,
      'None',
      `${win.dayOfWeek} ${win.startTime}-${win.endTime} ${win.timezone}`,
      'Maintenance schedule configured'
    );
    persistDatabase();
    res.status(201).json({ maintenanceWindow: win });
  });

  router.patch('/maintenance-windows/:id', ...requireWritableOp, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const win = db.maintenanceWindows.find((m) => m.id === req.params.id);
    if (!win) {
      res.status(404).json({ error: 'Maintenance window not found.' });
      return;
    }
    const { active, blackoutDates, maxConcurrentJobs, sequencingStrategy } = (req.body || {}) as {
      active?: boolean;
      blackoutDates?: string[];
      maxConcurrentJobs?: number;
      sequencingStrategy?: (typeof db.maintenanceWindows)[number]['sequencingStrategy'];
    };
    const prev = `active=${win.active}, blackouts=${win.blackoutDates.join(',') || 'none'}, maxConc=${win.maxConcurrentJobs}, seq=${win.sequencingStrategy}`;
    if (typeof active === 'boolean') win.active = active;
    if (Array.isArray(blackoutDates)) {
      win.blackoutDates = blackoutDates
        .map((d) => String(d).trim())
        .filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d));
    }
    if (typeof maxConcurrentJobs === 'number' && Number.isFinite(maxConcurrentJobs)) {
      win.maxConcurrentJobs = Math.max(1, Math.min(50, Math.round(maxConcurrentJobs)));
    }
    if (
      sequencingStrategy &&
      ['Parallel', 'Rolling', 'Redundant-Pair', 'Controller-Failover'].includes(
        sequencingStrategy
      )
    ) {
      win.sequencingStrategy = sequencingStrategy;
    }
    const nextState = `active=${win.active}, blackouts=${win.blackoutDates.join(',') || 'none'}, maxConc=${win.maxConcurrentJobs}, seq=${win.sequencingStrategy}`;
    appendAudit(
      db,
      actor,
      'MAINTENANCE_WINDOW_UPDATED',
      'MaintenanceWindow',
      win.id,
      win.name,
      prev,
      nextState,
      'Operator updated maintenance window controls'
    );
    persistDatabase();
    res.json({ maintenanceWindow: win });
  });

  router.post('/deployments', ...requireWritableOp, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const {
      name,
      updateId,
      targetAssetIds,
      maintenanceWindowId,
      outsideWindowOverride,
      overrideReason,
      rollbackPlan,
    } = (req.body || {}) as {
      name?: string;
      updateId?: string;
      targetAssetIds?: string[];
      maintenanceWindowId?: string | null;
      outsideWindowOverride?: boolean;
      overrideReason?: string;
      rollbackPlan?: string;
    };

    const update = updateId ? db.updates.find((u) => u.id === updateId) : undefined;
    if (!update) {
      res.status(400).json({ error: 'Valid updateId is required.' });
      return;
    }

    if (outsideWindowOverride && actor.role !== 'Administrator') {
      res.status(403).json({
        error: 'Outside-window override requires Administrator permission.',
      });
      return;
    }
    if (outsideWindowOverride && (!overrideReason?.trim() || overrideReason.trim().length < 5)) {
      res.status(400).json({
        error: 'Provide a clear justification (at least 5 characters) when using an outside-window override.',
      });
      return;
    }
    const effectiveOverrideReason = outsideWindowOverride ? overrideReason!.trim() : null;

    const candidateAssets =
      targetAssetIds && targetAssetIds.length > 0
        ? db.assets.filter((a) => targetAssetIds.includes(a.id))
        : db.assets.filter((a) => {
            const au = db.assetUpdates.find((x) => x.assetId === a.id && x.updateId === updateId);
            return Boolean(
              au &&
                au.status !== 'Not applicable' &&
                au.status !== 'Excluded' &&
                au.status !== 'Not assessed'
            );
          });

    if (candidateAssets.length === 0) {
      const reason =
        db.assets.length === 0
          ? 'No devices are enrolled yet. Add or scan devices before scheduling a deployment.'
          : targetAssetIds && targetAssetIds.length > 0
            ? 'None of the selected devices were found.'
            : `No devices are currently eligible for ${update.externalId} (they are excluded, not applicable, or not yet scanned). Select specific devices manually or run a scan first.`;
      res.status(400).json({ error: reason });
      return;
    }

    const isFirmware = update.updateType === 'Firmware';
    if (isFirmware && db.settings.requireBackupBeforeFirmware) {
      const missingBackups = candidateAssets.filter(
        (a) =>
          ['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType) &&
          !hasRecentVerifiedBackup(db, a.id)
      );
      if (missingBackups.length > 0) {
        res.status(400).json({
          error: `Pre-change configuration backup required before scheduling firmware for: ${missingBackups
            .map((a) => a.hostname)
            .join(', ')}. Capture backups first.`,
        });
        return;
      }
    }

    if (update.prerequisites.length > 0) {
      for (const asset of candidateAssets) {
        for (const preExtId of update.prerequisites) {
          const preUpd = db.updates.find((u) => u.externalId === preExtId);
          const preAu = preUpd
            ? db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === preUpd.id)
            : null;
          if (preAu && preAu.status !== 'Compliant') {
            res.status(400).json({
              error: `Prerequisite blocked: ${asset.hostname} must install ${preExtId} before ${update.externalId}.`,
            });
            return;
          }
        }
      }
    }

    if (
      db.settings.requireCentralRepoOnly &&
      !findVerifiedStagedPatchForUpdate(db, update.id, req.tenantId!)
    ) {
      res.status(400).json({
        error: `Central repository enforcement is enabled, but no SHA-256 verified artifact for ${update.externalId} was found in "${db.settings.localPatchRepoPath}". Stage or collect the package before scheduling.`,
      });
      return;
    }

    const mw = maintenanceWindowId
      ? db.maintenanceWindows.find((m) => m.id === maintenanceWindowId)
      : null;
    if (maintenanceWindowId && !outsideWindowOverride && !mw) {
      res.status(404).json({ error: 'Selected maintenance window not found.' });
      return;
    }
    const winCheck = validateMaintenanceWindowEligibility(
      mw,
      Boolean(outsideWindowOverride),
      undefined,
      { checkTimeWindow: false }
    );
    if (!winCheck.valid) {
      res.status(400).json({ error: winCheck.reason });
      return;
    }

    const { riskLevel, requiredApprovals } = determineApprovalRequirement(
      db,
      update.id,
      candidateAssets
    );
    const eligibleApproverCount = countActiveEligibleApprovers(db);
    const dualControlPending = eligibleApproverCount >= 2 && requiredApprovals === 2;
    const effectiveRequiredApprovals: 1 | 2 = dualControlPending ? 2 : 1;
    const dualControlNote = dualControlPending
      ? `Requires ${effectiveRequiredApprovals} independent approval(s) before execution`
      : eligibleApproverCount >= 2
        ? `Requires ${requiredApprovals} approval(s)`
        : 'Single active approver configured';
    const slotNote = winCheck.slotNotice ? ` · ${winCheck.slotNotice}` : '';

    const depId = `dep-${crypto.randomUUID().slice(0, 8)}`;

    const allLocal = candidateAssets.every((a) => isLocalHostAsset(a));
    const hasOnlineConn = candidateAssets.some((a) =>
      db.connectors.some((c) => c.id === a.connectorId && c.status === 'Online')
    );
    const adapterMode: 'Local Host Agent' | 'On-Premises Connector' | 'Direct Network Probe' = allLocal
      ? 'Local Host Agent'
      : hasOnlineConn
        ? 'On-Premises Connector'
        : 'Direct Network Probe';

    const nowIso = new Date().toISOString();
    const depName = name?.trim() || `${update.externalId} → ${candidateAssets.length} device(s)`;
    const deployment = {
      id: depId,
      name: depName,
      updateId: update.id,
      maintenanceWindowId: mw?.id ?? null,
      status: dualControlPending ? ('Paused' as const) : ('Queued' as const),
      requestedByUserId: actor.id,
      requestedByName: actor.name,
      outsideWindowOverride: Boolean(outsideWindowOverride),
      overrideReason: effectiveOverrideReason,
      requirePreBackup: isFirmware,
      adapterMode,
      createdAt: nowIso,
      startedAt: null,
      completedAt: null,
      failureCount: 0,
      successCount: 0,
      pausedReason: dualControlPending
        ? `Awaiting independent second sign-off (${dualControlNote}).`
        : null,
      rollbackPlan:
        rollbackPlan?.trim() ||
        (isFirmware
          ? 'Revert bootvar to prior firmware image and restore verified running-config backup.'
          : 'Revert package version via OS package manager or restore VM snapshot.'),
      validationSummary: `${candidateAssets.length} target device(s) via ${adapterMode} · ${dualControlNote}.${slotNote}`,
    };

    db.deployments.unshift(deployment);

    for (const asset of candidateAssets) {
      const latestBak = db.configurationBackups.find(
        (b) => b.assetId === asset.id && b.status === 'Verified'
      );
      const target: DeploymentTarget = {
        id: `dt-${crypto.randomUUID().slice(0, 8)}`,
        deploymentId: depId,
        assetId: asset.id,
        status: 'Queued',
        progressPercent: 0,
        preBackupId: latestBak?.id ?? null,
        attempts: 0,
        lastError: null,
        verifiedByScanAt: null,
      };
      db.deploymentTargets.push(target);

      const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === update.id);
      if (au && au.status === 'Pending') {
        au.status = 'Scheduled';
        au.updatedAt = nowIso;
      }
    }

    const approval: ApprovalRequest = {
      id: `apr-${crypto.randomUUID().slice(0, 8)}`,
      deploymentId: depId,
      updateId: update.id,
      targetCount: candidateAssets.length,
      riskLevel,
      requiredApprovals: effectiveRequiredApprovals,
      status: dualControlPending ? 'Pending' : 'Approved',
      requestedByUserId: actor.id,
      requestedByName: actor.name,
      requestedAt: nowIso,
      proposedTargetsSummary: candidateAssets.map((a) => a.hostname).join(', '),
      maintenanceWindowSummary: mw
        ? `${mw.name} (${mw.dayOfWeek} ${mw.startTime}-${mw.endTime})`
        : 'Direct rollout (immediate)',
      rollbackPlan: deployment.rollbackPlan,
      validationResults: `Risk: ${riskLevel} · ${dualControlNote} · Unreachable targets in batch: ${
        candidateAssets.filter((a) => a.connectorHealth !== 'Healthy').length
      }`,
      decisions: dualControlPending
        ? []
        : [
            {
              approverUserId: actor.id,
              approverName: actor.name,
              approverRole: actor.role,
              decision: 'Approved',
              comment: 'Direct rollout queued',
              decidedAt: nowIso,
            },
          ],
    };
    db.approvals.unshift(approval);

    appendAudit(
      db,
      actor,
      outsideWindowOverride ? 'DEPLOYMENT_CREATED_OVERRIDE' : 'DEPLOYMENT_CREATED',
      'Deployment',
      depId,
      depName,
      'None',
      `${deployment.status} (${riskLevel})`,
      outsideWindowOverride ? effectiveOverrideReason! : `Scheduled for ${candidateAssets.length} device(s)`
    );
    persistDatabase();

    res.status(201).json({ deployment, approval });
  });

  router.post('/deployments/:id/execute', ...requireWritableOp, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const { credentialRefId, domainUsername, domainPassword, targetAssetIds, dryRun } = (req.body || {}) as {
      credentialRefId?: string;
      domainUsername?: string;
      domainPassword?: string;
      targetAssetIds?: unknown;
      dryRun?: boolean;
    };

    const targetIdsCheck = parseOptionalTargetAssetIds(
      targetAssetIds,
      res,
      'Select at least one target device to install.'
    );
    if (!targetIdsCheck.ok) return;
    const validatedTargetAssetIds = targetIdsCheck.targetAssetIds;

    if (dryRun === true) {
      const dep = db.deployments.find((d) => d.id === req.params.id);
      if (!dep) {
        res.status(404).json({ error: 'Deployment not found.' });
        return;
      }
      const approval = db.approvals.find((a) => a.deploymentId === dep.id);
      const selectedSet = validatedTargetAssetIds ? new Set(validatedTargetAssetIds) : null;
      const targetRows = db.deploymentTargets.filter(
        (t) => t.deploymentId === dep.id && (!selectedSet || selectedSet.has(t.assetId))
      );
      const assetIds = targetRows.map((t) => t.assetId);
      const readiness = evaluateDeploymentReadiness(db, dep.updateId, assetIds);
      const mw = dep.maintenanceWindowId
        ? db.maintenanceWindows.find((w) => w.id === dep.maintenanceWindowId) || null
        : null;
      const mwCheck = mw
        ? validateMaintenanceWindowEligibility(mw, dep.outsideWindowOverride)
        : { valid: true as const };
      const staged = findVerifiedStagedPatchForUpdate(db, dep.updateId, req.tenantId!);
      const blockedReasons: string[] = [];
      if (approval && approval.status !== 'Approved') {
        blockedReasons.push(`Approval status is ${approval.status} (must be Approved before execution).`);
      }
      if (!mwCheck.valid && mwCheck.reason) {
        blockedReasons.push(mwCheck.reason);
      }
      if (readiness.missingStagedRepoArtifact) {
        blockedReasons.push(readiness.missingStagedRepoArtifact);
      }
      if (readiness.missingBackupAssets.length > 0) {
        blockedReasons.push(
          `${readiness.missingBackupAssets.length} target(s) missing a recent verified backup.`
        );
      }
      if (readiness.pendingPrerequisites.length > 0) {
        blockedReasons.push(...readiness.pendingPrerequisites);
      }

      const targetPlan = targetRows.map((t) => {
        const asset = db.assets.find((a) => a.id === t.assetId);
        const adapter = asset ? resolveAdapterForAsset(asset) : null;
        return {
          assetId: t.assetId,
          hostname: asset?.hostname || t.assetId,
          currentStatus: t.status,
          connectorHealth: asset?.connectorHealth || 'Unknown',
          executionPath: asset ? (isLocalHostAsset(asset) ? 'local' : adapter ? 'adapter' : 'connector') : 'unknown',
          stagedArtifact: staged ? staged.record.filename : null,
          wouldRun: Boolean(asset && asset.connectorHealth !== 'Unreachable' && asset.connectorHealth !== 'Stale' && blockedReasons.length === 0),
        };
      });

      res.json({
        dryRun: true,
        deploymentId: dep.id,
        deploymentName: dep.name,
        wouldExecute: blockedReasons.length === 0 && targetPlan.some((p) => p.wouldRun),
        blockedReasons,
        readiness,
        stagedPatch: staged
          ? {
              filename: staged.record.filename,
              sha256: staged.record.sha256,
              sizeBytes: staged.record.sizeBytes,
            }
          : null,
        targetPlan,
      });
      return;
    }

    const resolvedCreds = resolveActionCredentials(db, req.tenantId!, res, {
      credentialRefId,
      domainUsername,
      domainPassword,
    });
    if (!resolvedCreds) return;
    const { overrideCredentialRefId: overrideCredId, ephemeralDomainCtx } = resolvedCreds;
    if (ephemeralDomainCtx) {
      markDeploymentEphemeralCredentials(req.params.id);
    }
    try {
      const result = await runDeploymentExecution(db, req.params.id, actor, {
        tenantId: req.tenantId!,
        overrideCredentialRefId: overrideCredId,
        ephemeralDomainCtx,
        targetAssetIds: validatedTargetAssetIds,
        enforceTransportSupport: true,
      });
      if (
        result.deployment.status === 'Failed' ||
        result.deployment.status === 'Paused' ||
        result.deployment.status === 'Partially Completed' ||
        result.deployment.status === 'Unsaved'
      ) {
        triggerAlertWebhookAsync(
          req.tenantId!,
          `Deployment ${result.deployment.status}: ${result.deployment.name}`,
          'Deployment',
          actor
        );
      }
      res.json({
        ...result,
        executionSummary: result.deployment.executionSummary ?? null,
      });
    } catch (err) {
      const typedErr = err as Error & { code?: string };
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Execution failed',
        code: typedErr.code,
      });
    }
  }));

  router.post('/deployments/:id/reboot-verify', ...requireWritableOp, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const { credentialRefId, domainUsername, domainPassword } = (req.body || {}) as {
      credentialRefId?: string;
      domainUsername?: string;
      domainPassword?: string;
    };
    const resolvedCreds = resolveActionCredentials(db, req.tenantId!, res, {
      credentialRefId,
      domainUsername,
      domainPassword,
    });
    if (!resolvedCreds) return;
    const { overrideCredentialRefId: overrideCredId, ephemeralDomainCtx } = resolvedCreds;
    try {
      const result = await verifyRebootedDeployment(db, req.params.id, actor, {
        tenantId: req.tenantId!,
        overrideCredentialRefId: overrideCredId,
        ephemeralDomainCtx,
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Reboot verification failed' });
    }
  }));

  router.post('/deployments/:id/reboot-orchestrate', ...requireWritableOp, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const {
      strategy,
      delaySeconds,
      batchSize,
      overrideSuppress,
      targetAssetIds,
      credentialRefId,
      domainUsername,
      domainPassword,
    } = (req.body || {}) as {
      strategy?: unknown;
      delaySeconds?: unknown;
      batchSize?: unknown;
      overrideSuppress?: unknown;
      targetAssetIds?: unknown;
      credentialRefId?: string;
      domainUsername?: string;
      domainPassword?: string;
    };

    const validStrategy =
      strategy === 'Immediate' || strategy === 'VerifyOnly' || strategy === 'Staggered'
        ? strategy
        : strategy === undefined
          ? 'Staggered'
          : null;
    if (!validStrategy) {
      res.status(400).json({ error: 'strategy must be Staggered, Immediate, or VerifyOnly.' });
      return;
    }

    if (db.settings.requireRebootApproval && !(req.body || {}).approvedReboot) {
      res.status(400).json({
        error: 'Reboot approval required: This deployment requires system restarts. Confirm reboot approval before launching restart wave.',
        requiresRebootApproval: true,
      });
      return;
    }

    const targetIdsCheck = parseOptionalTargetAssetIds(
      targetAssetIds,
      res,
      'Select at least one reboot-pending target device.'
    );
    if (!targetIdsCheck.ok) return;

    const parsedDelay =
      delaySeconds !== undefined ? Math.max(5, Math.min(300, Math.round(Number(delaySeconds) || 30))) : 30;
    const parsedBatch =
      batchSize !== undefined ? Math.max(1, Math.min(25, Math.round(Number(batchSize) || 2))) : undefined;

    const resolvedCreds = resolveActionCredentials(
      db,
      req.tenantId!,
      res,
      { credentialRefId, domainUsername, domainPassword },
      { allowWithoutVault: validStrategy === 'VerifyOnly' }
    );
    if (!resolvedCreds) return;

    try {
      const result = await orchestratePostPatchReboots(db, req.params.id, actor, {
        strategy: validStrategy,
        delaySeconds: parsedDelay,
        batchSize: parsedBatch,
        overrideSuppress: Boolean(overrideSuppress),
        targetAssetIds: targetIdsCheck.targetAssetIds,
        tenantId: req.tenantId!,
        overrideCredentialRefId: resolvedCreds.overrideCredentialRefId,
        ephemeralDomainCtx: resolvedCreds.ephemeralDomainCtx,
      });
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Reboot orchestration failed.' });
    }
  }));

  router.post('/deployments/:id/rollback', ...requireWritableOp, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const {
      reason,
      targetAssetIds,
      recordOnly,
      credentialRefId,
      domainUsername,
      domainPassword,
    } = (req.body || {}) as {
      reason?: string;
      targetAssetIds?: unknown;
      recordOnly?: boolean;
      credentialRefId?: string;
      domainUsername?: string;
      domainPassword?: string;
    };

    if (reason !== undefined && typeof reason !== 'string') {
      res.status(400).json({ error: 'reason must be a string.' });
      return;
    }
    const cleanReason = typeof reason === 'string' ? reason.trim().slice(0, 500) : undefined;

    const targetIdsCheck = parseOptionalTargetAssetIds(
      targetAssetIds,
      res,
      'Select at least one target device to roll back.'
    );
    if (!targetIdsCheck.ok) return;
    const resolvedCreds = resolveActionCredentials(
      db,
      req.tenantId!,
      res,
      { credentialRefId, domainUsername, domainPassword },
      { allowWithoutVault: Boolean(recordOnly) }
    );
    if (!resolvedCreds) return;
    const { overrideCredentialRefId: overrideCredId, ephemeralDomainCtx } = resolvedCreds;
    const validatedTargetAssetIds = targetIdsCheck.targetAssetIds;

    try {
      const result = await executeDeploymentRollback(db, req.params.id, actor, cleanReason, {
        targetAssetIds: validatedTargetAssetIds,
        recordOnly: Boolean(recordOnly),
        tenantId: req.tenantId!,
        overrideCredentialRefId: overrideCredId,
        ephemeralDomainCtx,
      });
      if (
        result.failedCount > 0 ||
        result.rollbackSummary.overallStatus === 'Partially Completed'
      ) {
        triggerAlertWebhookAsync(
          req.tenantId!,
          `Rollback ${result.rollbackSummary.overallStatus}: ${result.deployment.name}`,
          'Deployment',
          actor
        );
      }
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Rollback failed' });
    }
  }));

  return router;
}
