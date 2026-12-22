import crypto from 'node:crypto';
import { Router } from 'express';
import type { ApprovalRequest, DeploymentTarget } from '../../shared/types.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters.ts';
import { appendAudit, getDatabase, persistDatabase } from '../engine/context.ts';
import {
  rollbackDeployment,
  runDeploymentExecution,
  verifyRebootedDeployment,
} from '../engine/deployments.ts';
import {
  applyApprovalDecision,
  countActiveEligibleApprovers,
  determineApprovalRequirement,
  evaluatePromotionGate,
  hasRecentVerifiedBackup,
  validateMaintenanceWindowEligibility,
} from '../engine/gates.ts';
import {
  type AuthedRequest,
  requireAuth,
  requireRole,
  requireWritableMode,
  triggerAlertWebhookAsync,
  upsertRingMember,
} from '../middleware.ts';
import { findVerifiedStagedPatchForUpdate } from '../patchRepo.ts';

export function createDeploymentsRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  // Rings & Promotion Gate Evaluation
  router.get('/rings/promotion-check', (req, res) => {
    const db = getDatabase();
    const { updateId, fromRingId, toRingId } = req.query as {
      updateId?: string;
      fromRingId?: string;
      toRingId?: string;
    };
    if (!updateId || !fromRingId || !toRingId) {
      res.status(400).json({ error: 'updateId, fromRingId, and toRingId are required.' });
      return;
    }
    const report = evaluatePromotionGate(db, updateId, fromRingId, toRingId);
    res.json(report);
  });

  router.post(
    '/rings/assign',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assetIds, ringId } = req.body as { assetIds: string[]; ringId: string };
      const ring = db.rings.find((r) => r.id === ringId);
      if (!ring || !Array.isArray(assetIds) || assetIds.length === 0) {
        res.status(400).json({ error: 'Valid ringId and assetIds required.' });
        return;
      }
      for (const aid of assetIds) {
        const asset = db.assets.find((a) => a.id === aid);
        if (asset) {
          const prevRing = db.rings.find((r) => r.id === asset.ringId)?.name ?? asset.ringId;
          asset.ringId = ringId;
          upsertRingMember(db, aid, ringId);
          appendAudit(
            db,
            actor,
            'RING_ASSIGNMENT_UPDATED',
            'Asset',
            asset.id,
            asset.hostname,
            prevRing,
            ring.name,
            'Bulk ring reassignment'
          );
        }
      }
      persistDatabase();
      res.json({ updated: assetIds.length, ringName: ring.name });
    }
  );

  // Approvals
  router.post(
    '/approvals/:id/decide',
    requireRole(['Administrator', 'Approver']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { decision, comment } = req.body as {
        decision: 'Approved' | 'Rejected';
        comment?: string;
      };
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

  // Cancel queued deployment (allowed even in Read-Only mode so operators can abort)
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

  // Writable deployment, backup, and maintenance-window mutations
  const requireWritableOp = [requireRole(['Administrator', 'Operator']), requireWritableMode];

  router.post('/backups/capture', ...requireWritableOp, async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const { assetIds } = req.body as { assetIds: string[] };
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
  });

  router.post('/maintenance-windows', ...requireWritableOp, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const body = req.body as Partial<(typeof db.maintenanceWindows)[number]>;
    if (!body.name || !body.assetGroup || !body.startTime || !body.endTime) {
      res.status(400).json({ error: 'name, assetGroup, startTime, and endTime are required.' });
      return;
    }
    const win = {
      id: `mw-${crypto.randomUUID().slice(0, 8)}`,
      name: body.name,
      assetGroup: body.assetGroup,
      recurrence: body.recurrence || 'Weekly',
      dayOfWeek: body.dayOfWeek || 'Sunday',
      startTime: body.startTime,
      endTime: body.endTime,
      nextRunAt: body.nextRunAt || new Date(Date.now() + 86400_000).toISOString(),
      timezone: body.timezone || 'America/New_York',
      blackoutDates: body.blackoutDates || [],
      maxConcurrentJobs: Number(body.maxConcurrentJobs ?? 5),
      preHealthChecks: body.preHealthChecks || ['Connector reachable', 'Disk space check'],
      postHealthChecks: body.postHealthChecks || ['Verification scan'],
      failureThresholdPercent: Number(body.failureThresholdPercent ?? 20),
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
    const { active, blackoutDates, maxConcurrentJobs, sequencingStrategy } = req.body as {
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
      ringId,
      targetAssetIds,
      maintenanceWindowId,
      outsideWindowOverride,
      overrideReason,
      rollbackPlan,
    } = req.body as {
      name?: string;
      updateId: string;
      ringId: string;
      targetAssetIds?: string[];
      maintenanceWindowId?: string | null;
      outsideWindowOverride?: boolean;
      overrideReason?: string;
      rollbackPlan?: string;
    };

    const update = db.updates.find((u) => u.id === updateId);
    const ring = db.rings.find((r) => r.id === ringId);
    if (!update || !ring) {
      res.status(400).json({ error: 'Valid updateId and ringId are required.' });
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
            if (a.ringId !== ringId) return false;
            const au = db.assetUpdates.find((x) => x.assetId === a.id && x.updateId === updateId);
            return Boolean(
              au &&
                au.status !== 'Not applicable' &&
                au.status !== 'Excluded' &&
                au.status !== 'Not assessed'
            );
          });

    if (candidateAssets.length === 0) {
      res.status(400).json({ error: 'No applicable non-excluded target assets in selected ring.' });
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

    const priorRings = db.rings
      .filter((r) => r.order < ring.order)
      .sort((a, b) => a.order - b.order);
    const priorRingFailures: Array<{ ringName: string; hostname: string; status: string }> = [];
    const seenPriorAssetIds = new Set<string>();
    for (const priorRing of priorRings) {
      const priorGate = evaluatePromotionGate(db, updateId, priorRing.id, ringId);
      for (const f of priorGate.previousRingFailures) {
        if (!seenPriorAssetIds.has(f.assetId)) {
          seenPriorAssetIds.add(f.assetId);
          priorRingFailures.push({
            ringName: priorRing.name,
            hostname: f.hostname,
            status: f.status,
          });
        }
      }
    }
    if (priorRingFailures.length > 0 && !(outsideWindowOverride && actor.role === 'Administrator')) {
      res.status(400).json({
        error: `Promotion gate blocked: prior ring(s) have failed or rolled-back targets for ${update.externalId}: ${priorRingFailures
          .map((f) => `${f.hostname} in ${f.ringName} (${f.status})`)
          .join(', ')}. Remediate prior ring or provide a justified override.`,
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
      updateId,
      candidateAssets
    );
    const eligibleApproverCount = countActiveEligibleApprovers(db);
    const dualControlPending =
      eligibleApproverCount >= 2 &&
      (requiredApprovals === 2 || priorRingFailures.length > 0);
    const effectiveRequiredApprovals: 1 | 2 = dualControlPending ? 2 : 1;
    const dualControlNote = dualControlPending
      ? `Requires ${effectiveRequiredApprovals} independent approval(s) before execution`
      : eligibleApproverCount >= 2
        ? `Requires ${requiredApprovals} approval(s)`
        : 'Single active approver configured';
    const priorOverrideNote =
      priorRingFailures.length > 0
        ? ` · Prior-ring gate overridden (${priorRingFailures.length} prior issue(s))`
        : '';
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
    const depName = name?.trim() || `${update.externalId} → ${ring.name} Ring`;
    const deployment = {
      id: depId,
      name: depName,
      updateId,
      ringId,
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
      validationSummary: `${candidateAssets.length} target(s) in ${ring.name} ring via ${adapterMode} · ${dualControlNote}.${priorOverrideNote}${slotNote}`,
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

      const au = db.assetUpdates.find((x) => x.assetId === asset.id && x.updateId === updateId);
      if (au && au.status === 'Pending') {
        au.status = 'Scheduled';
        au.updatedAt = nowIso;
      }
    }

    const approval: ApprovalRequest = {
      id: `apr-${crypto.randomUUID().slice(0, 8)}`,
      deploymentId: depId,
      updateId,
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
      }${priorOverrideNote}`,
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
      outsideWindowOverride ? effectiveOverrideReason! : `Scheduled for ${ring.name} ring`
    );
    persistDatabase();

    res.status(201).json({ deployment, approval });
  });

  router.post('/deployments/:id/execute', ...requireWritableOp, async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    try {
      const result = await runDeploymentExecution(db, req.params.id, actor);
      if (
        result.deployment.status === 'Failed' ||
        result.deployment.status === 'Paused' ||
        result.deployment.status === 'Partially Completed'
      ) {
        triggerAlertWebhookAsync(
          req.tenantId!,
          `Deployment ${result.deployment.status}: ${result.deployment.name}`,
          'Deployment',
          actor
        );
      }
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Execution failed' });
    }
  });

  router.post('/deployments/:id/reboot-verify', ...requireWritableOp, async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    try {
      const result = await verifyRebootedDeployment(db, req.params.id, actor);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Reboot verification failed' });
    }
  });

  router.post('/deployments/:id/rollback', ...requireWritableOp, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const { reason } = (req.body || {}) as { reason?: string };
    try {
      const result = rollbackDeployment(db, req.params.id, actor, reason);
      res.json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Rollback failed' });
    }
  });

  return router;
}
