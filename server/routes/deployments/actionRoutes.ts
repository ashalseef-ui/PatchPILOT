import type { Router } from 'express';
import { isLocalHostAsset, resolveAdapterForAsset } from '../../adapters/index.ts';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import {
  executeDeploymentRollback,
  markDeploymentEphemeralCredentials,
  orchestratePostPatchReboots,
  runDeploymentExecution,
  verifyRebootedDeployment,
} from '../../engine/deployments/index.ts';
import {
  evaluateDeploymentReadiness,
  validateMaintenanceWindowEligibility,
} from '../../engine/gates.ts';
import { findVerifiedStagedPatchForUpdate } from '../../patch-repo/index.ts';
import {
  type AuthedRequest,
  asyncHandler,
  requireRole,
  triggerAlertWebhookAsync,
} from '../../security/middleware.ts';
import { parseOptionalTargetAssetIds, resolveActionCredentials } from '../actionHelpers.ts';

export function registerDeploymentActionRoutes(router: Router): void {
  const requireWritableOp = [requireRole(['Administrator', 'Operator'])];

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

    if (db.settings.requireRebootApproval && validStrategy !== 'VerifyOnly') {
      const deploymentApproval = db.approvals.find(
        (a) => a.deploymentId === req.params.id && a.status === 'Approved'
      );
      if (!deploymentApproval) {
        if (actor.role !== 'Administrator') {
          res.status(403).json({
            error:
              'Reboot approval required: An Administrator or Approver must approve this deployment before an Operator can launch a restart wave.',
            requiresRebootApproval: true,
          });
          return;
        }
        if (!(req.body || {}).approvedReboot) {
          res.status(400).json({
            error:
              'Reboot approval required: This deployment requires system restarts. Confirm reboot approval before launching restart wave.',
            requiresRebootApproval: true,
          });
          return;
        }
        appendAudit(
          db,
          actor,
          'REBOOT_WAVE_AUTHORIZED',
          'Deployment',
          req.params.id,
          req.params.id,
          'No pre-approved record',
          `Administrator authorized ${validStrategy} reboot wave`,
          'Explicit Administrator reboot approval confirmed at launch'
        );
        persistDatabase();
      }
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
}
