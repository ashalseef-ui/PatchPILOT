import crypto from 'node:crypto';
import type {
  Deployment,
  PatchPilotDatabase,
  RollbackSummary,
  RollbackTargetResult,
  UserAccount,
} from '../../../shared/types/index.ts';
import { assessAllAssetsAgainstUpdates } from '../../feeds/index.ts';
import { appendAudit, persistDatabase } from '../context.ts';
import { pushJobEvent, resolveConnectorForTargets } from '../deploymentHelpers.ts';
import { recordDailyTrendSnapshot } from '../reporting.ts';
import { cancelDeferredInstallRetries } from '../retryTimers.ts';
import {
  ROLLBACKABLE_TARGET_STATUSES,
  applyRevertedTargetState,
  cancelPendingJobsForRollback,
  getBackupInfo,
  nextRollbackIdempotencyKey,
  recomputeDeploymentAfterRollback,
  recomputeRollbackSummary,
  resolveRollbackPackageForAsset,
} from './helpers.ts';

/**
 * Synchronous control-plane-only rollback recorder (used when live remote/local rollback
 * is intentionally bypassed, e.g., `recordOnly: true` or test-mode wave fallback).
 */
export function rollbackDeployment(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  reason?: string,
  options?: { targetAssetIds?: string[]; skipPersist?: boolean }
): { deployment: Deployment; rolledBackCount: number; rollbackSummary: RollbackSummary } {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const selectedIds =
    options?.targetAssetIds && options.targetAssetIds.length > 0
      ? new Set(options.targetAssetIds)
      : null;
  const targets = selectedIds
    ? allTargets.filter((t) => selectedIds.has(t.assetId))
    : allTargets;
  if (targets.length === 0) {
    throw new Error('No matching deployment targets found for rollback.');
  }

  const now = new Date().toISOString();
  const prevStatus = deployment.status;
  const cleanReason =
    reason?.trim() || deployment.rollbackPlan || 'Rollback recorded in control plane';

  cancelPendingJobsForRollback(db, deployment.id, selectedIds, now);
  if (selectedIds) {
    for (const id of selectedIds) cancelDeferredInstallRetries(deployment.id, id);
  } else {
    cancelDeferredInstallRetries(deployment.id);
  }

  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const primaryConnectorId = resolveConnectorForTargets(db, targets, assetById);
  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;

  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Rollback',
    state: 'Completed',
    idempotencyKey: nextRollbackIdempotencyKey(db, deployment.id),
    attempts: 1,
    maxRetries: 1,
    timeoutSeconds: 600,
    targetAssetIds: targets.map((t) => t.assetId),
    createdAt: now,
    updatedAt: now,
  });

  const targetResults: RollbackTargetResult[] = [];

  for (const target of targets) {
    const asset = assetById.get(target.assetId);
    const hostname = asset?.hostname ?? target.assetId;
    const au = db.assetUpdates.find(
      (x) => x.assetId === target.assetId && x.updateId === update.id
    );
    const previousVersion = au?.detectedVersion ?? null;
    const backup = getBackupInfo(db, target);
    const backupNote = backup
      ? `Backup ${backup.id} (sha256:${backup.checksumSha256.slice(0, 12)})`
      : 'No pre-change backup ref attached';

    if (target.status === 'Queued') {
      target.status = 'Cancelled';
      if (au && au.status === 'Scheduled') {
        au.status = 'Pending';
        au.updatedAt = now;
      }
      targetResults.push({
        assetId: target.assetId,
        hostname,
        status: 'Cancelled',
        mode: 'cancelled-queued',
        adapterUsed: 'Control Plane Queue',
        commandExecuted: null,
        verifiedReverted: true,
        rebootRequired: false,
        preBackupId: backup?.id ?? null,
        previousVersion,
        error: null,
        completedAt: now,
      });
      pushJobEvent(
        db,
        jobId,
        deployment.id,
        target.assetId,
        'INFO',
        `Cancelled queued deployment target ${hostname} before installation.`
      );
      continue;
    }

    if (!ROLLBACKABLE_TARGET_STATUSES.has(target.status)) {
      targetResults.push({
        assetId: target.assetId,
        hostname,
        status: 'Skipped',
        mode: 'control-plane-only',
        adapterUsed: 'Not applicable',
        commandExecuted: null,
        verifiedReverted: false,
        rebootRequired: false,
        preBackupId: backup?.id ?? null,
        previousVersion,
        error: `Target was in status "${target.status}" and skipped.`,
        completedAt: now,
      });
      continue;
    }

    const packageName = asset
      ? resolveRollbackPackageForAsset(db, asset, update).packageName
      : update.externalId;
    const note = `Rolled back ${update.externalId} in control plane (${cleanReason}). ${backupNote}.`;

    applyRevertedTargetState(
      db,
      asset,
      target,
      update,
      packageName,
      previousVersion,
      false,
      note,
      now,
      false
    );

    targetResults.push({
      assetId: target.assetId,
      hostname,
      status: 'Rolled Back',
      mode: 'control-plane-only',
      adapterUsed: 'Control Plane Record Only',
      commandExecuted: null,
      verifiedReverted: false,
      rebootRequired: false,
      preBackupId: backup?.id ?? null,
      previousVersion,
      error: null,
      completedAt: now,
    });
    pushJobEvent(db, jobId, deployment.id, target.assetId, 'INFO', note);
  }

  const rollbackSummary: RollbackSummary = {
    jobId,
    initiatedByUserId: actor.id,
    initiatedByName: actor.name,
    initiatedAt: now,
    completedAt: now,
    reason: cleanReason,
    mode: 'record-only',
    overallStatus: 'Completed',
    revertedCount: 0,
    rebootRequiredCount: 0,
    queuedCount: 0,
    cancelledCount: 0,
    failedCount: 0,
    skippedCount: 0,
    targets: targetResults,
  };
  recomputeRollbackSummary(rollbackSummary, now);
  deployment.rollbackSummary = rollbackSummary;
  recomputeDeploymentAfterRollback(deployment, allTargets, rollbackSummary, now);

  assessAllAssetsAgainstUpdates(db);
  recordDailyTrendSnapshot(db);
  appendAudit(
    db,
    actor,
    'DEPLOYMENT_ROLLED_BACK',
    'Deployment',
    deployment.id,
    deployment.name,
    prevStatus,
    `${deployment.status} (${rollbackSummary.revertedCount} reverted, ${rollbackSummary.cancelledCount} cancelled, ${rollbackSummary.skippedCount} skipped)`,
    cleanReason
  );

  if (!options?.skipPersist) persistDatabase();

  return {
    deployment,
    rolledBackCount: rollbackSummary.revertedCount,
    rollbackSummary,
  };
}
