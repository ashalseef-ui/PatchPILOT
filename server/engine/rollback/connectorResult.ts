import type { Job, PatchPilotDatabase, RollbackSummary } from '../../../shared/types/index.ts';
import { assessAllAssetsAgainstUpdates } from '../../feeds/index.ts';
import { appendAudit } from '../context.ts';
import { doesSoftwareMatchPackage } from '../uninstallHelpers.ts';
import {
  applyRevertedTargetState,
  getBackupInfo,
  recomputeDeploymentAfterRollback,
  recomputeRollbackSummary,
} from './helpers.ts';

/**
 * Applies an HMAC-verified connector Rollback job result onto deployment targets,
 * rollback summary, asset compliance records, and audit trail.
 */
export function applyConnectorRollbackResult(
  db: PatchPilotDatabase,
  job: Job,
  status: 'Completed' | 'Failed',
  summary: string,
  now: string
): void {
  const deployment = db.deployments.find((d) => d.id === job.deploymentId);
  if (!deployment) return;

  const update = db.updates.find((u) => u.id === deployment.updateId);
  const connName = db.connectors.find((c) => c.id === job.connectorId)?.name || job.connectorId;
  const connActor = { id: job.connectorId, name: connName, role: 'Operator' as const };

  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const targetSet =
    job.targetAssetIds && job.targetAssetIds.length > 0
      ? new Set(job.targetAssetIds)
      : null;
  const targets = targetSet
    ? allTargets.filter((t) => targetSet.has(t.assetId))
    : allTargets;

  const isRebootPending =
    status === 'Completed' &&
    /reboot required|restart required|pending reboot/i.test(summary);
  const packageName =
    job.rollbackPayload?.packageName ||
    job.rollbackPayload?.kbId ||
    update?.externalId ||
    'patch';

  if (!deployment.rollbackSummary) {
    deployment.rollbackSummary = {
      jobId: job.id,
      initiatedByUserId: connActor.id,
      initiatedByName: connActor.name,
      initiatedAt: job.createdAt || now,
      completedAt: null,
      reason: job.rollbackPayload?.reason || deployment.rollbackPlan || 'Connector rollback',
      mode: 'queued',
      overallStatus: 'Running',
      revertedCount: 0,
      rebootRequiredCount: 0,
      queuedCount: 0,
      cancelledCount: 0,
      failedCount: 0,
      skippedCount: 0,
      targets: [],
    };
  }
  const rollbackSummary: RollbackSummary = deployment.rollbackSummary;

  for (const target of targets) {
    const asset = db.assets.find((a) => a.id === target.assetId);
    const hostname = asset?.hostname ?? target.assetId;
    const au = update
      ? db.assetUpdates.find((x) => x.assetId === target.assetId && x.updateId === update.id)
      : undefined;
    const previousVersion =
      job.rollbackPayload?.previousVersion ?? au?.detectedVersion ?? null;
    const backup = getBackupInfo(db, target);

    if (status === 'Completed') {
      const evidenceNote = `${summary} [hmac:verified]`;
      if (update) {
        applyRevertedTargetState(
          db,
          asset,
          target,
          update,
          packageName,
          previousVersion,
          true,
          evidenceNote,
          now,
          isRebootPending
        );
      } else {
        target.status = isRebootPending ? 'Reboot Required' : 'Rolled Back';
        target.progressPercent = isRebootPending ? target.progressPercent : 0;
        target.verifiedByScanAt = null;
        target.lastError = isRebootPending
          ? `Rollback staged (${packageName}) — reboot required to complete removal.`
          : null;
        if (asset) {
          db.installedSoftware = db.installedSoftware.filter(
            (sw) => !(sw.assetId === asset.id && doesSoftwareMatchPackage(sw, packageName))
          );
          asset.lastScanAt = now;
        }
      }

      if (asset) {
        asset.lastCheckInAt = now;
        asset.connectorHealth = 'Healthy';
        asset.discoveryError = null;
      }
    } else {
      target.status = 'Failed';
      target.lastError = summary;
      if (au) {
        au.evidence = `Rollback failed: ${summary}`;
        au.updatedAt = now;
      }
    }

    const nextTargetStatus =
      status === 'Completed'
        ? isRebootPending
          ? 'Reboot Required'
          : 'Rolled Back'
        : 'Failed';
    const nextEntry = {
      assetId: target.assetId,
      hostname,
      status: nextTargetStatus as RollbackSummary['targets'][number]['status'],
      mode: (status === 'Completed' ? 'live-local' : 'failed') as RollbackSummary['targets'][number]['mode'],
      adapterUsed: `On-Premises Connector (${connName})`,
      commandExecuted: summary,
      verifiedReverted: status === 'Completed' && !isRebootPending,
      rebootRequired: isRebootPending,
      preBackupId: backup?.id ?? job.rollbackPayload?.preBackupId ?? null,
      previousVersion,
      error:
        status === 'Completed'
          ? isRebootPending
            ? 'Reboot required to finalize patch removal.'
            : null
          : summary,
      completedAt: now,
    };

    const existingIdx = rollbackSummary.targets.findIndex((x) => x.assetId === target.assetId);
    if (existingIdx >= 0) {
      rollbackSummary.targets[existingIdx] = nextEntry;
    } else {
      rollbackSummary.targets.push(nextEntry);
    }
  }

  recomputeRollbackSummary(rollbackSummary, now);
  recomputeDeploymentAfterRollback(deployment, allTargets, rollbackSummary, now);
  assessAllAssetsAgainstUpdates(db);

  appendAudit(
    db,
    connActor,
    status === 'Completed' ? 'CONNECTOR_ROLLBACK_COMPLETED' : 'CONNECTOR_ROLLBACK_FAILED',
    'Deployment',
    deployment.id,
    deployment.name,
    'Running',
    deployment.status,
    summary
  );
}
