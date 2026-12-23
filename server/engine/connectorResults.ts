import crypto from 'node:crypto';
import os from 'node:os';
import type { Deployment, PatchPilotDatabase, UserAccount } from '../../shared/types.ts';
import { isLocalHostAsset, resolveAdapterForAsset } from '../adapters.ts';
import { assessAllAssetsAgainstUpdates } from '../feeds.ts';
import {
  type VaultedCredentialContext,
  isWindowsAssetForAgentlessScan,
  verifyRemoteWindowsUpdate,
} from '../remoteScan.ts';
import { getCurrentTenantId } from '../storage.ts';
import { appendAudit, persistDatabase } from './context.ts';
import {
  applyTargetVerifiedSuccess,
  pushJobEvent,
  resolveConnectorForTargets,
  resolveWindowsDeployCredentialContext,
} from './deploymentHelpers.ts';
import {
  doesSoftwareMatchPackage,
  markUninstalledUpdatesPending,
  recomputeUninstallJobSummary,
} from './uninstalls.ts';

export function applyConnectorJobResult(
  db: PatchPilotDatabase,
  job: PatchPilotDatabase['jobs'][number],
  status: 'Completed' | 'Failed',
  summary: string
): void {
  const now = new Date().toISOString();
  job.state = status;
  job.updatedAt = now;
  pushJobEvent(db, job.id, job.deploymentId, null, status === 'Completed' ? 'INFO' : 'ERROR', `${summary} [hmac:verified]`);

  const connName = db.connectors.find((c) => c.id === job.connectorId)?.name || job.connectorId;
  const connActor = { id: job.connectorId, name: connName, role: 'Operator' as const };

  if (!job.deploymentId) {
    if (job.jobType === 'Discovery') {
      for (const assetId of job.targetAssetIds || []) {
        const asset = db.assets.find((a) => a.id === assetId);
        if (!asset) continue;
        asset.lastDiscoveryAt = now;
        asset.lastScanAt = now;
        if (status === 'Completed') {
          asset.lastCheckInAt = now;
          asset.connectorHealth = 'Healthy';
          asset.discoveryError = null;
        } else {
          asset.connectorHealth = 'Unreachable';
          asset.discoveryError = summary;
        }
      }
      assessAllAssetsAgainstUpdates(db);
      appendAudit(db, connActor, status === 'Completed' ? 'CONNECTOR_DISCOVERY_COMPLETED' : 'CONNECTOR_DISCOVERY_FAILED', 'Discovery', job.id, `${(job.targetAssetIds || []).length} asset(s)`, 'Discovery queued', status, summary);
    } else if (job.jobType === 'Uninstall' && job.uninstallPayload) {
      const uJob = (db.uninstallJobs ?? []).find((u) => u.id === job.uninstallPayload!.uninstallJobId);
      if (uJob) {
        const targetSet = new Set(job.targetAssetIds || []);
        for (const t of uJob.targets) {
          if (!targetSet.has(t.assetId)) continue;
          t.completedAt = now;
          if (status === 'Completed') {
            t.status = 'Succeeded';
            t.verifiedRemoved = true;
            t.error = null;
            db.installedSoftware = db.installedSoftware.filter((sw) => !(sw.assetId === t.assetId && doesSoftwareMatchPackage(sw, uJob.packageName)));
            markUninstalledUpdatesPending(db, t.assetId, uJob.packageName, now);
            const asset = db.assets.find((a) => a.id === t.assetId);
            if (asset) {
              asset.lastScanAt = now;
              asset.lastCheckInAt = now;
              asset.connectorHealth = 'Healthy';
              asset.discoveryError = null;
            }
          } else {
            t.status = 'Failed';
            t.verifiedRemoved = false;
            t.error = summary;
          }
        }
        recomputeUninstallJobSummary(uJob, now);
        assessAllAssetsAgainstUpdates(db);
        appendAudit(db, connActor, status === 'Completed' ? 'CONNECTOR_UNINSTALL_COMPLETED' : 'CONNECTOR_UNINSTALL_FAILED', 'SoftwareUninstall', uJob.id, `${uJob.packageName} (${targetSet.size} host)`, 'Running', uJob.status, summary);
      }
    }
    return;
  }

  const deployment = db.deployments.find((d) => d.id === job.deploymentId);
  if (!deployment) return;

  const targets = db.deploymentTargets.filter(
    (t) => t.deploymentId === deployment.id && (!job.targetAssetIds || job.targetAssetIds.includes(t.assetId))
  );

  for (const target of targets) {
    const asset = db.assets.find((a) => a.id === target.assetId);
    const au = db.assetUpdates.find((x) => x.assetId === target.assetId && x.updateId === deployment.updateId);
    if (status === 'Completed') {
      target.status = 'Succeeded';
      target.progressPercent = 100;
      target.lastError = null;
      target.verifiedByScanAt = now;
      if (asset) {
        asset.lastScanAt = now;
        asset.lastCheckInAt = now;
        asset.lastSuccessfulUpdateAt = now;
        asset.connectorHealth = 'Healthy';
        asset.discoveryError = null;
      }
      if (au) {
        au.status = 'Compliant';
        au.verifiedAt = now;
        au.evidence = `${summary} [hmac:verified]`;
        au.updatedAt = now;
      }
    } else {
      target.status = 'Failed';
      target.lastError = summary;
      if (au) {
        au.status = 'Failed';
        au.evidence = summary;
        au.updatedAt = now;
      }
    }
  }

  const allTargets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  deployment.successCount = allTargets.filter((t) => t.status === 'Succeeded').length;
  deployment.failureCount = allTargets.filter((t) => t.status === 'Failed').length;
  const hasPaused = allTargets.some((t) => t.status === 'Paused');
  const rebootRequiredCount = allTargets.filter((t) => t.status === 'Reboot Required').length;
  const skippedCount = allTargets.filter((t) => t.status === 'Skipped').length;

  if (deployment.failureCount > 0 && deployment.successCount > 0) {
    deployment.status = 'Partially Completed';
    deployment.pausedReason = summary;
  } else if (deployment.failureCount > 0) {
    deployment.status = 'Failed';
    deployment.pausedReason = summary;
  } else if (hasPaused) {
    deployment.status = 'Paused';
    deployment.pausedReason = summary;
  } else if (rebootRequiredCount > 0 || skippedCount > 0) {
    deployment.status = 'Partially Completed';
    const notes: string[] = [];
    if (rebootRequiredCount > 0) notes.push(`${rebootRequiredCount} target(s) awaiting reboot`);
    if (skippedCount > 0) notes.push(`${skippedCount} skipped target(s)`);
    deployment.pausedReason = `${summary} (${notes.join(', ')})`;
  } else {
    deployment.status = 'Completed';
    deployment.pausedReason = null;
  }
  deployment.completedAt = deployment.status === 'Paused' ? null : now;

  appendAudit(db, connActor, status === 'Completed' ? 'CONNECTOR_JOB_COMPLETED' : 'CONNECTOR_JOB_FAILED', 'Deployment', deployment.id, deployment.name, 'Running', `${deployment.status} (${deployment.successCount} verified, ${deployment.failureCount} failed)`, summary);
}

export async function verifyRebootedDeployment(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  options?: {
    skipPersist?: boolean;
    tenantId?: string;
    ephemeralDomainCtx?: VaultedCredentialContext | null;
    overrideCredentialRefId?: string | null;
  }
): Promise<{ deployment: Deployment; verifiedCount: number }> {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const rebootTargets = targets.filter((t) => t.status === 'Reboot Required');
  if (rebootTargets.length === 0) throw new Error('No targets are awaiting post-reboot verification.');

  const effectiveTenantId = options?.tenantId || getCurrentTenantId();
  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const assetUpdateByKey = new Map(db.assetUpdates.map((au) => [`${au.assetId}|${au.updateId}`, au]));
  const primaryConnectorId = resolveConnectorForTargets(db, rebootTargets, assetById);
  const priorVerifyJobs = db.jobs.filter((j) => j.deploymentId === deployment.id && j.jobType === 'Verification').length;
  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Verification',
    state: 'Running',
    idempotencyKey: `idem-verify-${deployment.id}-r${priorVerifyJobs + 1}`,
    attempts: priorVerifyJobs + 1,
    maxRetries: 3,
    timeoutSeconds: 600,
    targetAssetIds: rebootTargets.map((t) => t.assetId),
    createdAt: now,
    updatedAt: now,
  });

  let verifiedCount = 0;
  for (const target of rebootTargets) {
    const asset = assetById.get(target.assetId);
    if (!asset) continue;
    const isLocal = isLocalHostAsset(asset);
    const verify =
      os.platform() === 'win32' && (isLocal || isWindowsAssetForAgentlessScan(asset))
        ? await verifyRemoteWindowsUpdate(
            asset,
            update,
            isLocal ? null : resolveWindowsDeployCredentialContext(db, effectiveTenantId, asset, options),
            { isLocal }
          )
        : await resolveAdapterForAsset(asset).verify(asset, update);
    const au = assetUpdateByKey.get(`${asset.id}|${update.id}`);

    if (verify.verified) {
      applyTargetVerifiedSuccess(db, target, asset, update, au, verify.detectedVersion, verify.evidence);
      verifiedCount++;
      pushJobEvent(db, jobId, deployment.id, asset.id, 'INFO', `Post-reboot verification succeeded on ${asset.hostname}. ${verify.evidence}`);
    } else {
      target.status = 'Failed';
      target.lastError = verify.error || 'Post-reboot verification failed';
      if (au) {
        au.status = 'Failed';
        au.evidence = verify.evidence;
        au.updatedAt = new Date().toISOString();
      }
      pushJobEvent(db, jobId, deployment.id, asset.id, 'ERROR', `Post-reboot verification failed on ${asset.hostname}: ${verify.error || verify.evidence}`);
    }
  }

  deployment.successCount = targets.filter((t) => t.status === 'Succeeded').length;
  deployment.failureCount = targets.filter((t) => t.status === 'Failed').length;
  const hasSkipped = targets.some((t) => t.status === 'Skipped');
  const hasPaused = targets.some((t) => t.status === 'Paused');

  if (hasPaused) {
    deployment.status = 'Paused';
  } else if (deployment.failureCount > 0 || hasSkipped) {
    deployment.status = 'Partially Completed';
    deployment.completedAt = new Date().toISOString();
    deployment.pausedReason = hasSkipped ? 'Completed reachable reboot verification; unreachable/stale targets remain unresolved.' : deployment.pausedReason;
  } else {
    deployment.status = 'Completed';
    deployment.completedAt = new Date().toISOString();
    deployment.pausedReason = null;
  }

  const job = db.jobs.find((j) => j.id === jobId);
  if (job) {
    job.state = deployment.status;
    job.updatedAt = new Date().toISOString();
  }

  appendAudit(db, actor, 'DEPLOYMENT_REBOOT_VERIFIED', 'Deployment', deployment.id, deployment.name, 'Reboot Required / Paused', `${deployment.status} (${verifiedCount} newly verified post-reboot)`, 'Controlled reboot & post-installation verification scan completed.');
  if (!options?.skipPersist) persistDatabase();
  return { deployment, verifiedCount };
}

export function rollbackDeployment(
  db: PatchPilotDatabase,
  deploymentId: string,
  actor: Pick<UserAccount, 'id' | 'name' | 'role'>,
  reason?: string,
  options?: { skipPersist?: boolean }
): { deployment: Deployment; rolledBackCount: number } {
  const deployment = db.deployments.find((d) => d.id === deploymentId);
  if (!deployment) throw new Error('Deployment not found');
  const update = db.updates.find((u) => u.id === deployment.updateId);
  if (!update) throw new Error('Update not found');

  const assetById = new Map(db.assets.map((a) => [a.id, a]));
  const targets = db.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const primaryConnectorId = resolveConnectorForTargets(db, targets, assetById);
  const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();
  const prevStatus = deployment.status;

  for (const j of db.jobs) {
    if (j.deploymentId === deployment.id && (j.state === 'Queued' || j.state === 'Running')) {
      j.state = 'Cancelled';
      j.updatedAt = now;
    }
  }

  db.jobs.unshift({
    id: jobId,
    deploymentId: deployment.id,
    connectorId: primaryConnectorId,
    jobType: 'Deployment',
    state: 'Failed',
    idempotencyKey: `idem-rollback-${deployment.id}`,
    attempts: 1,
    maxRetries: 1,
    timeoutSeconds: 900,
    createdAt: now,
    updatedAt: now,
  });

  let rolledBackCount = 0;
  for (const target of targets) {
    const asset = db.assets.find((a) => a.id === target.assetId);
    const au = db.assetUpdates.find((x) => x.assetId === target.assetId && x.updateId === update.id);

    if (target.status === 'Succeeded' || target.status === 'Failed' || target.status === 'Reboot Required' || target.status === 'Paused') {
      target.status = 'Rolled Back';
      target.lastError = `Rolled back by ${actor.name}: ${reason || deployment.rollbackPlan}`;
      rolledBackCount++;

      const backup = target.preBackupId
        ? db.configurationBackups.find((b) => b.id === target.preBackupId && b.status === 'Verified')
        : null;
      const backupNote = backup
        ? `Attached verified pre-change backup ${backup.id} (sha256:${backup.checksumSha256.slice(0, 12)}) for restoration`
        : 'No pre-change backup ref attached; manual/connector package downgrade required';

      if (au) {
        au.status = 'Rolled back';
        au.verifiedAt = null;
        au.evidence = `Rolled back ${update.externalId} in control plane (verification cleared): ${backupNote}. ${deployment.rollbackPlan}`;
        au.updatedAt = now;
      }

      pushJobEvent(db, jobId, deployment.id, target.assetId, 'WARN', `Rolled back ${asset?.hostname ?? target.assetId} (queued jobs cancelled, verification cleared) — ${backupNote}`);
    } else if (target.status === 'Queued') {
      target.status = 'Cancelled';
      if (au && au.status === 'Scheduled') {
        au.status = 'Pending';
        au.updatedAt = now;
      }
    }
  }

  deployment.status = 'Failed';
  deployment.completedAt = now;
  deployment.successCount = 0;
  deployment.pausedReason = `Marked ${rolledBackCount} target(s) Rolled Back, cancelled queued jobs, and cleared verification timestamps (${actor.name}). Confirm live device downgrade via connector/console. ${reason || ''}`.trim();

  appendAudit(db, actor, 'DEPLOYMENT_ROLLED_BACK', 'Deployment', deployment.id, deployment.name, prevStatus, `Rolled Back (${rolledBackCount} targets)`, reason?.trim() || deployment.rollbackPlan);
  if (!options?.skipPersist) persistDatabase();
  return { deployment, rolledBackCount };
}
